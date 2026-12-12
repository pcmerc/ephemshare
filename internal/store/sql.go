package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver
)

type dialect int

const (
	dialectSQLite dialect = iota
	dialectMySQL
	dialectPostgres
)

// SQL is a Store backed by SQLite, MySQL/MariaDB or PostgreSQL.
type SQL struct {
	db      *sql.DB
	dialect dialect
}

// OpenSQL opens and migrates a SQL database. driver is one of "sqlite",
// "mysql" or "postgres".
func OpenSQL(ctx context.Context, driver, dsn string) (*SQL, error) {
	var (
		d          dialect
		driverName string
	)
	switch driver {
	case "sqlite":
		d, driverName = dialectSQLite, "sqlite"
		dsn = sqliteDSN(dsn)
	case "mysql":
		d, driverName = dialectMySQL, "mysql"
		cfg, err := mysql.ParseDSN(dsn)
		if err != nil {
			return nil, fmt.Errorf("parse mysql dsn: %w", err)
		}
		cfg.MultiStatements = false
		cfg.InterpolateParams = false
		dsn = cfg.FormatDSN()
	case "postgres":
		d, driverName = dialectPostgres, "pgx"
	default:
		return nil, fmt.Errorf("unsupported SQL driver %q", driver)
	}
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	if d == dialectSQLite {
		// One connection serialises every transaction, which makes the
		// read-then-delete in RevealSecret atomic and avoids SQLITE_BUSY.
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(20)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(30 * time.Minute)
	}
	s := &SQL{db: db, dialect: d}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func sqliteDSN(dsn string) string {
	if dsn == "" {
		dsn = "ephemshare.db"
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	if !strings.HasPrefix(dsn, "file:") && !strings.HasPrefix(dsn, ":memory:") {
		dsn = "file:" + dsn
	}
	// WAL for concurrent readers, secure_delete so freed pages holding old
	// ciphertexts are zeroed, foreign keys on, and a busy timeout.
	return dsn + sep + "_pragma=journal_mode(WAL)&_pragma=secure_delete(ON)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
}

func (s *SQL) migrate(ctx context.Context) error {
	blob, boolT, ts := "BLOB", "INTEGER", "BIGINT"
	switch s.dialect {
	case dialectMySQL:
		blob = "MEDIUMBLOB"
	case dialectPostgres:
		blob = "BYTEA"
	}
	tables := []string{
		`CREATE TABLE IF NOT EXISTS secrets (
			id VARCHAR(32) PRIMARY KEY,
			link_hash CHAR(64) NOT NULL UNIQUE,
			receipt_hash CHAR(64) NOT NULL UNIQUE,
			auth_hash CHAR(64) NOT NULL,
			ciphertext ` + blob + ` NULL,
			owner_id VARCHAR(32) NOT NULL DEFAULT '',
			passphrase ` + boolT + ` NOT NULL DEFAULT 0,
			size INTEGER NOT NULL DEFAULT 0,
			created_at ` + ts + ` NOT NULL,
			expires_at ` + ts + ` NOT NULL,
			viewed_at ` + ts + ` NOT NULL DEFAULT 0,
			burned_at ` + ts + ` NOT NULL DEFAULT 0,
			failed_attempts INTEGER NOT NULL DEFAULT 0` + s.inlineIndex("idx_secrets_owner", "owner_id, created_at") + s.inlineIndex("idx_secrets_expires", "expires_at") + `
		)`,
		`CREATE TABLE IF NOT EXISTS users (
			id VARCHAR(32) PRIMARY KEY,
			username VARCHAR(64) NOT NULL UNIQUE,
			password_hash VARCHAR(255) NOT NULL,
			role VARCHAR(16) NOT NULL,
			disabled ` + boolT + ` NOT NULL DEFAULT 0,
			must_change_password ` + boolT + ` NOT NULL DEFAULT 0,
			created_at ` + ts + ` NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash CHAR(64) PRIMARY KEY,
			user_id VARCHAR(32) NOT NULL,
			csrf_token VARCHAR(64) NOT NULL,
			created_at ` + ts + ` NOT NULL,
			expires_at ` + ts + ` NOT NULL` + s.inlineIndex("idx_sessions_user", "user_id") + `
		)`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id VARCHAR(32) PRIMARY KEY,
			token_hash CHAR(64) NOT NULL UNIQUE,
			user_id VARCHAR(32) NOT NULL,
			name VARCHAR(100) NOT NULL,
			created_at ` + ts + ` NOT NULL,
			expires_at ` + ts + ` NOT NULL DEFAULT 0,
			last_used ` + ts + ` NOT NULL DEFAULT 0` + s.inlineIndex("idx_api_tokens_user", "user_id") + `
		)`,
	}
	if s.dialect != dialectMySQL {
		tables = append(tables,
			`CREATE INDEX IF NOT EXISTS idx_secrets_owner ON secrets (owner_id, created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets (expires_at)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)`,
			`CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens (user_id)`,
		)
	}
	for _, stmt := range tables {
		if s.dialect == dialectMySQL {
			stmt += " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
		}
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQL) inlineIndex(name, cols string) string {
	if s.dialect != dialectMySQL {
		return ""
	}
	return ",\n\t\t\tINDEX " + name + " (" + cols + ")"
}

// q rewrites ? placeholders to $n for PostgreSQL.
func (s *SQL) q(query string) string {
	if s.dialect != dialectPostgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *SQL) forUpdate() string {
	if s.dialect == dialectSQLite {
		return "" // single connection: transactions are already serialised
	}
	return " FOR UPDATE"
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueViolation(err error) bool {
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == 1062 {
		return true
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return true
	}
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func (s *SQL) exec(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q(query), args...)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, ErrConflict
		}
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQL) CreateSecret(ctx context.Context, sec *Secret) error {
	_, err := s.exec(ctx, `INSERT INTO secrets (id, link_hash, receipt_hash, auth_hash, ciphertext, owner_id, passphrase, size, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sec.ID, sec.LinkHash, sec.ReceiptHash, sec.AuthHash, sec.Ciphertext, sec.OwnerID, b2i(sec.Passphrase), sec.Size, ms(sec.CreatedAt), ms(sec.ExpiresAt))
	return err
}

func (s *SQL) RevealSecret(ctx context.Context, linkHash, authHash string, maxAttempts int, now time.Time) ([]byte, int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	var (
		id, storedAuth string
		ct             []byte
		failed, pass   int
	)
	err = tx.QueryRowContext(ctx, s.q(`SELECT id, auth_hash, ciphertext, failed_attempts, passphrase FROM secrets
		WHERE link_hash = ? AND ciphertext IS NOT NULL AND expires_at > ?`+s.forUpdate()), linkHash, ms(now)).
		Scan(&id, &storedAuth, &ct, &failed, &pass)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}

	if subtle.ConstantTimeCompare([]byte(storedAuth), []byte(authHash)) != 1 {
		if pass == 0 {
			return nil, 0, ErrNotFound // no passphrase: nothing to count
		}
		failed++
		remaining := maxAttempts - failed
		if remaining <= 0 {
			remaining = 0
			_, err = tx.ExecContext(ctx, s.q(`UPDATE secrets SET failed_attempts = ?, ciphertext = NULL, burned_at = ? WHERE id = ?`), failed, ms(now), id)
		} else {
			_, err = tx.ExecContext(ctx, s.q(`UPDATE secrets SET failed_attempts = ? WHERE id = ?`), failed, id)
		}
		if err != nil {
			return nil, 0, err
		}
		if err := tx.Commit(); err != nil {
			return nil, 0, err
		}
		return nil, remaining, ErrUnauthorized
	}

	// The ciphertext IS NOT NULL guard makes a concurrent reveal that slipped
	// past the SELECT affect zero rows, so only one caller ever gets the data.
	res, err := tx.ExecContext(ctx, s.q(`UPDATE secrets SET ciphertext = NULL, viewed_at = ? WHERE id = ? AND ciphertext IS NOT NULL`), ms(now), id)
	if err != nil {
		return nil, 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, 0, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return ct, 0, nil
}

const secretCols = `id, link_hash, receipt_hash, auth_hash, owner_id, passphrase, size, created_at, expires_at, viewed_at, burned_at, failed_attempts`

func scanSecret(row interface{ Scan(...any) error }) (*Secret, error) {
	var (
		sec                       Secret
		pass                      int
		created, exp, view, burnt int64
	)
	err := row.Scan(&sec.ID, &sec.LinkHash, &sec.ReceiptHash, &sec.AuthHash, &sec.OwnerID, &pass, &sec.Size,
		&created, &exp, &view, &burnt, &sec.FailedAttempt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sec.Passphrase = pass != 0
	sec.CreatedAt, sec.ExpiresAt, sec.ViewedAt, sec.BurnedAt = fromMS(created), fromMS(exp), fromMS(view), fromMS(burnt)
	return &sec, nil
}

func (s *SQL) SecretByReceipt(ctx context.Context, receiptHash string) (*Secret, error) {
	return scanSecret(s.db.QueryRowContext(ctx, s.q(`SELECT `+secretCols+` FROM secrets WHERE receipt_hash = ?`), receiptHash))
}

func (s *SQL) BurnByReceipt(ctx context.Context, receiptHash string, now time.Time) error {
	n, err := s.exec(ctx, `UPDATE secrets SET ciphertext = NULL, burned_at = ? WHERE receipt_hash = ? AND ciphertext IS NOT NULL AND expires_at > ?`,
		ms(now), receiptHash, ms(now))
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQL) BurnByOwner(ctx context.Context, id, ownerID string, now time.Time) error {
	if ownerID == "" {
		return ErrNotFound
	}
	n, err := s.exec(ctx, `UPDATE secrets SET ciphertext = NULL, burned_at = ? WHERE id = ? AND owner_id = ? AND ciphertext IS NOT NULL AND expires_at > ?`,
		ms(now), id, ownerID, ms(now))
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQL) SecretsByOwner(ctx context.Context, ownerID string, limit int) ([]*Secret, error) {
	if ownerID == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+secretCols+` FROM secrets WHERE owner_id = ? ORDER BY created_at DESC LIMIT `+strconv.Itoa(limit)), ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Secret
	for rows.Next() {
		sec, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, rows.Err()
}

func (s *SQL) Purge(ctx context.Context, now time.Time, retention time.Duration) (int, error) {
	a, err := s.exec(ctx, `UPDATE secrets SET ciphertext = NULL WHERE ciphertext IS NOT NULL AND expires_at <= ?`, ms(now))
	if err != nil {
		return 0, err
	}
	b, err := s.exec(ctx, `DELETE FROM secrets WHERE expires_at < ?`, ms(now.Add(-retention)))
	if err != nil {
		return 0, err
	}
	if _, err := s.exec(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, ms(now)); err != nil {
		return 0, err
	}
	if _, err := s.exec(ctx, `DELETE FROM api_tokens WHERE expires_at <> 0 AND expires_at <= ?`, ms(now)); err != nil {
		return 0, err
	}
	return int(a + b), nil
}

const userCols = `id, username, password_hash, role, disabled, must_change_password, created_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var (
		u              User
		disabled, must int
		created        int64
	)
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &disabled, &must, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.Disabled, u.MustChangePassword, u.CreatedAt = disabled != 0, must != 0, fromMS(created)
	return &u, nil
}

func (s *SQL) CreateUser(ctx context.Context, u *User) error {
	_, err := s.exec(ctx, `INSERT INTO users (`+userCols+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordHash, u.Role, b2i(u.Disabled), b2i(u.MustChangePassword), ms(u.CreatedAt))
	return err
}

func (s *SQL) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, s.q(`SELECT `+userCols+` FROM users WHERE id = ?`), id))
}

func (s *SQL) UserByName(ctx context.Context, username string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, s.q(`SELECT `+userCols+` FROM users WHERE username = ?`), username))
}

func (s *SQL) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQL) UpdateUser(ctx context.Context, u *User) error {
	n, err := s.exec(ctx, `UPDATE users SET password_hash = ?, role = ?, disabled = ?, must_change_password = ? WHERE id = ?`,
		u.PasswordHash, u.Role, b2i(u.Disabled), b2i(u.MustChangePassword), u.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		// MySQL reports 0 affected rows when nothing changed; check existence.
		if _, err := s.UserByID(ctx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQL) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *SQL) CreateSession(ctx context.Context, sess *Session) error {
	_, err := s.exec(ctx, `INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, sess.CSRFToken, ms(sess.CreatedAt), ms(sess.ExpiresAt))
	return err
}

func (s *SQL) SessionByHash(ctx context.Context, tokenHash string, now time.Time) (*Session, error) {
	var (
		sess         Session
		created, exp int64
	)
	err := s.db.QueryRowContext(ctx, s.q(`SELECT token_hash, user_id, csrf_token, created_at, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?`),
		tokenHash, ms(now)).Scan(&sess.TokenHash, &sess.UserID, &sess.CSRFToken, &created, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sess.CreatedAt, sess.ExpiresAt = fromMS(created), fromMS(exp)
	return &sess, nil
}

func (s *SQL) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.exec(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *SQL) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

const tokenCols = `id, token_hash, user_id, name, created_at, expires_at, last_used`

func scanToken(row interface{ Scan(...any) error }) (*APIToken, error) {
	var (
		t                  APIToken
		created, exp, used int64
	)
	err := row.Scan(&t.ID, &t.TokenHash, &t.UserID, &t.Name, &created, &exp, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt, t.ExpiresAt, t.LastUsed = fromMS(created), fromMS(exp), fromMS(used)
	return &t, nil
}

func (s *SQL) CreateAPIToken(ctx context.Context, t *APIToken) error {
	_, err := s.exec(ctx, `INSERT INTO api_tokens (`+tokenCols+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.TokenHash, t.UserID, t.Name, ms(t.CreatedAt), ms(t.ExpiresAt), ms(t.LastUsed))
	return err
}

func (s *SQL) APITokenByHash(ctx context.Context, tokenHash string, now time.Time) (*APIToken, error) {
	return scanToken(s.db.QueryRowContext(ctx, s.q(`SELECT `+tokenCols+` FROM api_tokens WHERE token_hash = ? AND (expires_at = 0 OR expires_at > ?)`), tokenHash, ms(now)))
}

func (s *SQL) ListAPITokens(ctx context.Context, userID string) ([]*APIToken, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+tokenCols+` FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQL) DeleteAPIToken(ctx context.Context, id, userID string) error {
	n, err := s.exec(ctx, `DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQL) DeleteUserTokens(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM api_tokens WHERE user_id = ?`, userID)
	return err
}

func (s *SQL) TouchAPIToken(ctx context.Context, id string, now time.Time) error {
	_, err := s.exec(ctx, `UPDATE api_tokens SET last_used = ? WHERE id = ?`, ms(now), id)
	return err
}

func (s *SQL) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *SQL) Close() error                   { return s.db.Close() }
