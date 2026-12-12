// Package store persists ciphertexts, receipts, users, sessions and API tokens.
//
// The store never sees plaintext secrets or the decryption keys: secrets are
// encrypted in the client and the server only keeps the ciphertext plus a
// SHA-256 hash of an authentication token derived from the key. Lookup tokens
// (secret IDs, receipt tokens, session tokens, API tokens) are stored as
// SHA-256 hashes so a database leak does not reveal usable links or sessions.
package store

import (
	"context"
	"errors"
	"time"
)

// Errors returned by every Store implementation.
var (
	ErrNotFound     = errors.New("store: not found")
	ErrUnauthorized = errors.New("store: wrong authentication token")
	ErrConflict     = errors.New("store: already exists")
)

// Roles.
const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

// Secret is a stored ciphertext together with its receipt metadata.
type Secret struct {
	ID            string // random, non-secret row identifier (used by owners)
	LinkHash      string // hex SHA-256 of the link ID
	ReceiptHash   string // hex SHA-256 of the receipt token
	AuthHash      string // hex SHA-256 of the client-derived auth token
	Ciphertext    []byte // nil once viewed, burned or expired
	OwnerID       string // empty for anonymous secrets
	Passphrase    bool   // whether the sender added a passphrase
	Size          int    // ciphertext size in bytes
	CreatedAt     time.Time
	ExpiresAt     time.Time
	ViewedAt      time.Time // zero if not viewed
	BurnedAt      time.Time // zero if not burned
	FailedAttempt int
}

// Status values reported for receipts.
const (
	StatusPending = "pending"
	StatusViewed  = "viewed"
	StatusBurned  = "burned"
	StatusExpired = "expired"
)

// Status derives the receipt status of s at time now.
func (s *Secret) Status(now time.Time) string {
	switch {
	case !s.ViewedAt.IsZero():
		return StatusViewed
	case !s.BurnedAt.IsZero():
		return StatusBurned
	case !now.Before(s.ExpiresAt):
		return StatusExpired
	default:
		return StatusPending
	}
}

// User is an account. Accounts are created by administrators.
type User struct {
	ID                 string
	Username           string // lower-case
	PasswordHash       string // encoded argon2id hash
	Role               string
	Disabled           bool
	MustChangePassword bool
	CreatedAt          time.Time
}

// Session is a browser login session.
type Session struct {
	TokenHash string
	UserID    string
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// APIToken is a long-lived bearer token for the CLI and scripts.
type APIToken struct {
	ID        string
	TokenHash string
	UserID    string
	Name      string
	CreatedAt time.Time
	ExpiresAt time.Time // zero means no expiry
	LastUsed  time.Time
}

// Store is implemented by every backend.
type Store interface {
	// CreateSecret stores a new secret.
	CreateSecret(ctx context.Context, s *Secret) error
	// RevealSecret atomically returns the ciphertext and removes it, provided
	// authHash matches. For a passphrase-protected secret a mismatch counts a
	// failed attempt and returns ErrUnauthorized together with the remaining
	// attempts; when no attempts remain the secret is burned. Without a
	// passphrase the auth token is derived from the 256-bit key alone, so a
	// mismatch cannot be a typo: it returns ErrNotFound and changes nothing,
	// which stops anyone holding only the link ID from destroying the secret.
	// A missing, expired, viewed or burned secret returns ErrNotFound.
	RevealSecret(ctx context.Context, linkHash, authHash string, maxAttempts int, now time.Time) (ciphertext []byte, remaining int, err error)
	// SecretByReceipt returns the secret metadata (without ciphertext).
	SecretByReceipt(ctx context.Context, receiptHash string) (*Secret, error)
	// BurnByReceipt deletes the ciphertext of a pending secret.
	BurnByReceipt(ctx context.Context, receiptHash string, now time.Time) error
	// BurnByOwner deletes the ciphertext of a pending secret owned by ownerID.
	BurnByOwner(ctx context.Context, id, ownerID string, now time.Time) error
	// SecretsByOwner lists metadata of secrets owned by ownerID, newest first.
	SecretsByOwner(ctx context.Context, ownerID string, limit int) ([]*Secret, error)
	// Purge removes ciphertexts that expired before now and deletes records
	// (receipts) whose expiry is before now-retention, plus expired sessions.
	Purge(ctx context.Context, now time.Time, retention time.Duration) (int, error)

	CreateUser(ctx context.Context, u *User) error
	UserByID(ctx context.Context, id string) (*User, error)
	UserByName(ctx context.Context, username string) (*User, error)
	ListUsers(ctx context.Context) ([]*User, error)
	UpdateUser(ctx context.Context, u *User) error
	CountUsers(ctx context.Context) (int, error)

	CreateSession(ctx context.Context, s *Session) error
	SessionByHash(ctx context.Context, tokenHash string, now time.Time) (*Session, error)
	DeleteSession(ctx context.Context, tokenHash string) error
	DeleteUserSessions(ctx context.Context, userID string) error

	CreateAPIToken(ctx context.Context, t *APIToken) error
	APITokenByHash(ctx context.Context, tokenHash string, now time.Time) (*APIToken, error)
	ListAPITokens(ctx context.Context, userID string) ([]*APIToken, error)
	DeleteAPIToken(ctx context.Context, id, userID string) error
	// DeleteUserTokens revokes every API token of userID.
	DeleteUserTokens(ctx context.Context, userID string) error
	TouchAPIToken(ctx context.Context, id string, now time.Time) error

	Ping(ctx context.Context) error
	Close() error
}
