package store

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis is a Store backed by a single Redis (or Valkey) server. Expiry uses
// native key TTLs: ciphertext keys expire exactly at the secret's expiry, and
// receipt metadata stays for the configured retention afterwards. Redis
// Cluster is not supported because the Lua scripts touch keys derived at
// run time.
type Redis struct {
	rdb       *redis.Client
	prefix    string
	retention time.Duration
}

// OpenRedis connects to Redis using a redis:// or rediss:// URL.
func OpenRedis(ctx context.Context, url string, retention time.Duration) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	rdb := redis.NewClient(opt)
	if err := rdb.Ping(ctx).Err(); err != nil {
		rdb.Close()
		return nil, err
	}
	return &Redis{rdb: rdb, prefix: "ephemshare:", retention: retention}, nil
}

func (r *Redis) k(parts ...string) string {
	s := r.prefix
	for i, p := range parts {
		if i > 0 {
			s += ":"
		}
		s += p
	}
	return s
}

func msStr(t time.Time) string { return strconv.FormatInt(ms(t), 10) }

func parseMS(s string) time.Time {
	v, _ := strconv.ParseInt(s, 10, 64)
	return fromMS(v)
}

func (r *Redis) CreateSecret(ctx context.Context, s *Secret) error {
	metaTTL := s.ExpiresAt.Add(r.retention)
	ok, err := r.rdb.SetNX(ctx, r.k("link", s.LinkHash), s.ID, time.Until(s.ExpiresAt)).Result()
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	ok, err = r.rdb.SetNX(ctx, r.k("rcpt", s.ReceiptHash), s.ID, time.Until(metaTTL)).Result()
	if err != nil {
		return err
	}
	if !ok {
		r.rdb.Del(ctx, r.k("link", s.LinkHash))
		return ErrConflict
	}
	pipe := r.rdb.TxPipeline()
	meta := r.k("s", s.ID)
	pipe.HSet(ctx, meta, map[string]any{
		"link": s.LinkHash, "receipt": s.ReceiptHash, "auth": s.AuthHash, "owner": s.OwnerID,
		"pass": b2i(s.Passphrase), "size": s.Size, "created": msStr(s.CreatedAt), "expires": msStr(s.ExpiresAt),
		"viewed": "0", "burned": "0", "failed": 0,
	})
	pipe.PExpireAt(ctx, meta, metaTTL)
	pipe.Set(ctx, r.k("ct", s.ID), s.Ciphertext, 0)
	pipe.PExpireAt(ctx, r.k("ct", s.ID), s.ExpiresAt)
	if s.OwnerID != "" {
		pipe.ZAdd(ctx, r.k("owner", s.OwnerID), redis.Z{Score: float64(ms(s.CreatedAt)), Member: s.ID})
	}
	_, err = pipe.Exec(ctx)
	return err
}

// ARGV: prefix, linkHash, authHash, now(ms), maxAttempts
var revealScript = redis.NewScript(`
local p = ARGV[1]
local linkKey = p .. 'link:' .. ARGV[2]
local id = redis.call('GET', linkKey)
if not id then return {0} end
local meta = p .. 's:' .. id
local ctk = p .. 'ct:' .. id
local now = tonumber(ARGV[4])
local exp = tonumber(redis.call('HGET', meta, 'expires') or '0')
if redis.call('EXISTS', ctk) == 0 or exp <= now then return {0} end
if redis.call('HGET', meta, 'auth') ~= ARGV[3] then
  if redis.call('HGET', meta, 'pass') ~= '1' then return {0} end
  local f = redis.call('HINCRBY', meta, 'failed', 1)
  local rem = tonumber(ARGV[5]) - f
  if rem <= 0 then
    redis.call('DEL', ctk, linkKey)
    redis.call('HSET', meta, 'burned', ARGV[4])
    rem = 0
  end
  return {1, rem}
end
local ct = redis.call('GET', ctk)
redis.call('DEL', ctk, linkKey)
redis.call('HSET', meta, 'viewed', ARGV[4])
return {2, ct}
`)

func (r *Redis) RevealSecret(ctx context.Context, linkHash, authHash string, maxAttempts int, now time.Time) ([]byte, int, error) {
	res, err := revealScript.Run(ctx, r.rdb, nil, r.prefix, linkHash, authHash, ms(now), maxAttempts).Slice()
	if err != nil {
		return nil, 0, err
	}
	switch res[0].(int64) {
	case 1:
		return nil, int(res[1].(int64)), ErrUnauthorized
	case 2:
		return []byte(res[1].(string)), 0, nil
	default:
		return nil, 0, ErrNotFound
	}
}

func (r *Redis) secretMeta(ctx context.Context, id string) (*Secret, error) {
	h, err := r.rdb.HGetAll(ctx, r.k("s", id)).Result()
	if err != nil {
		return nil, err
	}
	if len(h) == 0 {
		return nil, ErrNotFound
	}
	size, _ := strconv.Atoi(h["size"])
	failed, _ := strconv.Atoi(h["failed"])
	return &Secret{
		ID: id, LinkHash: h["link"], ReceiptHash: h["receipt"], AuthHash: h["auth"], OwnerID: h["owner"],
		Passphrase: h["pass"] == "1", Size: size, FailedAttempt: failed,
		CreatedAt: parseMS(h["created"]), ExpiresAt: parseMS(h["expires"]),
		ViewedAt: parseMS(h["viewed"]), BurnedAt: parseMS(h["burned"]),
	}, nil
}

func (r *Redis) SecretByReceipt(ctx context.Context, receiptHash string) (*Secret, error) {
	id, err := r.rdb.Get(ctx, r.k("rcpt", receiptHash)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return r.secretMeta(ctx, id)
}

// ARGV: prefix, id, owner (” = any), now(ms)
var burnScript = redis.NewScript(`
local p = ARGV[1]
local meta = p .. 's:' .. ARGV[2]
local ctk = p .. 'ct:' .. ARGV[2]
if redis.call('EXISTS', meta) == 0 or redis.call('EXISTS', ctk) == 0 then return 0 end
if ARGV[3] ~= '' and redis.call('HGET', meta, 'owner') ~= ARGV[3] then return 0 end
if tonumber(redis.call('HGET', meta, 'expires')) <= tonumber(ARGV[4]) then return 0 end
redis.call('DEL', ctk, p .. 'link:' .. redis.call('HGET', meta, 'link'))
redis.call('HSET', meta, 'burned', ARGV[4])
return 1
`)

func (r *Redis) burn(ctx context.Context, id, owner string, now time.Time) error {
	n, err := burnScript.Run(ctx, r.rdb, nil, r.prefix, id, owner, ms(now)).Int()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Redis) BurnByReceipt(ctx context.Context, receiptHash string, now time.Time) error {
	id, err := r.rdb.Get(ctx, r.k("rcpt", receiptHash)).Result()
	if errors.Is(err, redis.Nil) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return r.burn(ctx, id, "", now)
}

func (r *Redis) BurnByOwner(ctx context.Context, id, ownerID string, now time.Time) error {
	if ownerID == "" {
		return ErrNotFound
	}
	return r.burn(ctx, id, ownerID, now)
}

func (r *Redis) SecretsByOwner(ctx context.Context, ownerID string, limit int) ([]*Secret, error) {
	if ownerID == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	key := r.k("owner", ownerID)
	ids, err := r.rdb.ZRevRange(ctx, key, 0, int64(limit)-1).Result()
	if err != nil {
		return nil, err
	}
	var out []*Secret
	for _, id := range ids {
		s, err := r.secretMeta(ctx, id)
		if errors.Is(err, ErrNotFound) {
			r.rdb.ZRem(ctx, key, id) // metadata expired
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// Purge is mostly handled by key TTLs; it only trims owner indexes.
func (r *Redis) Purge(ctx context.Context, now time.Time, retention time.Duration) (int, error) {
	n := 0
	iter := r.rdb.Scan(ctx, 0, r.k("owner", "*"), 100).Iterator()
	for iter.Next(ctx) {
		c, err := r.rdb.ZRemRangeByScore(ctx, iter.Val(), "-inf", strconv.FormatInt(ms(now.Add(-retention-90*24*time.Hour)), 10)).Result()
		if err != nil {
			return n, err
		}
		n += int(c)
	}
	return n, iter.Err()
}

func userMap(u *User) map[string]any {
	return map[string]any{
		"username": u.Username, "password_hash": u.PasswordHash, "role": u.Role,
		"disabled": b2i(u.Disabled), "must_change": b2i(u.MustChangePassword), "created": msStr(u.CreatedAt),
	}
}

func (r *Redis) CreateUser(ctx context.Context, u *User) error {
	ok, err := r.rdb.SetNX(ctx, r.k("uname", u.Username), u.ID, 0).Result()
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	pipe := r.rdb.TxPipeline()
	pipe.HSet(ctx, r.k("u", u.ID), userMap(u))
	pipe.SAdd(ctx, r.k("users"), u.ID)
	_, err = pipe.Exec(ctx)
	return err
}

func (r *Redis) UserByID(ctx context.Context, id string) (*User, error) {
	h, err := r.rdb.HGetAll(ctx, r.k("u", id)).Result()
	if err != nil {
		return nil, err
	}
	if len(h) == 0 {
		return nil, ErrNotFound
	}
	return &User{
		ID: id, Username: h["username"], PasswordHash: h["password_hash"], Role: h["role"],
		Disabled: h["disabled"] == "1", MustChangePassword: h["must_change"] == "1", CreatedAt: parseMS(h["created"]),
	}, nil
}

func (r *Redis) UserByName(ctx context.Context, username string) (*User, error) {
	id, err := r.rdb.Get(ctx, r.k("uname", username)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return r.UserByID(ctx, id)
}

func (r *Redis) ListUsers(ctx context.Context) ([]*User, error) {
	ids, err := r.rdb.SMembers(ctx, r.k("users")).Result()
	if err != nil {
		return nil, err
	}
	var out []*User
	for _, id := range ids {
		u, err := r.UserByID(ctx, id)
		if err != nil {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (r *Redis) UpdateUser(ctx context.Context, u *User) error {
	n, err := r.rdb.Exists(ctx, r.k("u", u.ID)).Result()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return r.rdb.HSet(ctx, r.k("u", u.ID), map[string]any{
		"password_hash": u.PasswordHash, "role": u.Role,
		"disabled": b2i(u.Disabled), "must_change": b2i(u.MustChangePassword),
	}).Err()
}

func (r *Redis) CountUsers(ctx context.Context) (int, error) {
	n, err := r.rdb.SCard(ctx, r.k("users")).Result()
	return int(n), err
}

func (r *Redis) CreateSession(ctx context.Context, s *Session) error {
	key := r.k("sess", s.TokenHash)
	ok, err := r.rdb.HSetNX(ctx, key, "user", s.UserID).Result()
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	pipe := r.rdb.TxPipeline()
	pipe.HSet(ctx, key, "csrf", s.CSRFToken, "created", msStr(s.CreatedAt), "expires", msStr(s.ExpiresAt))
	pipe.PExpireAt(ctx, key, s.ExpiresAt)
	pipe.SAdd(ctx, r.k("usess", s.UserID), s.TokenHash)
	_, err = pipe.Exec(ctx)
	return err
}

func (r *Redis) SessionByHash(ctx context.Context, tokenHash string, now time.Time) (*Session, error) {
	h, err := r.rdb.HGetAll(ctx, r.k("sess", tokenHash)).Result()
	if err != nil {
		return nil, err
	}
	if len(h) == 0 {
		return nil, ErrNotFound
	}
	s := &Session{TokenHash: tokenHash, UserID: h["user"], CSRFToken: h["csrf"], CreatedAt: parseMS(h["created"]), ExpiresAt: parseMS(h["expires"])}
	if !now.Before(s.ExpiresAt) {
		return nil, ErrNotFound
	}
	return s, nil
}

func (r *Redis) DeleteSession(ctx context.Context, tokenHash string) error {
	uid, _ := r.rdb.HGet(ctx, r.k("sess", tokenHash), "user").Result()
	pipe := r.rdb.TxPipeline()
	pipe.Del(ctx, r.k("sess", tokenHash))
	if uid != "" {
		pipe.SRem(ctx, r.k("usess", uid), tokenHash)
	}
	_, err := pipe.Exec(ctx)
	return err
}

func (r *Redis) DeleteUserSessions(ctx context.Context, userID string) error {
	hashes, err := r.rdb.SMembers(ctx, r.k("usess", userID)).Result()
	if err != nil {
		return err
	}
	pipe := r.rdb.TxPipeline()
	for _, h := range hashes {
		pipe.Del(ctx, r.k("sess", h))
	}
	pipe.Del(ctx, r.k("usess", userID))
	_, err = pipe.Exec(ctx)
	return err
}

func (r *Redis) CreateAPIToken(ctx context.Context, t *APIToken) error {
	ok, err := r.rdb.SetNX(ctx, r.k("tokh", t.TokenHash), t.ID, 0).Result()
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	pipe := r.rdb.TxPipeline()
	key := r.k("tok", t.ID)
	pipe.HSet(ctx, key, "hash", t.TokenHash, "user", t.UserID, "name", t.Name,
		"created", msStr(t.CreatedAt), "expires", msStr(t.ExpiresAt), "used", msStr(t.LastUsed))
	if !t.ExpiresAt.IsZero() {
		pipe.PExpireAt(ctx, key, t.ExpiresAt)
		pipe.PExpireAt(ctx, r.k("tokh", t.TokenHash), t.ExpiresAt)
	}
	pipe.SAdd(ctx, r.k("utok", t.UserID), t.ID)
	_, err = pipe.Exec(ctx)
	return err
}

func (r *Redis) tokenByID(ctx context.Context, id string) (*APIToken, error) {
	h, err := r.rdb.HGetAll(ctx, r.k("tok", id)).Result()
	if err != nil {
		return nil, err
	}
	if len(h) == 0 {
		return nil, ErrNotFound
	}
	return &APIToken{ID: id, TokenHash: h["hash"], UserID: h["user"], Name: h["name"],
		CreatedAt: parseMS(h["created"]), ExpiresAt: parseMS(h["expires"]), LastUsed: parseMS(h["used"])}, nil
}

func (r *Redis) APITokenByHash(ctx context.Context, tokenHash string, now time.Time) (*APIToken, error) {
	id, err := r.rdb.Get(ctx, r.k("tokh", tokenHash)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t, err := r.tokenByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
		return nil, ErrNotFound
	}
	return t, nil
}

func (r *Redis) ListAPITokens(ctx context.Context, userID string) ([]*APIToken, error) {
	ids, err := r.rdb.SMembers(ctx, r.k("utok", userID)).Result()
	if err != nil {
		return nil, err
	}
	var out []*APIToken
	for _, id := range ids {
		t, err := r.tokenByID(ctx, id)
		if errors.Is(err, ErrNotFound) {
			r.rdb.SRem(ctx, r.k("utok", userID), id)
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (r *Redis) DeleteAPIToken(ctx context.Context, id, userID string) error {
	t, err := r.tokenByID(ctx, id)
	if err != nil {
		return err
	}
	if t.UserID != userID {
		return ErrNotFound
	}
	pipe := r.rdb.TxPipeline()
	pipe.Del(ctx, r.k("tok", id), r.k("tokh", t.TokenHash))
	pipe.SRem(ctx, r.k("utok", userID), id)
	_, err = pipe.Exec(ctx)
	return err
}

// deleteUserTokensScript revokes a user's tokens atomically. Only the IDs it
// read are removed from the user's set, so a token created concurrently stays
// listed (and revocable) instead of becoming a hidden, working token.
var deleteUserTokensScript = redis.NewScript(`
local p = ARGV[1]
local set = p .. 'utok:' .. ARGV[2]
for _, id in ipairs(redis.call('SMEMBERS', set)) do
  local key = p .. 'tok:' .. id
  local hash = redis.call('HGET', key, 'hash')
  redis.call('DEL', key)
  if hash then redis.call('DEL', p .. 'tokh:' .. hash) end
  redis.call('SREM', set, id)
end
return 0
`)

func (r *Redis) DeleteUserTokens(ctx context.Context, userID string) error {
	return deleteUserTokensScript.Run(ctx, r.rdb, nil, r.prefix, userID).Err()
}

func (r *Redis) TouchAPIToken(ctx context.Context, id string, now time.Time) error {
	return touchScript.Run(ctx, r.rdb, []string{r.k("tok", id)}, msStr(now)).Err()
}

// Only update an existing key, so an expired token is not resurrected
// without a TTL.
var touchScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 then redis.call('HSET', KEYS[1], 'used', ARGV[1]) end
return 0
`)

func (r *Redis) Ping(ctx context.Context) error { return r.rdb.Ping(ctx).Err() }
func (r *Redis) Close() error                   { return r.rdb.Close() }
