package store

import (
	"context"
	"crypto/subtle"
	"sort"
	"sync"
	"time"
)

// Memory is an in-process Store. Everything is lost on restart, and it only
// works for a single instance.
type Memory struct {
	mu        sync.Mutex
	secrets   map[string]*Secret // by ID
	byLink    map[string]string  // link hash -> ID
	byReceipt map[string]string  // receipt hash -> ID
	users     map[string]*User
	sessions  map[string]*Session
	tokens    map[string]*APIToken // by ID
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		secrets:   map[string]*Secret{},
		byLink:    map[string]string{},
		byReceipt: map[string]string{},
		users:     map[string]*User{},
		sessions:  map[string]*Session{},
		tokens:    map[string]*APIToken{},
	}
}

func copySecret(s *Secret, withCiphertext bool) *Secret {
	c := *s
	c.Ciphertext = nil
	if withCiphertext && s.Ciphertext != nil {
		c.Ciphertext = append([]byte(nil), s.Ciphertext...)
	}
	return &c
}

func (m *Memory) CreateSecret(_ context.Context, s *Secret) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.secrets[s.ID]; ok {
		return ErrConflict
	}
	if _, ok := m.byLink[s.LinkHash]; ok {
		return ErrConflict
	}
	if _, ok := m.byReceipt[s.ReceiptHash]; ok {
		return ErrConflict
	}
	m.secrets[s.ID] = copySecret(s, true)
	m.byLink[s.LinkHash] = s.ID
	m.byReceipt[s.ReceiptHash] = s.ID
	return nil
}

func (m *Memory) RevealSecret(_ context.Context, linkHash, authHash string, maxAttempts int, now time.Time) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byLink[linkHash]
	if !ok {
		return nil, 0, ErrNotFound
	}
	s := m.secrets[id]
	if s.Ciphertext == nil || !now.Before(s.ExpiresAt) {
		return nil, 0, ErrNotFound
	}
	if subtle.ConstantTimeCompare([]byte(s.AuthHash), []byte(authHash)) != 1 {
		if !s.Passphrase {
			return nil, 0, ErrNotFound
		}
		s.FailedAttempt++
		remaining := maxAttempts - s.FailedAttempt
		if remaining <= 0 {
			s.Ciphertext = nil
			s.BurnedAt = now
			remaining = 0
		}
		return nil, remaining, ErrUnauthorized
	}
	ct := s.Ciphertext
	s.Ciphertext = nil
	s.ViewedAt = now
	return ct, 0, nil
}

func (m *Memory) SecretByReceipt(_ context.Context, receiptHash string) (*Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byReceipt[receiptHash]
	if !ok {
		return nil, ErrNotFound
	}
	return copySecret(m.secrets[id], false), nil
}

func (m *Memory) burn(s *Secret, now time.Time) error {
	if s.Ciphertext == nil || !now.Before(s.ExpiresAt) {
		return ErrNotFound
	}
	s.Ciphertext = nil
	s.BurnedAt = now
	return nil
}

func (m *Memory) BurnByReceipt(_ context.Context, receiptHash string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byReceipt[receiptHash]
	if !ok {
		return ErrNotFound
	}
	return m.burn(m.secrets[id], now)
}

func (m *Memory) BurnByOwner(_ context.Context, id, ownerID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.secrets[id]
	if !ok || ownerID == "" || s.OwnerID != ownerID {
		return ErrNotFound
	}
	return m.burn(s, now)
}

func (m *Memory) SecretsByOwner(_ context.Context, ownerID string, limit int) ([]*Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Secret
	for _, s := range m.secrets {
		if ownerID != "" && s.OwnerID == ownerID {
			out = append(out, copySecret(s, false))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) Purge(_ context.Context, now time.Time, retention time.Duration) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, s := range m.secrets {
		if !now.Before(s.ExpiresAt) && s.Ciphertext != nil {
			s.Ciphertext = nil
			n++
		}
		if now.Sub(s.ExpiresAt) > retention {
			delete(m.secrets, id)
			delete(m.byLink, s.LinkHash)
			delete(m.byReceipt, s.ReceiptHash)
			n++
		}
	}
	for h, s := range m.sessions {
		if !now.Before(s.ExpiresAt) {
			delete(m.sessions, h)
		}
	}
	for id, t := range m.tokens {
		if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
			delete(m.tokens, id)
		}
	}
	return n, nil
}

func (m *Memory) CreateUser(_ context.Context, u *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[u.ID]; ok {
		return ErrConflict
	}
	for _, o := range m.users {
		if o.Username == u.Username {
			return ErrConflict
		}
	}
	c := *u
	m.users[u.ID] = &c
	return nil
}

func (m *Memory) UserByID(_ context.Context, id string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := *u
	return &c, nil
}

func (m *Memory) UserByName(_ context.Context, username string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			c := *u
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListUsers(_ context.Context) ([]*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*User, 0, len(m.users))
	for _, u := range m.users {
		c := *u
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (m *Memory) UpdateUser(_ context.Context, u *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.users[u.ID]
	if !ok {
		return ErrNotFound
	}
	c := *u
	c.Username = old.Username
	c.CreatedAt = old.CreatedAt
	m.users[u.ID] = &c
	return nil
}

func (m *Memory) CountUsers(_ context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.users), nil
}

func (m *Memory) CreateSession(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[s.TokenHash]; ok {
		return ErrConflict
	}
	c := *s
	m.sessions[s.TokenHash] = &c
	return nil
}

func (m *Memory) SessionByHash(_ context.Context, tokenHash string, now time.Time) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[tokenHash]
	if !ok || !now.Before(s.ExpiresAt) {
		return nil, ErrNotFound
	}
	c := *s
	return &c, nil
}

func (m *Memory) DeleteSession(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, tokenHash)
	return nil
}

func (m *Memory) DeleteUserSessions(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, h)
		}
	}
	return nil
}

func (m *Memory) CreateAPIToken(_ context.Context, t *APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tokens[t.ID]; ok {
		return ErrConflict
	}
	for _, o := range m.tokens {
		if o.TokenHash == t.TokenHash {
			return ErrConflict
		}
	}
	c := *t
	m.tokens[t.ID] = &c
	return nil
}

func (m *Memory) APITokenByHash(_ context.Context, tokenHash string, now time.Time) (*APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.TokenHash == tokenHash {
			if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
				return nil, ErrNotFound
			}
			c := *t
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListAPITokens(_ context.Context, userID string) ([]*APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*APIToken
	for _, t := range m.tokens {
		if t.UserID == userID {
			c := *t
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) DeleteAPIToken(_ context.Context, id, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[id]
	if !ok || t.UserID != userID {
		return ErrNotFound
	}
	delete(m.tokens, id)
	return nil
}

func (m *Memory) DeleteUserTokens(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, t := range m.tokens {
		if t.UserID == userID {
			delete(m.tokens, id)
		}
	}
	return nil
}

func (m *Memory) TouchAPIToken(_ context.Context, id string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.tokens[id]; ok {
		t.LastUsed = now
	}
	return nil
}

func (m *Memory) Ping(context.Context) error { return nil }
func (m *Memory) Close() error               { return nil }
