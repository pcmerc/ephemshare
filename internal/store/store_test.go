package store_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/store"
)

const retention = 24 * time.Hour

// backends returns every store to test. MySQL and PostgreSQL run only when
// EPHEMSHARE_TEST_MYSQL_DSN / EPHEMSHARE_TEST_POSTGRES_DSN are set. Redis uses
// miniredis unless EPHEMSHARE_TEST_REDIS_URL is set.
func backends(t *testing.T) map[string]func(t *testing.T) store.Store {
	t.Helper()
	b := map[string]func(t *testing.T) store.Store{
		"memory": func(t *testing.T) store.Store { return store.NewMemory() },
		"sqlite": func(t *testing.T) store.Store {
			s, err := store.OpenSQL(context.Background(), "sqlite", filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"redis": func(t *testing.T) store.Store {
			url := os.Getenv("EPHEMSHARE_TEST_REDIS_URL") // a real server; else miniredis
			if url == "" {
				url = "redis://" + miniredis.RunT(t).Addr()
			}
			s, err := store.OpenRedis(context.Background(), url, retention)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
	for name, env := range map[string]string{"mysql": "EPHEMSHARE_TEST_MYSQL_DSN", "postgres": "EPHEMSHARE_TEST_POSTGRES_DSN"} {
		dsn := os.Getenv(env)
		if dsn == "" {
			continue
		}
		b[name] = func(t *testing.T) store.Store {
			s, err := store.OpenSQL(context.Background(), name, dsn)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
	}
	return b
}

func forEach(t *testing.T, fn func(t *testing.T, s store.Store)) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			t.Cleanup(func() { s.Close() })
			fn(t, s)
		})
	}
}

type fixture struct {
	link, receipt, auth string
	sec                 *store.Secret
}

func newSecret(t *testing.T, s store.Store, owner string, ttl time.Duration) fixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	f := fixture{link: secure.LinkID(), receipt: secure.Token(), auth: secure.Token()}
	f.sec = &store.Secret{
		ID: secure.ID(), LinkHash: secure.Hash(f.link), ReceiptHash: secure.Hash(f.receipt), AuthHash: secure.Hash(f.auth),
		Ciphertext: []byte("ciphertext-" + f.link), OwnerID: owner, Passphrase: true, Size: 32,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	if err := s.CreateSecret(context.Background(), f.sec); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRevealOnce(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		f := newSecret(t, s, "", time.Hour)
		now := time.Now()

		if _, _, err := s.RevealSecret(ctx, secure.Hash("nope"), secure.Hash(f.auth), 5, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("unknown link: got %v", err)
		}
		_, rem, err := s.RevealSecret(ctx, f.sec.LinkHash, secure.Hash("wrong"), 5, now)
		if !errors.Is(err, store.ErrUnauthorized) || rem != 4 {
			t.Fatalf("wrong auth: got %v rem=%d", err, rem)
		}
		ct, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 5, now)
		if err != nil || !bytes.Equal(ct, f.sec.Ciphertext) {
			t.Fatalf("reveal: got %q, %v", ct, err)
		}
		if _, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 5, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("second reveal: got %v", err)
		}
		r, err := s.SecretByReceipt(ctx, f.sec.ReceiptHash)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status(now) != store.StatusViewed || r.Ciphertext != nil || r.FailedAttempt != 1 || !r.Passphrase {
			t.Fatalf("receipt after view: %+v", r)
		}
		if err := s.BurnByReceipt(ctx, f.sec.ReceiptHash, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("burn after view: got %v", err)
		}
	})
}

// Without a passphrase a wrong auth token cannot be a typo, so it must not
// count as an attempt: otherwise anyone holding only the link ID could
// destroy the secret.
func TestWrongAuthWithoutPassphrase(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Millisecond)
		f := fixture{link: secure.LinkID(), receipt: secure.Token(), auth: secure.Token()}
		f.sec = &store.Secret{
			ID: secure.ID(), LinkHash: secure.Hash(f.link), ReceiptHash: secure.Hash(f.receipt), AuthHash: secure.Hash(f.auth),
			Ciphertext: []byte("ciphertext-" + f.link), Size: 32, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		if err := s.CreateSecret(ctx, f.sec); err != nil {
			t.Fatal(err)
		}
		for i := range 10 {
			if _, _, err := s.RevealSecret(ctx, f.sec.LinkHash, secure.Hash("wrong"), 5, now); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("wrong auth #%d: got %v", i+1, err)
			}
		}
		r, err := s.SecretByReceipt(ctx, f.sec.ReceiptHash)
		if err != nil || r.Status(now) != store.StatusPending || r.FailedAttempt != 0 {
			t.Fatalf("after wrong auths: %+v, %v", r, err)
		}
		ct, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 5, now)
		if err != nil || !bytes.Equal(ct, f.sec.Ciphertext) {
			t.Fatalf("reveal: got %q, %v", ct, err)
		}
	})
}

func TestAttemptsBurn(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		f := newSecret(t, s, "", time.Hour)
		now := time.Now()
		for i := 2; i >= 0; i-- {
			_, rem, err := s.RevealSecret(ctx, f.sec.LinkHash, secure.Hash("wrong"), 3, now)
			if !errors.Is(err, store.ErrUnauthorized) || rem != i {
				t.Fatalf("attempt: got %v rem=%d want %d", err, rem, i)
			}
		}
		if _, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 3, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("after burn: got %v", err)
		}
		r, _ := s.SecretByReceipt(ctx, f.sec.ReceiptHash)
		if r.Status(now) != store.StatusBurned {
			t.Fatalf("status = %s", r.Status(now))
		}
	})
}

func TestExpiry(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		f := newSecret(t, s, "", time.Minute)
		later := f.sec.ExpiresAt.Add(time.Second)
		if _, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 5, later); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired reveal: got %v", err)
		}
		if err := s.BurnByReceipt(ctx, f.sec.ReceiptHash, later); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired burn: got %v", err)
		}
		r, _ := s.SecretByReceipt(ctx, f.sec.ReceiptHash)
		if r.Status(later) != store.StatusExpired {
			t.Fatalf("status = %s", r.Status(later))
		}
		if _, err := s.Purge(ctx, later, retention); err != nil {
			t.Fatal(err)
		}
		// The ciphertext must be gone after purge even if the record remains.
		// (Redis expires keys by its own clock, which this test cannot move.)
		if _, isRedis := s.(*store.Redis); isRedis {
			return
		}
		if _, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 5, time.Now()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("reveal after purge: got %v", err)
		}
	})
}

func TestPurgeDeletesOldReceipts(t *testing.T) {
	for name, open := range backends(t) {
		if name == "redis" {
			continue // relies on key TTLs, covered by Redis itself
		}
		t.Run(name, func(t *testing.T) {
			s := open(t)
			defer s.Close()
			f := newSecret(t, s, "", time.Minute)
			if _, err := s.Purge(context.Background(), f.sec.ExpiresAt.Add(retention+time.Minute), retention); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SecretByReceipt(context.Background(), f.sec.ReceiptHash); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestConcurrentReveal(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		f := newSecret(t, s, "", time.Hour)
		var (
			wg  sync.WaitGroup
			got atomic.Int32
		)
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := s.RevealSecret(context.Background(), f.sec.LinkHash, f.sec.AuthHash, 5, time.Now()); err == nil {
					got.Add(1)
				}
			}()
		}
		wg.Wait()
		if got.Load() != 1 {
			t.Fatalf("%d concurrent reveals succeeded, want 1", got.Load())
		}
	})
}

func TestOwnerAndBurn(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		owner, other := secure.ID(), secure.ID()
		a := newSecret(t, s, owner, time.Hour)
		time.Sleep(2 * time.Millisecond)
		b := newSecret(t, s, owner, time.Hour)
		newSecret(t, s, other, time.Hour)
		newSecret(t, s, "", time.Hour)

		list, err := s.SecretsByOwner(ctx, owner, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 2 || list[0].ID != b.sec.ID || list[1].ID != a.sec.ID || list[0].Ciphertext != nil {
			t.Fatalf("owner list = %+v", list)
		}
		if l, _ := s.SecretsByOwner(ctx, "", 10); len(l) != 0 {
			t.Fatalf("empty owner listed %d anonymous secrets", len(l))
		}
		now := time.Now()
		if err := s.BurnByOwner(ctx, a.sec.ID, other, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("burn by other owner: %v", err)
		}
		if err := s.BurnByOwner(ctx, a.sec.ID, "", now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("burn by empty owner: %v", err)
		}
		if err := s.BurnByOwner(ctx, a.sec.ID, owner, now); err != nil {
			t.Fatal(err)
		}
		if err := s.BurnByReceipt(ctx, b.sec.ReceiptHash, now); err != nil {
			t.Fatal(err)
		}
		for _, f := range []fixture{a, b} {
			if _, _, err := s.RevealSecret(ctx, f.sec.LinkHash, f.sec.AuthHash, 5, now); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("reveal burned: %v", err)
			}
			r, _ := s.SecretByReceipt(ctx, f.sec.ReceiptHash)
			if r.Status(now) != store.StatusBurned {
				t.Fatalf("status = %s", r.Status(now))
			}
		}
	})
}

func TestUsersSessionsTokens(t *testing.T) {
	forEach(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Millisecond)
		alice := "alice-" + secure.ID()[:8] // unique: real databases persist between runs
		u := &store.User{ID: secure.ID(), Username: alice, PasswordHash: "h1", Role: store.RoleAdmin, MustChangePassword: true, CreatedAt: now}
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateUser(ctx, &store.User{ID: secure.ID(), Username: alice, PasswordHash: "x", Role: store.RoleUser, CreatedAt: now}); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("duplicate user: %v", err)
		}
		got, err := s.UserByName(ctx, alice)
		if err != nil || got.ID != u.ID || got.Role != store.RoleAdmin || !got.MustChangePassword || !got.CreatedAt.Equal(now) {
			t.Fatalf("UserByName = %+v, %v", got, err)
		}
		got.PasswordHash, got.MustChangePassword, got.Disabled = "h2", false, true
		if err := s.UpdateUser(ctx, got); err != nil {
			t.Fatal(err)
		}
		got, _ = s.UserByID(ctx, u.ID)
		if got.PasswordHash != "h2" || got.MustChangePassword || !got.Disabled {
			t.Fatalf("after update: %+v", got)
		}
		if err := s.UpdateUser(ctx, &store.User{ID: "missing"}); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("update missing: %v", err)
		}
		if _, err := s.UserByName(ctx, "bob"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("missing user: %v", err)
		}
		if n, _ := s.CountUsers(ctx); n < 1 {
			t.Fatalf("count = %d", n)
		}
		found := false
		if l, _ := s.ListUsers(ctx); l != nil {
			for _, x := range l {
				found = found || x.ID == u.ID
			}
		}
		if !found {
			t.Fatal("user not listed")
		}

		sess := &store.Session{TokenHash: secure.Hash(secure.Token()), UserID: u.ID, CSRFToken: "csrf", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
		if g, err := s.SessionByHash(ctx, sess.TokenHash, now); err != nil || g.UserID != u.ID || g.CSRFToken != "csrf" {
			t.Fatalf("session = %+v, %v", g, err)
		}
		if _, err := s.SessionByHash(ctx, sess.TokenHash, now.Add(2*time.Hour)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired session: %v", err)
		}
		if err := s.DeleteUserSessions(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SessionByHash(ctx, sess.TokenHash, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("deleted session: %v", err)
		}

		tok := &store.APIToken{ID: secure.ID(), TokenHash: secure.Hash(secure.Token()), UserID: u.ID, Name: "cli", CreatedAt: now}
		if err := s.CreateAPIToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
		if g, err := s.APITokenByHash(ctx, tok.TokenHash, now); err != nil || g.ID != tok.ID {
			t.Fatalf("token = %+v, %v", g, err)
		}
		if err := s.TouchAPIToken(ctx, tok.ID, now); err != nil {
			t.Fatal(err)
		}
		if l, _ := s.ListAPITokens(ctx, u.ID); len(l) != 1 || !l[0].LastUsed.Equal(now) {
			t.Fatalf("token list = %+v", l)
		}
		if err := s.DeleteAPIToken(ctx, tok.ID, "someone-else"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("delete other's token: %v", err)
		}
		if err := s.DeleteAPIToken(ctx, tok.ID, u.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.APITokenByHash(ctx, tok.TokenHash, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("deleted token: %v", err)
		}

		// DeleteUserTokens revokes all of one user's tokens and nobody else's.
		other := &store.APIToken{ID: secure.ID(), TokenHash: secure.Hash(secure.Token()), UserID: "other-" + secure.ID()[:8], Name: "x", CreatedAt: now}
		mine := []*store.APIToken{
			{ID: secure.ID(), TokenHash: secure.Hash(secure.Token()), UserID: u.ID, Name: "a", CreatedAt: now},
			{ID: secure.ID(), TokenHash: secure.Hash(secure.Token()), UserID: u.ID, Name: "b", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		}
		for _, tk := range append(mine, other) {
			if err := s.CreateAPIToken(ctx, tk); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.DeleteUserTokens(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		for _, tk := range mine {
			if _, err := s.APITokenByHash(ctx, tk.TokenHash, now); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("revoked token %s: %v", tk.Name, err)
			}
		}
		if l, _ := s.ListAPITokens(ctx, u.ID); len(l) != 0 {
			t.Fatalf("tokens after DeleteUserTokens = %+v", l)
		}
		if g, err := s.APITokenByHash(ctx, other.TokenHash, now); err != nil || g.ID != other.ID {
			t.Fatalf("other user's token = %+v, %v", g, err)
		}
		if err := s.DeleteUserTokens(ctx, "nobody-"+secure.ID()[:8]); err != nil {
			t.Fatalf("no tokens: %v", err)
		}
	})
}
