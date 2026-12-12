package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/store"
)

type ctxKey struct{}

// principal is the authenticated caller, if any.
type principal struct {
	User    *store.User
	Session *store.Session  // set for browser sessions
	Token   *store.APIToken // set for bearer-token API calls
}

func principalFrom(r *http.Request) *principal {
	p, _ := r.Context().Value(ctxKey{}).(*principal)
	return p
}

func currentUser(r *http.Request) *store.User {
	if p := principalFrom(r); p != nil {
		return p.User
	}
	return nil
}

func (s *Server) cookieName() string {
	if s.cfg.CookieSecure {
		return "__Host-ephemshare_session" // Secure, Path=/, no Domain
	}
	return "ephemshare_session"
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// withPrincipal resolves the bearer token or session cookie.
func (s *Server) withPrincipal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		now := s.now()
		if tok := bearerToken(r); tok != "" {
			if !isAPI(r) {
				s.error(w, r, http.StatusBadRequest, "bearer tokens are only accepted by the API")
				return
			}
			t, err := s.store.APITokenByHash(ctx, secure.Hash(tok), now)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				s.internal(w, r, err)
				return
			}
			var u *store.User
			if err == nil {
				u, err = s.store.UserByID(ctx, t.UserID)
			}
			if err != nil || u.Disabled {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				s.error(w, r, http.StatusUnauthorized, "invalid or expired API token")
				return
			}
			if err := s.store.TouchAPIToken(ctx, t.ID, now); err != nil {
				s.log.Warn("touch api token", "error", err)
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, ctxKey{}, &principal{User: u, Token: t})))
			return
		}
		if c, err := r.Cookie(s.cookieName()); err == nil && tokenRe.MatchString(c.Value) {
			sess, err := s.store.SessionByHash(ctx, secure.Hash(c.Value), now)
			if err == nil {
				u, err := s.store.UserByID(ctx, sess.UserID)
				if err == nil && !u.Disabled {
					ctx = context.WithValue(ctx, ctxKey{}, &principal{User: u, Session: sess})
				} else {
					_ = s.store.DeleteSession(ctx, sess.TokenHash)
					s.clearCookie(w)
				}
			} else if errors.Is(err, store.ErrNotFound) {
				s.clearCookie(w)
			} else {
				s.internal(w, r, err)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, sess *store.Session) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: token, Path: "/", Expires: sess.ExpiresAt,
		MaxAge: int(sess.ExpiresAt.Sub(s.now()).Seconds()), HttpOnly: true, Secure: s.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
}

// startSession creates a fresh session (never reusing a previous token, to
// prevent session fixation) and sets the cookie.
func (s *Server) startSession(ctx context.Context, w http.ResponseWriter, u *store.User) error {
	token := secure.Token()
	now := s.now()
	sess := &store.Session{TokenHash: secure.Hash(token), UserID: u.ID, CSRFToken: secure.Token(),
		CreatedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.SessionTTL).UTC()}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return err
	}
	s.setSessionCookie(w, token, sess)
	return nil
}

// csrfOK checks the synchronizer token (form field or X-CSRF-Token header)
// for session-authenticated unsafe requests. It is defence in depth on top
// of http.CrossOriginProtection.
func csrfOK(r *http.Request) bool {
	p := principalFrom(r)
	if p == nil || p.Session == nil {
		return true
	}
	got := r.Header.Get("X-CSRF-Token")
	if got == "" && !isAPI(r) {
		got = r.PostFormValue("csrf")
	}
	return got != "" && secure.Equal(got, p.Session.CSRFToken)
}

// requireUser guards page handlers: it requires a login, enforces CSRF on
// POST, and sends users who must change their password to /account.
func (s *Server) requireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r)
		if p == nil || p.Session == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			s.error(w, r, http.StatusUnauthorized, "Please sign in.")
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if !csrfOK(r) {
				s.error(w, r, http.StatusForbidden, "Your session form token is invalid. Reload the page and try again.")
				return
			}
		}
		if p.User.MustChangePassword && !mustChangeAllowed(r) {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		h(w, r)
	}
}

func mustChangeAllowed(r *http.Request) bool {
	switch r.Pattern {
	case "GET /account", "POST /account/password", "POST /logout":
		return true
	}
	return false
}

func (s *Server) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r).Role != store.RoleAdmin {
			s.notFound(w, r) // do not reveal admin routes
			return
		}
		h(w, r)
	})
}

// apiRequireUser guards API handlers that need an account.
func (s *Server) apiRequireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r)
		if p == nil {
			s.error(w, r, http.StatusUnauthorized, "authentication required")
			return
		}
		if !s.apiUserOK(w, r) {
			return
		}
		h(w, r)
	}
}

// apiUserOK applies CSRF and password-change checks for an authenticated
// API caller. It writes the error response and returns false on failure.
func (s *Server) apiUserOK(w http.ResponseWriter, r *http.Request) bool {
	p := principalFrom(r)
	if p == nil {
		return true
	}
	if r.Method != http.MethodGet && !csrfOK(r) {
		s.error(w, r, http.StatusForbidden, "missing or invalid X-CSRF-Token header")
		return false
	}
	if p.User.MustChangePassword {
		s.error(w, r, http.StatusForbidden, "password change required: sign in to the web UI")
		return false
	}
	return true
}
