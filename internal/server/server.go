// Package server implements ephemshare's HTTP server: the JSON API, the web
// pages and the account and admin screens.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/pcmerc/ephemshare/internal/auth"
	"github.com/pcmerc/ephemshare/internal/config"
	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/store"
	"github.com/pcmerc/ephemshare/web"
)

// Server is the HTTP application.
type Server struct {
	cfg   *config.Config
	store store.Store
	log   *slog.Logger
	now   func() time.Time
	pages map[string]*template.Template

	writeLimit   *limiter // create, burn
	readLimit    *limiter // reveal, receipt status
	loginIP      *limiter // any login attempt from one IP
	loginUser    *limiter // one account from one IP
	loginAccount *limiter // one account from all IPs together
}

// New builds a Server.
func New(cfg *config.Config, st store.Store, log *slog.Logger) (*Server, error) {
	pages, err := parsePages()
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg: cfg, store: st, log: log, now: time.Now, pages: pages,
		writeLimit: newLimiter(cfg.RateLimit, max(cfg.RateLimit/3, 5)),
		readLimit:  newLimiter(cfg.RateLimit*2, max(cfg.RateLimit/2, 10)),
		loginIP:    newLimiter(10, 5),
		// Per account and IP, so a stranger cannot lock someone out of
		// sign-in from a single address; plus a looser cap per account so
		// guessing spread across many addresses stays slow.
		loginUser:    newLimiter(5, 5),
		loginAccount: newLimiter(30, 30),
	}, nil
}

var (
	linkIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	tokenRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	rowIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
)

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	static, _ := fs.Sub(web.Static, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", staticHandler(http.FileServerFS(static))))
	mux.HandleFunc("GET /healthz", s.healthz)

	// Pages.
	mux.HandleFunc("GET /{$}", s.pageCreate)
	mux.HandleFunc("GET /s/{id}", s.pageReveal)
	mux.HandleFunc("GET /r", s.pageReceipt)
	mux.HandleFunc("GET /login", s.pageLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("POST /logout", s.requireUser(s.postLogout))
	mux.HandleFunc("GET /account", s.requireUser(s.pageAccount))
	mux.HandleFunc("POST /account/password", s.requireUser(s.postPassword))
	mux.HandleFunc("POST /account/tokens", s.requireUser(s.postCreateToken))
	mux.HandleFunc("POST /account/tokens/{id}/delete", s.requireUser(s.postDeleteToken))
	mux.HandleFunc("GET /secrets", s.requireUser(s.pageSecrets))
	mux.HandleFunc("POST /secrets/{id}/burn", s.requireUser(s.postBurnOwned))
	mux.HandleFunc("GET /admin/users", s.requireAdmin(s.pageUsers))
	mux.HandleFunc("POST /admin/users", s.requireAdmin(s.postCreateUser))
	mux.HandleFunc("POST /admin/users/{id}/reset", s.requireAdmin(s.postResetUser))
	mux.HandleFunc("POST /admin/users/{id}/toggle", s.requireAdmin(s.postToggleUser))

	// JSON API.
	mux.HandleFunc("GET /api/v1/config", s.apiConfig)
	mux.HandleFunc("POST /api/v1/secrets", s.apiCreate)
	mux.HandleFunc("POST /api/v1/reveal", s.apiReveal)
	mux.HandleFunc("POST /api/v1/receipt", s.apiReceipt)
	mux.HandleFunc("POST /api/v1/receipt/burn", s.apiReceiptBurn)
	mux.HandleFunc("GET /api/v1/me/secrets", s.apiRequireUser(s.apiMySecrets))
	mux.HandleFunc("POST /api/v1/me/secrets/{id}/burn", s.apiRequireUser(s.apiBurnOwned))

	mux.HandleFunc("/", s.notFound)

	// Cross-origin protection rejects unsafe cross-site requests using
	// Sec-Fetch-Site / Origin, covering forms, fetch and login CSRF. Bearer
	// API requests carry no ambient credentials, so they are exempt.
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.error(w, r, http.StatusForbidden, "cross-origin request rejected")
	}))
	var h http.Handler = recordPattern(mux)
	h = s.withPrincipal(h)
	h = bearerBypass(cop, h)
	h = s.securityHeaders(h)
	h = s.logRequests(h)
	h = s.recoverPanics(h)
	return h
}

func bearerBypass(cop *http.CrossOriginProtection, next http.Handler) http.Handler {
	protected := cop.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bearerToken(r) != "" {
			r.Header.Del("Cookie") // a bearer request never uses the session
			next.ServeHTTP(w, r)
			return
		}
		protected.ServeHTTP(w, r)
	})
}

func staticHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") || r.URL.Path == "" {
			http.NotFound(w, r) // no directory listings
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; " +
	"require-trusted-types-for 'script'; trusted-types 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		h.Set("Cache-Control", "no-store")
		if s.cfg.CookieSecure {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

type patternKey struct{}

// recordPattern copies the matched route pattern (which ServeMux sets on the
// request it receives, a copy made by inner middleware) to logRequests.
func recordPattern(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r)
		if p, ok := r.Context().Value(patternKey{}).(*string); ok {
			*p = r.Pattern
		}
	})
}

// logRequests logs the route pattern, never the raw path: paths can contain
// secret link IDs.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		var route string
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), patternKey{}, &route)))
		if route == "" {
			route = r.Method + " (unmatched)"
		}
		s.log.Info("request", "route", route, "status", sw.status, "duration", time.Since(start).Round(time.Microsecond),
			"ip", clientIP(r, s.cfg.TrustedProxies).String())
	})
}

func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "error", fmt.Sprint(v))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Error("health check failed", "error", err)
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

// isAPI reports whether r targets the JSON API.
func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

func (s *Server) error(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if isAPI(r) {
		writeJSON(w, status, map[string]any{"error": msg})
		return
	}
	s.render(w, r, status, "error", map[string]any{"Status": status, "Message": msg})
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal error", "route", r.Pattern, "error", err)
	s.error(w, r, http.StatusInternalServerError, "Something went wrong. Please try again.")
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.error(w, r, http.StatusNotFound, "Page not found.")
}

// Purge runs the expiry job until ctx is cancelled.
func (s *Server) Purge(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		n, err := s.store.Purge(ctx, s.now(), s.cfg.ReceiptRetention)
		if err != nil && !errors.Is(err, context.Canceled) {
			s.log.Error("purge failed", "error", err)
		} else if n > 0 {
			s.log.Debug("purged expired secrets", "count", n)
		}
		for _, l := range []*limiter{s.writeLimit, s.readLimit, s.loginIP, s.loginUser, s.loginAccount} {
			l.cleanup()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Bootstrap creates the first administrator when the store has no users.
// The generated password is returned so the caller can show it once.
func (s *Server) Bootstrap(ctx context.Context, username string) (string, error) {
	if username == "" {
		return "", nil
	}
	n, err := s.store.CountUsers(ctx)
	if err != nil || n > 0 {
		return "", err
	}
	if !usernameRe.MatchString(username) {
		return "", fmt.Errorf("invalid bootstrap admin username %q", username)
	}
	pw := auth.RandomPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", err
	}
	err = s.store.CreateUser(ctx, &store.User{
		ID: secure.ID(), Username: username, PasswordHash: hash, Role: store.RoleAdmin,
		MustChangePassword: true, CreatedAt: s.now().UTC(),
	})
	if errors.Is(err, store.ErrConflict) {
		return "", nil // another instance won the race
	}
	return pw, err
}

// ListenAndServe serves until ctx is cancelled, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	errc := make(chan error, 1)
	go func() {
		s.log.Info("listening", "addr", s.cfg.Listen, "tls", s.cfg.TLSCert != "", "db", s.cfg.DBDriver)
		if s.cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(s.cfg.TLSCert, s.cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
