package server

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/ephemshare/internal/auth"
	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/store"
	"github.com/pcmerc/ephemshare/web"
)

var pageNames = []string{"create", "reveal", "receipt", "login", "account", "secrets", "users", "error"}

func parsePages() (map[string]*template.Template, error) {
	funcs := template.FuncMap{
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"bytes": func(n int) string {
			if n < 1024 {
				return strconv.Itoa(n) + " B"
			}
			return fmt.Sprintf("%.1f KiB", float64(n)/1024)
		},
	}
	pages := map[string]*template.Template{}
	for _, name := range pageNames {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(web.Templates, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		pages[name] = t
	}
	return pages, nil
}

// view is the data every page template receives.
type view struct {
	Page    string
	User    *store.User
	CSRF    string
	Error   string
	Notice  string
	Data    map[string]any
	Version string
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, data map[string]any) {
	v := view{Page: page, Data: data}
	if p := principalFrom(r); p != nil && p.Session != nil {
		v.User, v.CSRF = p.User, p.Session.CSRFToken
	}
	if e, ok := data["Error"].(string); ok {
		v.Error = e
	}
	if n, ok := data["Notice"].(string); ok {
		v.Notice = n
	}
	var buf bytes.Buffer
	if err := s.pages[page].Execute(&buf, v); err != nil {
		s.log.Error("render", "page", page, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

type ttlOption struct {
	Seconds  int64
	Label    string
	Selected bool
}

var ttlChoices = []struct {
	d     time.Duration
	label string
}{
	{5 * time.Minute, "5 minutes"}, {time.Hour, "1 hour"}, {24 * time.Hour, "1 day"},
	{3 * 24 * time.Hour, "3 days"}, {7 * 24 * time.Hour, "7 days"}, {30 * 24 * time.Hour, "30 days"},
	{90 * 24 * time.Hour, "90 days"},
}

func (s *Server) ttlOptions(u *store.User) []ttlOption {
	maxTTL := s.maxTTL(u)
	def := min(s.cfg.DefaultTTL, maxTTL)
	var out []ttlOption
	found := false
	for _, c := range ttlChoices {
		if c.d > maxTTL {
			break
		}
		o := ttlOption{Seconds: int64(c.d.Seconds()), Label: c.label, Selected: c.d == def}
		found = found || o.Selected
		out = append(out, o)
	}
	if !found {
		out = append(out, ttlOption{Seconds: int64(def.Seconds()), Label: def.String(), Selected: true})
	}
	return out
}

func (s *Server) pageCreate(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u != nil && u.MustChangePassword {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "create", map[string]any{
		"CanCreate": s.canCreate(u), "TTLs": s.ttlOptions(u), "MaxBytes": s.cfg.MaxSecretBytes,
	})
}

func (s *Server) pageReveal(w http.ResponseWriter, r *http.Request) {
	// The page never touches the store: the secret is only fetched (and
	// consumed) when the recipient clicks Reveal, so link previews and
	// scanners cannot burn it.
	if !linkIDRe.MatchString(r.PathValue("id")) {
		s.notFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "reveal", map[string]any{"ID": r.PathValue("id")})
}

func (s *Server) pageReceipt(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "receipt", nil)
}

func (s *Server) pageLogin(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login", nil)
}

const badLogin = "Invalid username or password."

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.loginIP) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	username := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	password := r.PostFormValue("password")
	fail := func(msg string) {
		s.render(w, r, http.StatusUnauthorized, "login", map[string]any{"Error": msg, "Username": username})
	}
	if !usernameRe.MatchString(username) || password == "" {
		_ = auth.VerifyPassword("", password)
		fail(badLogin)
		return
	}
	if !s.loginUser.allow(rateKey(clientIP(r, s.cfg.TrustedProxies))+"|"+username) || !s.loginAccount.allow(username) {
		w.Header().Set("Retry-After", "60")
		s.render(w, r, http.StatusTooManyRequests, "login", map[string]any{"Error": "Too many attempts for this account. Wait a minute and try again.", "Username": username})
		return
	}
	u, err := s.store.UserByName(r.Context(), username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	hash := ""
	if u != nil && !u.Disabled {
		hash = u.PasswordHash
	}
	if err := auth.VerifyPassword(hash, password); err != nil {
		s.log.Info("login failed", "ip", clientIP(r, s.cfg.TrustedProxies).String())
		fail(badLogin)
		return
	}
	if auth.NeedsRehash(u.PasswordHash) {
		if h, err := auth.HashPassword(password); err == nil {
			u.PasswordHash = h
			_ = s.store.UpdateUser(r.Context(), u)
		}
	}
	if err := s.startSession(r.Context(), w, u); err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Info("login", "user", u.Username)
	if u.MustChangePassword {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r); p != nil && p.Session != nil {
		if err := s.store.DeleteSession(r.Context(), p.Session.TokenHash); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	s.clearCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) accountData(r *http.Request, extra map[string]any) (map[string]any, error) {
	tokens, err := s.store.ListAPITokens(r.Context(), currentUser(r).ID)
	if err != nil {
		return nil, err
	}
	data := map[string]any{"Tokens": tokens, "MinPassword": auth.MinPasswordLen}
	for k, v := range extra {
		data[k] = v
	}
	return data, nil
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, status int, extra map[string]any) {
	data, err := s.accountData(r, extra)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, status, "account", data)
}

func (s *Server) pageAccount(w http.ResponseWriter, r *http.Request) {
	var extra map[string]any
	if r.URL.Query().Get("changed") == "1" {
		extra = map[string]any{"Notice": "Your password has been changed. Other sessions were signed out and your API tokens were revoked."}
	}
	s.renderAccount(w, r, http.StatusOK, extra)
}

func (s *Server) postPassword(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.loginIP) {
		return
	}
	u := currentUser(r)
	cur, next, confirm := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("confirm")
	if err := auth.VerifyPassword(u.PasswordHash, cur); err != nil {
		s.renderAccount(w, r, http.StatusBadRequest, map[string]any{"Error": "Your current password is incorrect."})
		return
	}
	if next != confirm {
		s.renderAccount(w, r, http.StatusBadRequest, map[string]any{"Error": "The new passwords do not match."})
		return
	}
	if err := auth.ValidatePassword(next); err != nil {
		s.renderAccount(w, r, http.StatusBadRequest, map[string]any{"Error": strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."})
		return
	}
	if next == cur {
		s.renderAccount(w, r, http.StatusBadRequest, map[string]any{"Error": "Choose a password different from the current one."})
		return
	}
	hash, err := auth.HashPassword(next)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	u.PasswordHash, u.MustChangePassword = hash, false
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		s.internal(w, r, err)
		return
	}
	// Sign out every other session and revoke API tokens (a password change
	// is often a response to a suspected compromise), then start a fresh
	// session here.
	if err := s.store.DeleteUserSessions(r.Context(), u.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.store.DeleteUserTokens(r.Context(), u.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.startSession(r.Context(), w, u); err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Info("password changed", "user", u.Username)
	http.Redirect(w, r, "/account?changed=1", http.StatusSeeOther)
}

var tokenExpiries = map[string]time.Duration{"30": 30 * 24 * time.Hour, "90": 90 * 24 * time.Hour, "365": 365 * 24 * time.Hour, "never": 0}

func (s *Server) postCreateToken(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	exp, ok := tokenExpiries[r.PostFormValue("expires")]
	if name == "" || utf8.RuneCountInString(name) > 100 || !ok {
		s.renderAccount(w, r, http.StatusBadRequest, map[string]any{"Error": "Give the token a name (up to 100 characters) and an expiry."})
		return
	}
	existing, err := s.store.ListAPITokens(r.Context(), u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if len(existing) >= 20 {
		s.renderAccount(w, r, http.StatusBadRequest, map[string]any{"Error": "You can have at most 20 API tokens. Delete one first."})
		return
	}
	raw := "ephemshare_" + secure.Token()
	now := s.now().UTC()
	t := &store.APIToken{ID: secure.ID(), TokenHash: secure.Hash(raw), UserID: u.ID, Name: name, CreatedAt: now}
	if exp > 0 {
		t.ExpiresAt = now.Add(exp)
	}
	if err := s.store.CreateAPIToken(r.Context(), t); err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Info("api token created", "user", u.Username)
	s.renderAccount(w, r, http.StatusOK, map[string]any{"NewToken": raw})
}

func (s *Server) postDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !rowIDRe.MatchString(id) {
		s.notFound(w, r)
		return
	}
	err := s.store.DeleteAPIToken(r.Context(), id, currentUser(r).ID)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) pageSecrets(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.SecretsByOwner(r.Context(), currentUser(r).ID, 200)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	rows := make([]receiptResponse, 0, len(list))
	for _, sec := range list {
		rows = append(rows, s.receiptOf(sec, true))
	}
	s.render(w, r, http.StatusOK, "secrets", map[string]any{"Secrets": rows})
}

func (s *Server) postBurnOwned(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !rowIDRe.MatchString(id) {
		s.notFound(w, r)
		return
	}
	err := s.store.BurnByOwner(r.Context(), id, currentUser(r).ID, s.now())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/secrets", http.StatusSeeOther)
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, extra map[string]any) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	data := map[string]any{"Users": users}
	for k, v := range extra {
		data[k] = v
	}
	s.render(w, r, status, "users", data)
}

func (s *Server) pageUsers(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, http.StatusOK, nil)
}

func (s *Server) postCreateUser(w http.ResponseWriter, r *http.Request) {
	username := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	role := r.PostFormValue("role")
	if !usernameRe.MatchString(username) {
		s.renderUsers(w, r, http.StatusBadRequest, map[string]any{"Error": "Usernames are 2–63 characters: lower-case letters, digits, dot, dash or underscore."})
		return
	}
	if role != store.RoleUser && role != store.RoleAdmin {
		s.renderUsers(w, r, http.StatusBadRequest, map[string]any{"Error": "Choose a role."})
		return
	}
	pw := auth.RandomPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	err = s.store.CreateUser(r.Context(), &store.User{ID: secure.ID(), Username: username, PasswordHash: hash, Role: role,
		MustChangePassword: true, CreatedAt: s.now().UTC()})
	if errors.Is(err, store.ErrConflict) {
		s.renderUsers(w, r, http.StatusConflict, map[string]any{"Error": "That username is taken."})
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Info("user created", "admin", currentUser(r).Username, "user", username, "role", role)
	s.renderUsers(w, r, http.StatusOK, map[string]any{"TempUser": username, "TempPassword": pw})
}

func (s *Server) adminTarget(w http.ResponseWriter, r *http.Request) *store.User {
	id := r.PathValue("id")
	if !rowIDRe.MatchString(id) {
		s.notFound(w, r)
		return nil
	}
	u, err := s.store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	}
	if err != nil {
		s.internal(w, r, err)
		return nil
	}
	return u
}

func (s *Server) postResetUser(w http.ResponseWriter, r *http.Request) {
	u := s.adminTarget(w, r)
	if u == nil {
		return
	}
	if u.ID == currentUser(r).ID {
		s.renderUsers(w, r, http.StatusBadRequest, map[string]any{"Error": "Change your own password on the Account page."})
		return
	}
	pw := auth.RandomPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	u.PasswordHash, u.MustChangePassword = hash, true
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.store.DeleteUserSessions(r.Context(), u.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.store.DeleteUserTokens(r.Context(), u.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Info("password reset", "admin", currentUser(r).Username, "user", u.Username)
	s.renderUsers(w, r, http.StatusOK, map[string]any{"TempUser": u.Username, "TempPassword": pw})
}

func (s *Server) postToggleUser(w http.ResponseWriter, r *http.Request) {
	u := s.adminTarget(w, r)
	if u == nil {
		return
	}
	if u.ID == currentUser(r).ID {
		s.renderUsers(w, r, http.StatusBadRequest, map[string]any{"Error": "You cannot disable your own account."})
		return
	}
	u.Disabled = !u.Disabled
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		s.internal(w, r, err)
		return
	}
	if u.Disabled {
		if err := s.store.DeleteUserSessions(r.Context(), u.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	s.log.Info("user toggled", "admin", currentUser(r).Username, "user", u.Username, "disabled", u.Disabled)
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}
