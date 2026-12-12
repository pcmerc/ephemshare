package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/ephemshare/internal/auth"
	"github.com/pcmerc/ephemshare/internal/client"
	"github.com/pcmerc/ephemshare/internal/config"
	"github.com/pcmerc/ephemshare/internal/e2e"
	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/store"
)

type env struct {
	t   *testing.T
	srv *Server
	ts  *httptest.Server
	st  *store.Memory
}

func newEnv(t *testing.T, mod func(*config.Config)) *env {
	t.Helper()
	cfg, err := config.Load(func(k string) string {
		if k == "EPHEMSHARE_INSECURE_COOKIES" {
			return "true"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg.RateLimit = 1000
	if mod != nil {
		mod(cfg)
	}
	st := store.NewMemory()
	srv, err := New(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, srv: srv, ts: ts, st: st}
}

// browser returns an HTTP client with a cookie jar that sends same-origin
// fetch metadata like a real browser.
func (e *env) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:           jar,
		Transport:     sameOrigin{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type sameOrigin struct{}

func (sameOrigin) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Sec-Fetch-Site") == "" {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (e *env) postJSON(c *http.Client, path string, body any, hdr map[string]string) (int, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *env) addUser(name, password, role string) *store.User {
	e.t.Helper()
	h, err := auth.HashPassword(password)
	if err != nil {
		e.t.Fatal(err)
	}
	u := &store.User{ID: secure.ID(), Username: name, PasswordHash: h, Role: role, CreatedAt: time.Now()}
	if err := e.st.CreateUser(context.Background(), u); err != nil {
		e.t.Fatal(err)
	}
	return u
}

var csrfRe = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

// login signs in and returns the browser client and its CSRF token.
func (e *env) login(name, password string) (*http.Client, string) {
	e.t.Helper()
	c := e.browser()
	res, err := c.PostForm(e.ts.URL+"/login", url.Values{"username": {name}, "password": {password}})
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("login status %d", res.StatusCode)
	}
	return c, e.csrf(c, "/account")
}

func (e *env) csrf(c *http.Client, path string) string {
	e.t.Helper()
	res, err := c.Get(e.ts.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	m := csrfRe.FindSubmatch(b)
	if m == nil {
		e.t.Fatalf("no CSRF token on %s (status %d)", path, res.StatusCode)
	}
	return string(m[1])
}

func (e *env) newSecret(c *http.Client, hdr map[string]string, ttl int64) (status int, link string, receipt string, out map[string]any) {
	key := e2e.NewKey()
	keys, _ := e2e.Derive(key, "")
	ct, _ := keys.Seal([]byte("s3cr3t"))
	status, out = e.postJSON(c, "/api/v1/secrets", map[string]any{"ciphertext": ct, "auth": keys.Auth, "ttl": ttl}, hdr)
	if status == http.StatusCreated {
		link = (&e2e.Link{Base: e.ts.URL, ID: out["id"].(string), Key: key}).String()
		receipt = out["receipt"].(string)
	}
	return
}

func TestEndToEndWithClient(t *testing.T) {
	e := newEnv(t, nil)
	c := &client.Client{Base: e.ts.URL}
	ctx := context.Background()
	for _, pass := range []string{"", "open sesame"} {
		sent, err := c.Send(ctx, []byte("top secret"), pass, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sent.Link, "#") == false || !strings.Contains(sent.Receipt, "/r#") {
			t.Fatalf("sent = %+v", sent)
		}
		if r, err := c.ReceiptStatus(ctx, sent.Receipt); err != nil || r.Status != store.StatusPending || r.Protected != (pass != "") {
			t.Fatalf("receipt = %+v, %v", r, err)
		}
		if pass != "" {
			if _, err := c.Get(ctx, sent.Link, ""); err != client.ErrNeedPassphrase {
				t.Fatalf("missing passphrase: %v", err)
			}
			_, err := c.Get(ctx, sent.Link, "wrong")
			apiErr, ok := err.(*client.APIError)
			if !ok || apiErr.Status != http.StatusForbidden || apiErr.Remaining == nil || *apiErr.Remaining != 4 {
				t.Fatalf("wrong passphrase: %v", err)
			}
		}
		got, err := c.Get(ctx, sent.Link, pass)
		if err != nil || string(got) != "top secret" {
			t.Fatalf("get = %q, %v", got, err)
		}
		if _, err := c.Get(ctx, sent.Link, pass); err == nil {
			t.Fatal("second get succeeded")
		}
		if r, _ := c.ReceiptStatus(ctx, sent.Receipt); r.Status != store.StatusViewed {
			t.Fatalf("status after view = %s", r.Status)
		}
		if err := c.Burn(ctx, sent.Receipt); err == nil {
			t.Fatal("burned a viewed secret")
		}
	}
}

func TestBurnViaReceipt(t *testing.T) {
	e := newEnv(t, nil)
	c := &client.Client{Base: e.ts.URL}
	ctx := context.Background()
	sent, err := c.Send(ctx, []byte("x"), "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Burn(ctx, sent.Receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, sent.Link, ""); err == nil {
		t.Fatal("burned secret revealed")
	}
}

func TestRevealNeedsKeyDerivedAuth(t *testing.T) {
	e := newEnv(t, nil)
	status, link, _, _ := e.newSecret(e.browser(), nil, 3600)
	if status != http.StatusCreated {
		t.Fatal(status)
	}
	l, _ := e2e.ParseLink(link)
	// Someone who only knows the link ID (e.g. from a proxy log) can neither
	// read it nor, since it has no passphrase, burn it by guessing.
	for range 10 {
		code, _ := e.postJSON(e.browser(), "/api/v1/reveal", map[string]string{"id": l.ID, "auth": secure.Token()}, nil)
		if code != http.StatusNotFound {
			t.Fatalf("status %d", code)
		}
	}
	code, _ := e.postJSON(e.browser(), "/api/v1/reveal", map[string]string{"id": "../../etc/passwd", "auth": secure.Token()}, nil)
	if code != http.StatusNotFound {
		t.Fatalf("bad id status %d", code)
	}
	keys, _ := e2e.Derive(l.Key, "")
	if code, out := e.postJSON(e.browser(), "/api/v1/reveal", map[string]string{"id": l.ID, "auth": keys.Auth}, nil); code != http.StatusOK {
		t.Fatalf("real link after guesses: %d %v", code, out)
	}
}

func TestCreateValidation(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MaxSecretBytes = 1024 })
	b := e.browser()
	keys, _ := e2e.Derive(e2e.NewKey(), "")
	big, _ := keys.Seal(bytes.Repeat([]byte("a"), 2000))
	small, _ := keys.Seal([]byte("a"))
	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"too big", map[string]any{"ciphertext": big, "auth": keys.Auth}, http.StatusRequestEntityTooLarge},
		{"bad base64", map[string]any{"ciphertext": "!!!", "auth": keys.Auth}, http.StatusBadRequest},
		{"bad auth", map[string]any{"ciphertext": small, "auth": "short"}, http.StatusBadRequest},
		{"ttl too long", map[string]any{"ciphertext": small, "auth": keys.Auth, "ttl": 365 * 86400}, http.StatusBadRequest},
		{"ttl too short", map[string]any{"ciphertext": small, "auth": keys.Auth, "ttl": 5}, http.StatusBadRequest},
		{"negative ttl", map[string]any{"ciphertext": small, "auth": keys.Auth, "ttl": -1}, http.StatusBadRequest},
		{"unknown field", map[string]any{"ciphertext": small, "auth": keys.Auth, "owner": "x"}, http.StatusBadRequest},
		{"ok", map[string]any{"ciphertext": small, "auth": keys.Auth}, http.StatusCreated},
	}
	for _, tc := range cases {
		if code, out := e.postJSON(b, "/api/v1/secrets", tc.body, nil); code != tc.want {
			t.Errorf("%s: status %d (%v), want %d", tc.name, code, out, tc.want)
		}
	}
	// Non-JSON content types are refused (blocks simple-form CSRF).
	res, _ := b.Post(e.ts.URL+"/api/v1/secrets", "text/plain", strings.NewReader(`{}`))
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain status %d", res.StatusCode)
	}
}

func TestCrossOriginRejected(t *testing.T) {
	e := newEnv(t, nil)
	c := &http.Client{}
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/api/v1/secrets", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site POST status %d", res.StatusCode)
	}
}

func TestAnonymousDisabled(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.AllowAnonymous = false })
	if code, _, _, _ := e.newSecret(e.browser(), nil, 0); code != http.StatusUnauthorized {
		t.Fatalf("anonymous create status %d", code)
	}
	e.addUser("alice", "alice password 1", store.RoleUser)
	c, csrf := e.login("alice", "alice password 1")
	if code, _, _, _ := e.newSecret(c, nil, 0); code != http.StatusForbidden {
		t.Fatalf("session create without CSRF header: status %d", code)
	}
	if code, _, _, out := e.newSecret(c, map[string]string{"X-CSRF-Token": csrf}, 0); code != http.StatusCreated {
		t.Fatalf("session create: status %d %v", code, out)
	}
}

func TestOwnershipAndTokens(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice", "alice password 1", store.RoleUser)
	e.addUser("bob", "bob password 123", store.RoleUser)
	alice, aliceCSRF := e.login("alice", "alice password 1")
	bob, bobCSRF := e.login("bob", "bob password 123")

	// Alice creates an API token through the UI.
	res, err := alice.PostForm(e.ts.URL+"/account/tokens", url.Values{"csrf": {aliceCSRF}, "name": {"cli"}, "expires": {"30"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	tok := regexp.MustCompile(`ephemshare_[A-Za-z0-9_-]{43}`).Find(body)
	if tok == nil {
		t.Fatalf("no token in response (status %d)", res.StatusCode)
	}

	// The token works for the API and owns what it creates.
	bearer := map[string]string{"Authorization": "Bearer " + string(tok)}
	code, _, _, _ := e.newSecret(&http.Client{}, bearer, 30*86400)
	if code != http.StatusCreated {
		t.Fatalf("bearer create: %d", code)
	}
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/api/v1/me/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+string(tok))
	res, _ = http.DefaultClient.Do(req)
	var list struct {
		Secrets []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"secrets"`
	}
	_ = json.NewDecoder(res.Body).Decode(&list)
	res.Body.Close()
	if len(list.Secrets) != 1 || list.Secrets[0].Status != "pending" {
		t.Fatalf("list = %+v", list)
	}
	id := list.Secrets[0].ID

	// Bob cannot burn Alice's secret (404, not 403).
	if code, _ := e.postJSON(bob, "/api/v1/me/secrets/"+id+"/burn", nil, map[string]string{"X-CSRF-Token": bobCSRF}); code != http.StatusNotFound {
		t.Fatalf("bob burn status %d", code)
	}
	// Bob's page does not list it.
	res, _ = bob.Get(e.ts.URL + "/secrets")
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if bytes.Contains(body, []byte(id)) {
		t.Fatal("bob sees alice's secret")
	}
	// A wrong bearer token is rejected outright.
	if code, _ := e.postJSON(&http.Client{}, "/api/v1/secrets", map[string]any{}, map[string]string{"Authorization": "Bearer nope"}); code != http.StatusUnauthorized {
		t.Fatalf("bad bearer status %d", code)
	}
	// Alice can burn it.
	if code, _ := e.postJSON(alice, "/api/v1/me/secrets/"+id+"/burn", nil, map[string]string{"X-CSRF-Token": aliceCSRF}); code != http.StatusOK {
		t.Fatalf("alice burn status %d", code)
	}
}

// createToken makes an API token through the account page and returns it.
func (e *env) createToken(c *http.Client, csrf string) string {
	e.t.Helper()
	res, err := c.PostForm(e.ts.URL+"/account/tokens", url.Values{"csrf": {csrf}, "name": {"cli"}, "expires": {"never"}})
	if err != nil {
		e.t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	tok := regexp.MustCompile(`ephemshare_[A-Za-z0-9_-]{43}`).Find(body)
	if tok == nil {
		e.t.Fatalf("no token in response (status %d)", res.StatusCode)
	}
	return string(tok)
}

func (e *env) bearerStatus(tok string) int {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/api/v1/me/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// A password reset or change must revoke API tokens as well as sessions, so
// that recovering a compromised account locks out tokens the attacker made.
func TestPasswordChangesRevokeTokens(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("root", "root password 1", store.RoleAdmin)
	alice := e.addUser("alice", "alice password 1", store.RoleUser)
	e.addUser("bob", "bob password 123", store.RoleUser)

	// Admin reset.
	ac, acsrf := e.login("alice", "alice password 1")
	aliceTok := e.createToken(ac, acsrf)
	if code := e.bearerStatus(aliceTok); code != http.StatusOK {
		t.Fatalf("alice token before reset: %d", code)
	}
	root, rootCSRF := e.login("root", "root password 1")
	res, err := root.PostForm(e.ts.URL+"/admin/users/"+alice.ID+"/reset", url.Values{"csrf": {rootCSRF}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reset status %d", res.StatusCode)
	}
	if code := e.bearerStatus(aliceTok); code != http.StatusUnauthorized {
		t.Fatalf("alice token after admin reset: %d", code)
	}

	// Own password change; another user's token is unaffected.
	bc, bcsrf := e.login("bob", "bob password 123")
	bobTok := e.createToken(bc, bcsrf)
	rootTok := e.createToken(root, rootCSRF)
	res, err = bc.PostForm(e.ts.URL+"/account/password", url.Values{"csrf": {bcsrf},
		"current": {"bob password 123"}, "new": {"bob new password 456"}, "confirm": {"bob new password 456"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change status %d", res.StatusCode)
	}
	if code := e.bearerStatus(bobTok); code != http.StatusUnauthorized {
		t.Fatalf("bob token after password change: %d", code)
	}
	if code := e.bearerStatus(rootTok); code != http.StatusOK {
		t.Fatalf("root token after bob's change: %d", code)
	}
}

func TestFormCSRF(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice", "alice password 1", store.RoleUser)
	c, _ := e.login("alice", "alice password 1")
	res, _ := c.PostForm(e.ts.URL+"/account/tokens", url.Values{"csrf": {"forged"}, "name": {"x"}, "expires": {"30"}})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("forged CSRF status %d", res.StatusCode)
	}
}

func TestAdminOnly(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("root", "root password 1", store.RoleAdmin)
	e.addUser("alice", "alice password 1", store.RoleUser)
	alice, csrf := e.login("alice", "alice password 1")
	res, _ := alice.Get(e.ts.URL + "/admin/users")
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("user sees admin page: %d", res.StatusCode)
	}
	res, _ = alice.PostForm(e.ts.URL+"/admin/users", url.Values{"csrf": {csrf}, "username": {"mallory"}, "role": {"admin"}})
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("user created a user: %d", res.StatusCode)
	}

	root, rcsrf := e.login("root", "root password 1")
	res, _ = root.PostForm(e.ts.URL+"/admin/users", url.Values{"csrf": {rcsrf}, "username": {"carol"}, "role": {"user"}})
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	m := regexp.MustCompile(`id="temp-password" value="([^"]+)"`).FindSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("create user: %d", res.StatusCode)
	}
	// The new user must change the password before doing anything else.
	carol, ccsrf := e.login("carol", string(m[1]))
	res, _ = carol.Get(e.ts.URL + "/secrets")
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account" {
		t.Fatalf("must-change redirect: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if code, _, _, _ := e.newSecret(carol, map[string]string{"X-CSRF-Token": ccsrf}, 0); code != http.StatusForbidden {
		t.Fatalf("must-change create: %d", code)
	}
	res, _ = carol.PostForm(e.ts.URL+"/account/password", url.Values{"csrf": {ccsrf}, "current": {string(m[1])}, "new": {"carol password 1"}, "confirm": {"carol password 1"}})
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("change password: %d", res.StatusCode)
	}
	u, _ := e.st.UserByName(context.Background(), "carol")
	if u.MustChangePassword {
		t.Fatal("flag not cleared")
	}

	// Disabling a user ends their session.
	res, _ = root.PostForm(e.ts.URL+"/admin/users/"+u.ID+"/toggle", url.Values{"csrf": {rcsrf}})
	res.Body.Close()
	res, _ = carol.Get(e.ts.URL + "/account")
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("disabled user still signed in: %d", res.StatusCode)
	}
}

func TestLoginFailures(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice", "alice password 1", store.RoleUser)
	c := e.browser()
	for _, pw := range []string{"wrong", "wrong2", "wrong3", "wrong4", "wrong5"} {
		res, _ := c.PostForm(e.ts.URL+"/login", url.Values{"username": {"alice"}, "password": {pw}})
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong password status %d", res.StatusCode)
		}
	}
	res, _ := c.PostForm(e.ts.URL+"/login", url.Values{"username": {"alice"}, "password": {"alice password 1"}})
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("per-user limit not applied: %d", res.StatusCode)
	}
}

// A stranger exhausting the per-account limit from their own address must not
// lock the owner out of sign-in, while guessing from many addresses is still
// capped per account.
func TestLoginLimitsPerAddress(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} })
	e.addUser("alice", "alice password 1", store.RoleUser)
	login := func(ip, pw string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/login", strings.NewReader(url.Values{"username": {"alice"}, "password": {pw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", ip)
		res, err := e.browser().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}

	// The attacker's address is throttled for alice after 5 failures...
	for range 5 {
		if code := login("203.0.113.9", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("attacker attempt: %d", code)
		}
	}
	if code := login("203.0.113.9", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("attacker not throttled: %d", code)
	}
	// ...but alice can still sign in from her own address.
	if code := login("198.51.100.7", "alice password 1"); code != http.StatusSeeOther {
		t.Fatalf("owner locked out: %d", code)
	}

	// Guessing spread over many addresses hits the per-account cap.
	limited := false
	for i := range 40 {
		if login(fmt.Sprintf("192.0.2.%d", i+1), "wrong") == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("per-account cap never applied")
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t, nil)
	for _, path := range []string{"/", "/s/AAAAAAAAAAAAAAAAAAAAAA", "/api/v1/config", "/nope"} {
		res, err := http.Get(e.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		h := res.Header
		if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") || strings.Contains(h.Get("Content-Security-Policy"), "unsafe") {
			t.Errorf("%s: CSP = %q", path, h.Get("Content-Security-Policy"))
		}
		for k, v := range map[string]string{"Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"} {
			if h.Get(k) != v {
				t.Errorf("%s: %s = %q", path, k, h.Get(k))
			}
		}
	}
	res, _ := http.Get(e.ts.URL + "/static/")
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("static directory listing: %d", res.StatusCode)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RateLimit = 6 })
	b := e.browser()
	limited := false
	for range 20 {
		if code, _, _, _ := e.newSecret(b, nil, 0); code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("rate limit never applied")
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 1.2.3.4, 10.0.0.2")
	if got := clientIP(r, trusted).String(); got != "1.2.3.4" {
		t.Fatalf("trusted proxy: %s", got)
	}
	r.RemoteAddr = "8.8.8.8:1234"
	if got := clientIP(r, trusted).String(); got != "8.8.8.8" {
		t.Fatalf("untrusted peer spoofed XFF: %s", got)
	}
}
