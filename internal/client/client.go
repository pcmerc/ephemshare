// Package client talks to an ephemshare server. Encryption and decryption
// happen locally; only ciphertext and auth tokens are sent.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pcmerc/ephemshare/internal/e2e"
)

// ErrNeedPassphrase is returned by Get when the link requires a passphrase.
var ErrNeedPassphrase = errors.New("this secret is protected by a passphrase")

// Client is an API client.
type Client struct {
	Base  string // e.g. https://secrets.example.com
	Token string // optional API token
	HTTP  *http.Client
	// AllowHTTP permits plain-HTTP servers other than localhost.
	AllowHTTP bool
}

// APIError is an error response from the server.
type APIError struct {
	Status    int
	Message   string
	Remaining *int
}

func (e *APIError) Error() string { return fmt.Sprintf("server: %s (HTTP %d)", e.Message, e.Status) }

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // never forward tokens across redirects
		},
	}
}

func checkBase(base string, allowHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid server URL %q", base)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if !allowHTTP && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("refusing plain HTTP to a remote server; use https (or --insecure-http)")
		}
	default:
		return "", fmt.Errorf("server URL must be http(s), got %q", u.Scheme)
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

func (c *Client) post(ctx context.Context, base, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ephemshare-cli")
	if c.Token != "" && base == c.Base {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	res, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		var e struct {
			Error     string `json:"error"`
			Remaining *int   `json:"remaining"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = http.StatusText(res.StatusCode)
		}
		return &APIError{Status: res.StatusCode, Message: e.Error, Remaining: e.Remaining}
	}
	return json.Unmarshal(data, out)
}

// Sent is the result of Send.
type Sent struct {
	Link      string
	Receipt   string
	ExpiresAt time.Time
}

// Send encrypts plaintext and stores it on the server.
func (c *Client) Send(ctx context.Context, plaintext []byte, passphrase string, ttl time.Duration) (*Sent, error) {
	base, err := checkBase(c.Base, c.AllowHTTP)
	if err != nil {
		return nil, err
	}
	c.Base = base
	key := e2e.NewKey()
	keys, err := e2e.Derive(key, passphrase)
	if err != nil {
		return nil, err
	}
	ct, err := keys.Seal(plaintext)
	if err != nil {
		return nil, err
	}
	var resp struct {
		ID        string    `json:"id"`
		Receipt   string    `json:"receipt"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	err = c.post(ctx, base, "/api/v1/secrets", map[string]any{
		"ciphertext": ct, "auth": keys.Auth, "ttl": int64(ttl.Seconds()), "passphrase": passphrase != "",
	}, &resp)
	if err != nil {
		return nil, err
	}
	link := &e2e.Link{Base: base, ID: resp.ID, Key: key, Passphrase: passphrase != ""}
	return &Sent{Link: link.String(), Receipt: base + "/r#" + resp.Receipt, ExpiresAt: resp.ExpiresAt}, nil
}

// NeedsPassphrase reports whether a link is passphrase-protected.
func NeedsPassphrase(link string) (bool, error) {
	l, err := e2e.ParseLink(link)
	if err != nil {
		return false, err
	}
	return l.Passphrase, nil
}

// Get fetches (and thereby destroys) the secret behind link and decrypts it.
func (c *Client) Get(ctx context.Context, link, passphrase string) ([]byte, error) {
	l, err := e2e.ParseLink(link)
	if err != nil {
		return nil, err
	}
	if l.Passphrase && passphrase == "" {
		return nil, ErrNeedPassphrase
	}
	base, err := checkBase(l.Base, c.AllowHTTP)
	if err != nil {
		return nil, err
	}
	if !l.Passphrase {
		passphrase = ""
	}
	keys, err := e2e.Derive(l.Key, passphrase)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := c.post(ctx, base, "/api/v1/reveal", map[string]string{"id": l.ID, "auth": keys.Auth}, &resp); err != nil {
		return nil, err
	}
	return keys.Open(resp.Ciphertext)
}

// Receipt is the status of a sent secret.
type Receipt struct {
	Status         string     `json:"status"`
	Passphrase     bool       `json:"passphrase"`
	Size           int        `json:"size"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	ViewedAt       *time.Time `json:"viewed_at"`
	BurnedAt       *time.Time `json:"burned_at"`
	FailedAttempts int        `json:"failed_attempts"`
}

func parseReceipt(raw string) (base, token string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment == "" || !strings.HasSuffix(u.Path, "/r") {
		return "", "", errors.New("not a receipt link (expected https://host/r#token)")
	}
	return u.Scheme + "://" + u.Host + strings.TrimSuffix(u.Path, "/r"), u.Fragment, nil
}

// ReceiptStatus fetches the status for a receipt link.
func (c *Client) ReceiptStatus(ctx context.Context, receipt string) (*Receipt, error) {
	base, token, err := parseReceipt(receipt)
	if err != nil {
		return nil, err
	}
	if base, err = checkBase(base, c.AllowHTTP); err != nil {
		return nil, err
	}
	var r Receipt
	return &r, c.post(ctx, base, "/api/v1/receipt", map[string]string{"receipt": token}, &r)
}

// Burn destroys the secret behind a receipt link.
func (c *Client) Burn(ctx context.Context, receipt string) error {
	base, token, err := parseReceipt(receipt)
	if err != nil {
		return err
	}
	if base, err = checkBase(base, c.AllowHTTP); err != nil {
		return err
	}
	var out map[string]any
	return c.post(ctx, base, "/api/v1/receipt/burn", map[string]string{"receipt": token}, &out)
}
