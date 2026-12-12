package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/store"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeJSON reads a size-limited JSON body with no unknown fields.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" {
		s.error(w, r, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.error(w, r, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			s.error(w, r, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		s.error(w, r, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func (s *Server) limited(w http.ResponseWriter, r *http.Request, l *limiter) bool {
	if l.allow(rateKey(clientIP(r, s.cfg.TrustedProxies))) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	s.error(w, r, http.StatusTooManyRequests, "Too many requests. Please wait a minute and try again.")
	return true
}

// maxTTL is the longest lifetime the caller may choose.
func (s *Server) maxTTL(u *store.User) time.Duration {
	if u != nil {
		return s.cfg.MaxTTLUser
	}
	return s.cfg.MaxTTLAnonymous
}

func (s *Server) canCreate(u *store.User) bool { return u != nil || s.cfg.AllowAnonymous }

type configResponse struct {
	MaxSecretBytes   int    `json:"max_secret_bytes"`
	DefaultTTL       int64  `json:"default_ttl"`
	MaxTTL           int64  `json:"max_ttl"`
	AnonymousAllowed bool   `json:"anonymous_allowed"`
	User             string `json:"user,omitempty"`
}

func (s *Server) apiConfig(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	resp := configResponse{
		MaxSecretBytes: s.cfg.MaxSecretBytes, DefaultTTL: int64(s.cfg.DefaultTTL.Seconds()),
		MaxTTL: int64(s.maxTTL(u).Seconds()), AnonymousAllowed: s.cfg.AllowAnonymous,
	}
	if u != nil {
		resp.User = u.Username
	}
	writeJSON(w, http.StatusOK, resp)
}

type createRequest struct {
	Ciphertext string `json:"ciphertext"` // base64 (std) nonce||ciphertext
	Auth       string `json:"auth"`       // base64url, 32 bytes
	TTL        int64  `json:"ttl"`        // seconds; 0 = default
	Passphrase bool   `json:"passphrase"`
}

type createResponse struct {
	ID        string    `json:"id"`
	Receipt   string    `json:"receipt"`
	ExpiresAt time.Time `json:"expires_at"`
}

// gcmOverhead is the AES-GCM nonce plus tag added to each plaintext.
const gcmOverhead = 12 + 16

func (s *Server) apiCreate(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.writeLimit) {
		return
	}
	u := currentUser(r)
	if !s.apiUserOK(w, r) {
		return
	}
	if !s.canCreate(u) {
		s.error(w, r, http.StatusUnauthorized, "sign in to create secrets")
		return
	}
	maxCT := s.cfg.MaxSecretBytes + gcmOverhead
	var req createRequest
	if !s.decodeJSON(w, r, int64(base64.StdEncoding.EncodedLen(maxCT))+1024, &req) {
		return
	}
	ct, err := base64.StdEncoding.Strict().DecodeString(req.Ciphertext)
	if err != nil || len(ct) <= gcmOverhead {
		s.error(w, r, http.StatusBadRequest, "ciphertext must be base64 of nonce||AES-GCM ciphertext")
		return
	}
	if len(ct) > maxCT {
		s.error(w, r, http.StatusRequestEntityTooLarge, "secret is too large")
		return
	}
	if !tokenRe.MatchString(req.Auth) {
		s.error(w, r, http.StatusBadRequest, "auth must be 32 bytes, base64url without padding")
		return
	}
	ttl := time.Duration(req.TTL) * time.Second
	if req.TTL == 0 {
		ttl = min(s.cfg.DefaultTTL, s.maxTTL(u))
	}
	if ttl < time.Minute || ttl > s.maxTTL(u) || req.TTL < 0 || req.TTL > int64(s.maxTTL(u).Seconds()) {
		s.error(w, r, http.StatusBadRequest, "ttl must be between 60 and "+itoa(int64(s.maxTTL(u).Seconds()))+" seconds")
		return
	}

	now := s.now().UTC().Truncate(time.Millisecond)
	link, receipt := secure.LinkID(), secure.Token()
	sec := &store.Secret{
		ID: secure.ID(), LinkHash: secure.Hash(link), ReceiptHash: secure.Hash(receipt), AuthHash: secure.Hash(req.Auth),
		Ciphertext: ct, Passphrase: req.Passphrase, Size: len(ct), CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	if u != nil {
		sec.OwnerID = u.ID
	}
	if err := s.store.CreateSecret(r.Context(), sec); err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, createResponse{ID: link, Receipt: receipt, ExpiresAt: sec.ExpiresAt})
}

type revealRequest struct {
	ID   string `json:"id"`
	Auth string `json:"auth"`
}

const goneMessage = "This secret does not exist. It may have been viewed already, burned, or expired."

func (s *Server) apiReveal(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.readLimit) {
		return
	}
	var req revealRequest
	if !s.decodeJSON(w, r, 1024, &req) {
		return
	}
	if !linkIDRe.MatchString(req.ID) || !tokenRe.MatchString(req.Auth) {
		s.error(w, r, http.StatusNotFound, goneMessage)
		return
	}
	ct, remaining, err := s.store.RevealSecret(r.Context(), secure.Hash(req.ID), secure.Hash(req.Auth), s.cfg.MaxAttempts, s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.error(w, r, http.StatusNotFound, goneMessage)
	case errors.Is(err, store.ErrUnauthorized):
		msg := "Wrong passphrase."
		if remaining == 0 {
			msg = "Wrong passphrase. Too many failed attempts: the secret has been destroyed."
		}
		writeJSON(w, http.StatusForbidden, map[string]any{"error": msg, "remaining": remaining})
	case err != nil:
		s.internal(w, r, err)
	default:
		writeJSON(w, http.StatusOK, map[string]string{"ciphertext": base64.StdEncoding.EncodeToString(ct)})
	}
}

type receiptRequest struct {
	Receipt string `json:"receipt"`
}

type receiptResponse struct {
	ID         string     `json:"id,omitempty"`
	Status     string     `json:"status"`
	Passphrase bool       `json:"passphrase"`
	Size       int        `json:"size"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	ViewedAt   *time.Time `json:"viewed_at,omitempty"`
	BurnedAt   *time.Time `json:"burned_at,omitempty"`
	Failed     int        `json:"failed_attempts"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (s *Server) receiptOf(sec *store.Secret, withID bool) receiptResponse {
	resp := receiptResponse{
		Status: sec.Status(s.now()), Passphrase: sec.Passphrase, Size: max(sec.Size-gcmOverhead, 0),
		CreatedAt: sec.CreatedAt, ExpiresAt: sec.ExpiresAt, ViewedAt: timePtr(sec.ViewedAt),
		BurnedAt: timePtr(sec.BurnedAt), Failed: sec.FailedAttempt,
	}
	if withID {
		resp.ID = sec.ID
	}
	return resp
}

func (s *Server) readReceipt(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req receiptRequest
	if !s.decodeJSON(w, r, 1024, &req) {
		return "", false
	}
	if !tokenRe.MatchString(req.Receipt) {
		s.error(w, r, http.StatusNotFound, "receipt not found")
		return "", false
	}
	return secure.Hash(req.Receipt), true
}

func (s *Server) apiReceipt(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.readLimit) {
		return
	}
	h, ok := s.readReceipt(w, r)
	if !ok {
		return
	}
	sec, err := s.store.SecretByReceipt(r.Context(), h)
	if errors.Is(err, store.ErrNotFound) {
		s.error(w, r, http.StatusNotFound, "receipt not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.receiptOf(sec, false))
}

func (s *Server) apiReceiptBurn(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.writeLimit) {
		return
	}
	h, ok := s.readReceipt(w, r)
	if !ok {
		return
	}
	err := s.store.BurnByReceipt(r.Context(), h, s.now())
	if errors.Is(err, store.ErrNotFound) {
		s.error(w, r, http.StatusNotFound, "nothing to burn: the secret was already viewed, burned or expired")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": store.StatusBurned})
}

func (s *Server) apiMySecrets(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.SecretsByOwner(r.Context(), currentUser(r).ID, 200)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]receiptResponse, 0, len(list))
	for _, sec := range list {
		out = append(out, s.receiptOf(sec, true))
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out})
}

func (s *Server) apiBurnOwned(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, s.writeLimit) {
		return
	}
	id := r.PathValue("id")
	if !rowIDRe.MatchString(id) {
		s.error(w, r, http.StatusNotFound, "not found")
		return
	}
	err := s.store.BurnByOwner(r.Context(), id, currentUser(r).ID, s.now())
	if errors.Is(err, store.ErrNotFound) {
		s.error(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": store.StatusBurned})
}
