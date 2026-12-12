// Package e2e implements ephemshare's client-side encryption scheme (v1). The
// browser implements the same scheme in web/static/crypto.js with WebCrypto;
// both must stay byte-for-byte compatible.
//
//	K       = 32 random bytes, carried only in the link's #fragment
//	ikm     = K                                   (no passphrase)
//	ikm     = K || PBKDF2-SHA256(NFC(P), "ephemshare/v1/pbkdf2" || K, 600000, 32)
//	encKey  = HKDF-SHA256(ikm, salt="", info="ephemshare/v1/enc", 32)
//	auth    = HKDF-SHA256(ikm, salt="", info="ephemshare/v1/auth", 32)
//	blob    = nonce(12) || AES-256-GCM(encKey, nonce, plaintext, aad="ephemshare/v1")
//
// The server stores blob and SHA-256(auth). Knowing the link ID alone is not
// enough to consume a secret: the reveal request must present auth, which is
// derived from K (and the passphrase), so the server can count wrong
// passphrases without ever being able to decrypt.
package e2e

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const (
	KeySize          = 32
	PBKDF2Iterations = 600_000
	pbkdf2Salt       = "ephemshare/v1/pbkdf2"
	infoEnc          = "ephemshare/v1/enc"
	infoAuth         = "ephemshare/v1/auth"
	aad              = "ephemshare/v1"
	passphraseSuffix = ".p"
)

var b64 = base64.RawURLEncoding

// ErrDecrypt means the key, passphrase or ciphertext is wrong.
var ErrDecrypt = errors.New("e2e: decryption failed")

// Keys are the values derived from K and an optional passphrase.
type Keys struct {
	enc  []byte
	Auth string // base64url auth token sent to the server
}

// NewKey returns a fresh random key.
func NewKey() []byte {
	k := make([]byte, KeySize)
	_, _ = rand.Read(k)
	return k
}

// Derive computes the encryption key and auth token.
func Derive(key []byte, passphrase string) (*Keys, error) {
	if len(key) != KeySize {
		return nil, errors.New("e2e: invalid key length")
	}
	ikm := append([]byte(nil), key...)
	passphrase = norm.NFC.String(passphrase) // same as the browser
	if passphrase != "" {
		salt := append([]byte(pbkdf2Salt), key...)
		pk, err := pbkdf2.Key(sha256.New, passphrase, salt, PBKDF2Iterations, 32)
		if err != nil {
			return nil, err
		}
		ikm = append(ikm, pk...)
	}
	enc, err := hkdf.Key(sha256.New, ikm, nil, infoEnc, 32)
	if err != nil {
		return nil, err
	}
	auth, err := hkdf.Key(sha256.New, ikm, nil, infoAuth, 32)
	if err != nil {
		return nil, err
	}
	return &Keys{enc: enc, Auth: b64.EncodeToString(auth)}, nil
}

// Seal encrypts plaintext and returns the base64 (std) blob.
func (k *Keys) Seal(plaintext []byte) (string, error) {
	gcm, err := k.gcm()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	out := gcm.Seal(nonce, nonce, plaintext, []byte(aad))
	return base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a base64 (std) blob.
func (k *Keys) Open(blob string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, ErrDecrypt
	}
	gcm, err := k.gcm()
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func (k *Keys) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.enc)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Fragment encodes the key (and passphrase flag) for the URL fragment.
func Fragment(key []byte, passphrase bool) string {
	f := b64.EncodeToString(key)
	if passphrase {
		f += passphraseSuffix
	}
	return f
}

// Link holds the parts of a secret link.
type Link struct {
	Base      string // scheme://host[/prefix]
	ID        string
	Key       []byte
	Protected bool // passphrase-protected: the fragment ends in ".p"
}

// ParseLink parses https://host/s/<id>#<key>[.p].
func ParseLink(raw string) (*Link, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("link must be an http(s) URL")
	}
	i := strings.LastIndex(u.Path, "/s/")
	if i < 0 {
		return nil, errors.New("not a secret link")
	}
	id := u.Path[i+3:]
	frag := u.Fragment
	pass := strings.HasSuffix(frag, passphraseSuffix)
	frag = strings.TrimSuffix(frag, passphraseSuffix)
	key, err := b64.DecodeString(frag)
	if err != nil || len(key) != KeySize || id == "" || strings.Contains(id, "/") {
		return nil, fmt.Errorf("link is incomplete: the part after # is missing or damaged")
	}
	return &Link{Base: u.Scheme + "://" + u.Host + u.Path[:i], ID: id, Key: key, Protected: pass}, nil
}

// String formats the link.
func (l *Link) String() string {
	return l.Base + "/s/" + l.ID + "#" + Fragment(l.Key, l.Protected)
}
