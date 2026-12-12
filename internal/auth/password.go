// Package auth hashes and verifies account passwords with Argon2id.
package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/pcmerc/ephemshare/internal/secure"
)

// Argon2id parameters (RFC 9106 second recommended option, scaled down in
// memory). Concurrent hashing is limited by a semaphore so a burst of logins
// cannot exhaust memory.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16

	MinPasswordLen = 12
	MaxPasswordLen = 256
)

var sem = make(chan struct{}, 4)

// ErrMismatch means the password is wrong.
var ErrMismatch = errors.New("auth: password mismatch")

// dummyHash is verified when a user does not exist so the response time does
// not reveal which usernames exist.
var dummyHash = mustHash("ephemshare-dummy-password")

func mustHash(p string) string {
	h, err := HashPassword(p)
	if err != nil {
		panic(err)
	}
	return h
}

// ValidatePassword enforces the password policy.
func ValidatePassword(p string) error {
	n := utf8.RuneCountInString(p)
	if n < MinPasswordLen {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	if len(p) > MaxPasswordLen {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordLen)
	}
	return nil
}

func derive(p string, salt []byte, t, m uint32, threads uint8, keyLen uint32) []byte {
	sem <- struct{}{}
	defer func() { <-sem }()
	return argon2.IDKey([]byte(p), salt, t, m, threads, keyLen)
}

// HashPassword returns a PHC-formatted Argon2id hash.
func HashPassword(p string) (string, error) {
	if len(p) > MaxPasswordLen {
		return "", errors.New("password too long")
	}
	salt := secure.RandomBytes(saltLen)
	key := derive(p, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// VerifyPassword checks p against an encoded hash. An empty hash verifies
// against a dummy value (to equalise timing) and always fails.
func VerifyPassword(encoded, p string) error {
	if len(p) > MaxPasswordLen {
		return ErrMismatch
	}
	fail := false
	if encoded == "" {
		encoded, fail = dummyHash, true
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return errors.New("auth: unsupported hash format")
	}
	var (
		version  int
		m, t     uint32
		threads  uint8
		enc      = base64.RawStdEncoding
		salt, hk []byte
		err      error
	)
	if _, err = fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return errors.New("auth: unsupported argon2 version")
	}
	if _, err = fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &threads); err != nil {
		return errors.New("auth: bad argon2 parameters")
	}
	if m > 1024*1024 || t > 10 || threads == 0 {
		return errors.New("auth: argon2 parameters out of range")
	}
	if salt, err = enc.DecodeString(parts[4]); err != nil {
		return errors.New("auth: bad salt")
	}
	if hk, err = enc.DecodeString(parts[5]); err != nil || len(hk) == 0 || len(hk) > 64 {
		return errors.New("auth: bad hash")
	}
	got := derive(p, salt, t, m, threads, uint32(len(hk)))
	if subtle.ConstantTimeCompare(got, hk) != 1 || fail {
		return ErrMismatch
	}
	return nil
}

// NeedsRehash reports whether encoded uses outdated parameters.
func NeedsRehash(encoded string) bool {
	return !strings.HasPrefix(encoded, fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$", argon2.Version, argonMemory, argonTime, argonThreads))
}

// RandomPassword returns a random 24-character password for new accounts.
func RandomPassword() string {
	return base64.RawURLEncoding.EncodeToString(secure.RandomBytes(18))
}
