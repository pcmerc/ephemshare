// Package secure holds small cryptographic helpers shared by the server.
package secure

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
)

// RandomBytes returns n bytes from the operating system CSPRNG. crypto/rand
// never returns an error on supported platforms (it panics instead).
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Token returns a random 256-bit token, base64url-encoded without padding.
func Token() string { return base64.RawURLEncoding.EncodeToString(RandomBytes(32)) }

// LinkID returns a random 128-bit identifier for a secret link.
func LinkID() string { return base64.RawURLEncoding.EncodeToString(RandomBytes(16)) }

// ID returns a random 128-bit hex identifier for database rows.
func ID() string { return hex.EncodeToString(RandomBytes(16)) }

// Hash returns the hex SHA-256 of s. Tokens are high-entropy random values,
// so an unsalted fast hash is enough to make a database leak useless.
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Equal compares two strings in constant time.
func Equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
