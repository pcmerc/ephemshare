package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestHashVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") || NeedsRehash(h) {
		t.Fatalf("hash = %s", h)
	}
	if err := VerifyPassword(h, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(h, "wrong horse battery"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := VerifyPassword("", "ephemshare-dummy-password"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("empty hash must never verify: %v", err)
	}
	if err := VerifyPassword("$bcrypt$x", "x"); err == nil {
		t.Fatal("unsupported format verified")
	}
}

func TestValidatePassword(t *testing.T) {
	if ValidatePassword("short") == nil {
		t.Error("short password accepted")
	}
	if ValidatePassword(strings.Repeat("a", MaxPasswordLen+1)) == nil {
		t.Error("long password accepted")
	}
	if err := ValidatePassword(RandomPassword()); err != nil {
		t.Errorf("random password rejected: %v", err)
	}
}
