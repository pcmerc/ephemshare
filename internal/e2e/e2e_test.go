package e2e

import (
	"bytes"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, pass := range []string{"", "correct horse"} {
		key := NewKey()
		k, err := Derive(key, pass)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := k.Seal([]byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		k2, _ := Derive(key, pass)
		if k2.Auth != k.Auth {
			t.Fatal("auth not deterministic")
		}
		pt, err := k2.Open(blob)
		if err != nil || !bytes.Equal(pt, []byte("hello")) {
			t.Fatalf("open: %q %v", pt, err)
		}
		bad, _ := Derive(key, pass+"x")
		if bad.Auth == k.Auth {
			t.Fatal("auth does not depend on passphrase")
		}
		if _, err := bad.Open(blob); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("wrong passphrase opened: %v", err)
		}
	}
}

// TestVector pins the scheme so the browser implementation can be checked
// against it (see web/static/crypto_test.mjs).
func TestVector(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	k, err := Derive(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if want := "C4JLaB4o9YcUjMRBnLPW6FiqTzAX841bDcXB_u5QLYs"; k.Auth != want {
		t.Errorf("auth = %s, want %s", k.Auth, want)
	}
}

func TestParseLink(t *testing.T) {
	key := NewKey()
	for _, pass := range []bool{false, true} {
		l := &Link{Base: "https://example.com/sub", ID: "abc", Key: key, Passphrase: pass}
		got, err := ParseLink(l.String())
		if err != nil {
			t.Fatal(err)
		}
		if got.Base != l.Base || got.ID != "abc" || !bytes.Equal(got.Key, key) || got.Passphrase != pass {
			t.Fatalf("got %+v", got)
		}
	}
	for _, bad := range []string{"https://example.com/s/abc", "https://example.com/s/abc#short", "ftp://x/s/a#" + Fragment(key, false), "https://example.com/x#" + Fragment(key, false)} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("ParseLink(%q) succeeded", bad)
		}
	}
}
