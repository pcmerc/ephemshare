package e2e

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestBrowserInterop checks that web/static/crypto.js (run under Node's
// WebCrypto) and this package encrypt and decrypt each other's output.
func TestBrowserInterop(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	script, _ := filepath.Abs("../../web/test/interop.mjs")
	run := func(args ...string) map[string]string {
		t.Helper()
		out, err := exec.Command(node, append([]string{script}, args...)...).Output()
		if err != nil {
			t.Fatalf("node %v: %v", args, err)
		}
		var m map[string]string
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// "é" typed as e + combining accent (NFD) must match the NFC form.
	for _, tc := range []struct{ jsPass, goPass string }{{"", ""}, {"pässwörd ✓", "pässwörd ✓"}, {"café", "café"}} {
		text := "hello 🌍 " + tc.jsPass
		// Browser -> Go.
		js := run("seal", tc.jsPass, text)
		l, err := ParseLink("https://x/s/id#" + js["fragment"])
		if err != nil {
			t.Fatal(err)
		}
		keys, err := Derive(l.Key, tc.goPass)
		if err != nil {
			t.Fatal(err)
		}
		if keys.Auth != js["auth"] {
			t.Fatalf("auth mismatch for %q", tc.jsPass)
		}
		pt, err := keys.Open(js["ciphertext"])
		if err != nil || string(pt) != text {
			t.Fatalf("Go open: %q %v", pt, err)
		}
		// Go -> browser.
		key := NewKey()
		gk, _ := Derive(key, tc.goPass)
		ct, _ := gk.Seal([]byte(text))
		got := run("open", Fragment(key, tc.goPass != ""), tc.jsPass, ct)
		if got["auth"] != gk.Auth || got["plaintext"] != text {
			t.Fatalf("browser open: %v", got)
		}
	}
}
