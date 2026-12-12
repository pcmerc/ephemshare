package config

import (
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !c.CookieSecure || c.DBDriver != "sqlite" || c.MaxAttempts != 5 || c.MaxTTLAnonymous != 7*24*time.Hour {
		t.Fatalf("defaults = %+v", c)
	}
}

func TestParse(t *testing.T) {
	c, err := Load(env(map[string]string{
		"EPHEMSHARE_DB_DRIVER":        "postgres",
		"EPHEMSHARE_MAX_TTL_USER":     "90d",
		"EPHEMSHARE_TRUSTED_PROXIES":  "10.0.0.0/8, 192.168.1.1",
		"EPHEMSHARE_BOOTSTRAP_ADMIN":  "Admin",
		"EPHEMSHARE_INSECURE_COOKIES": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxTTLUser != 90*24*time.Hour || len(c.TrustedProxies) != 2 || c.BootstrapAdmin != "admin" || c.CookieSecure {
		t.Fatalf("config = %+v", c)
	}
}

func TestInvalid(t *testing.T) {
	for _, m := range []map[string]string{
		{"EPHEMSHARE_DB_DRIVER": "mongo"},
		{"EPHEMSHARE_MAX_ATTEMPTS": "0"},
		{"EPHEMSHARE_MAX_ATTEMPTS": "x"},
		{"EPHEMSHARE_DEFAULT_TTL": "10s"},
		{"EPHEMSHARE_TLS_CERT": "cert.pem"},
		{"EPHEMSHARE_TRUSTED_PROXIES": "nope"},
		{"EPHEMSHARE_ALLOW_ANONYMOUS": "maybe"},
	} {
		if _, err := Load(env(m)); err == nil {
			t.Errorf("Load(%v) succeeded", m)
		}
	}
}
