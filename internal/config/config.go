// Package config loads settings from EPHEMSHARE_* environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Config is the server configuration.
type Config struct {
	Listen           string
	DBDriver         string
	DBDSN            string
	TLSCert, TLSKey  string
	TrustedProxies   []netip.Prefix
	CookieSecure     bool
	AllowAnonymous   bool
	MaxSecretBytes   int
	DefaultTTL       time.Duration
	MaxTTLAnonymous  time.Duration
	MaxTTLUser       time.Duration
	MaxAttempts      int
	ReceiptRetention time.Duration
	SessionTTL       time.Duration
	RateLimit        int // write requests per minute per client IP
	BootstrapAdmin   string
	LogLevel         string
	LogFormat        string
}

// Load reads the configuration using getenv (usually os.Getenv).
func Load(getenv func(string) string) (*Config, error) {
	l := loader{getenv: getenv}
	c := &Config{
		Listen:           l.str("LISTEN", ":8080"),
		DBDriver:         l.str("DB_DRIVER", "sqlite"),
		DBDSN:            l.str("DB_DSN", "ephemshare.db"),
		TLSCert:          l.str("TLS_CERT", ""),
		TLSKey:           l.str("TLS_KEY", ""),
		CookieSecure:     !l.bool("INSECURE_COOKIES", false),
		AllowAnonymous:   l.bool("ALLOW_ANONYMOUS", true),
		MaxSecretBytes:   l.int("MAX_SECRET_BYTES", 64*1024),
		DefaultTTL:       l.dur("DEFAULT_TTL", 24*time.Hour),
		MaxTTLAnonymous:  l.dur("MAX_TTL_ANONYMOUS", 7*24*time.Hour),
		MaxTTLUser:       l.dur("MAX_TTL_USER", 30*24*time.Hour),
		MaxAttempts:      l.int("MAX_ATTEMPTS", 5),
		ReceiptRetention: l.dur("RECEIPT_RETENTION", 7*24*time.Hour),
		SessionTTL:       l.dur("SESSION_TTL", 12*time.Hour),
		RateLimit:        l.int("RATE_LIMIT", 30),
		BootstrapAdmin:   strings.ToLower(l.str("BOOTSTRAP_ADMIN", "")),
		LogLevel:         l.str("LOG_LEVEL", "info"),
		LogFormat:        l.str("LOG_FORMAT", "text"),
	}
	for _, p := range strings.Split(l.str("TRUSTED_PROXIES", ""), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			addr, aerr := netip.ParseAddr(p)
			if aerr != nil {
				l.errs = append(l.errs, fmt.Errorf("EPHEMSHARE_TRUSTED_PROXIES: %q is not an IP or CIDR", p))
				continue
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.TrustedProxies = append(c.TrustedProxies, pfx.Masked())
	}
	if err := errors.Join(l.errs...); err != nil {
		return nil, err
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	var errs []error
	switch c.DBDriver {
	case "memory", "sqlite", "redis", "mysql", "postgres":
	default:
		errs = append(errs, fmt.Errorf("EPHEMSHARE_DB_DRIVER must be memory, sqlite, redis, mysql or postgres"))
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		errs = append(errs, errors.New("EPHEMSHARE_TLS_CERT and EPHEMSHARE_TLS_KEY must be set together"))
	}
	if c.MaxSecretBytes < 1024 || c.MaxSecretBytes > 1<<20 {
		errs = append(errs, errors.New("EPHEMSHARE_MAX_SECRET_BYTES must be between 1024 and 1048576"))
	}
	for name, d := range map[string]time.Duration{"DEFAULT_TTL": c.DefaultTTL, "MAX_TTL_ANONYMOUS": c.MaxTTLAnonymous, "MAX_TTL_USER": c.MaxTTLUser, "SESSION_TTL": c.SessionTTL} {
		if d < time.Minute {
			errs = append(errs, fmt.Errorf("EPHEMSHARE_%s must be at least 1m", name))
		}
	}
	if c.DefaultTTL > c.MaxTTLAnonymous && c.AllowAnonymous {
		errs = append(errs, errors.New("EPHEMSHARE_DEFAULT_TTL must not exceed EPHEMSHARE_MAX_TTL_ANONYMOUS"))
	}
	if c.MaxTTLUser > 365*24*time.Hour {
		errs = append(errs, errors.New("EPHEMSHARE_MAX_TTL_USER must be at most 365d"))
	}
	if c.MaxAttempts < 1 || c.MaxAttempts > 100 {
		errs = append(errs, errors.New("EPHEMSHARE_MAX_ATTEMPTS must be between 1 and 100"))
	}
	if c.ReceiptRetention < 0 {
		errs = append(errs, errors.New("EPHEMSHARE_RECEIPT_RETENTION must not be negative"))
	}
	if c.RateLimit < 1 {
		errs = append(errs, errors.New("EPHEMSHARE_RATE_LIMIT must be at least 1"))
	}
	return errors.Join(errs...)
}

type loader struct {
	getenv func(string) string
	errs   []error
}

func (l *loader) str(key, def string) string {
	if v := strings.TrimSpace(l.getenv("EPHEMSHARE_" + key)); v != "" {
		return v
	}
	return def
}

func (l *loader) bool(key string, def bool) bool {
	v := l.str(key, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("EPHEMSHARE_%s: %q is not a boolean", key, v))
	}
	return b
}

func (l *loader) int(key string, def int) int {
	v := l.str(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("EPHEMSHARE_%s: %q is not an integer", key, v))
	}
	return n
}

func (l *loader) dur(key string, def time.Duration) time.Duration {
	v := l.str(key, "")
	if v == "" {
		return def
	}
	d, err := ParseDuration(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("EPHEMSHARE_%s: %w", key, err))
	}
	return d
}

// ParseDuration accepts Go durations plus a "d" (day) suffix, e.g. "7d".
func ParseDuration(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 || days > 3650 {
			return 0, fmt.Errorf("invalid duration %q", v)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", v)
	}
	return d, nil
}
