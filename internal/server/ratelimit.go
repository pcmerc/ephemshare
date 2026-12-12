package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// limiter is a keyed token-bucket rate limiter. Idle keys are evicted; the
// number of tracked keys is capped so a flood of distinct keys cannot
// exhaust memory.
type limiter struct {
	mu      sync.Mutex
	keys    map[string]*limEntry
	limit   rate.Limit
	burst   int
	maxKeys int
}

type limEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

func newLimiter(perMinute, burst int) *limiter {
	return &limiter{
		keys:    map[string]*limEntry{},
		limit:   rate.Limit(float64(perMinute) / 60),
		burst:   burst,
		maxKeys: 100_000,
	}
}

// allow reports whether one event for key may happen now. When the table is
// full even after evicting idle keys, unknown keys are denied (fail closed).
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e, ok := l.keys[key]
	if !ok {
		if len(l.keys) >= l.maxKeys {
			l.evictLocked(now, time.Minute)
			if len(l.keys) >= l.maxKeys {
				return false
			}
		}
		e = &limEntry{lim: rate.NewLimiter(l.limit, l.burst)}
		l.keys[key] = e
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}

func (l *limiter) evictLocked(now time.Time, idle time.Duration) {
	for k, e := range l.keys {
		if now.Sub(e.seen) > idle {
			delete(l.keys, k)
		}
	}
}

func (l *limiter) cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictLocked(time.Now(), 15*time.Minute)
}

// clientIP returns the client address. X-Forwarded-For is only honoured when
// the direct peer is a trusted proxy; the right-most untrusted address wins.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !isTrusted(peer, trusted) {
		return peer
	}
	xff := r.Header.Values("X-Forwarded-For")
	hops := strings.Split(strings.Join(xff, ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !isTrusted(a, trusted) {
			return a
		}
		peer = a
	}
	return peer
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// rateKey groups IPv6 clients by /64, since one host usually owns a /64.
func rateKey(a netip.Addr) string {
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}
