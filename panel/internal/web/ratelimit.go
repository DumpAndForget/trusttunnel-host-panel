package web

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// ipLimiter is a per-source-address token bucket. It guards Argon2 CPU and the
// session-lookup query against a flood, not passphrase entropy — the entropy is
// the real boundary. A tripped bucket still answers with the stock 500, so the
// limiter is invisible: an attacker cannot tell "rate limited" from "wrong
// phrase" from "unknown path".
//
// Source addresses are the real client IPs (the endpoint and panel bind their
// own public addresses), so bucketing per IP is meaningful with no PROXY
// protocol.
type ipLimiter struct {
	every rate.Limit
	burst int
	ttl   time.Duration

	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
	lastLog time.Time
}

// denyLogInterval throttles the denial log line. A tripped bucket is usually a
// flood, and a line per denial would hand an attacker a log-amplification lever —
// but never logging leaves an admin who has locked themselves out (a shared
// bucket under shared-ip without patches/0002, say) staring at the same stock 500
// that a bad session produces, with no way to tell them apart.
const denyLogInterval = time.Minute

type bucket struct {
	lim  *rate.Limiter
	seen time.Time
}

func newIPLimiter(every rate.Limit, burst int) *ipLimiter {
	return &ipLimiter{
		every:   every,
		burst:   burst,
		ttl:     10 * time.Minute,
		buckets: make(map[netip.Addr]*bucket),
	}
}

// allow reports whether a request from addr may proceed, consuming one token. An
// invalid address (should not happen for a real connection) is allowed rather
// than blocked, so a parsing quirk never locks out a legitimate client — the
// deny path is reserved for genuine floods.
func (l *ipLimiter) allow(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.buckets[addr]
	if b == nil {
		b = &bucket{lim: rate.NewLimiter(l.every, l.burst)}
		l.buckets[addr] = b
	}
	b.seen = time.Now()
	return b.lim.Allow()
}

// shouldLogDeny reports whether this denial is the one to log in the current
// interval. Called only on the deny path, so the clock only advances when the
// limiter is actually turning requests away.
func (l *ipLimiter) shouldLogDeny() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.Sub(l.lastLog) >= denyLogInterval {
		l.lastLog = now
		return true
	}
	return false
}

// sweep drops buckets untouched for longer than ttl, so the map cannot grow
// without bound under a churn of source addresses. Full-bucket entries (a client
// that has since gone quiet) are safe to forget: recreating one hands out a fresh
// full bucket, which is never more restrictive than what it replaced.
func (l *ipLimiter) sweep() {
	cutoff := time.Now().Add(-l.ttl)
	l.mu.Lock()
	defer l.mu.Unlock()
	for addr, b := range l.buckets {
		if b.seen.Before(cutoff) {
			delete(l.buckets, addr)
		}
	}
}
