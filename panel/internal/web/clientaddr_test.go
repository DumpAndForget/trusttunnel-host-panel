package web

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"tt-panel/internal/config"
)

const realClient = "198.51.100.7"

// req builds a request as it would arrive on the given listener, from the given
// peer, optionally carrying a forwarded header.
func req(peer string, kind listenerKind, forwarded string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = peer + ":40000"
	if forwarded != "" {
		r.Header.Set(forwardedHeader, forwarded)
	}
	return withListener(r, kind)
}

func sharedServer(t *testing.T) (*Server, *fakeStore) {
	t.Helper()
	s, fs := newTestServer(t)
	s.cfg = &config.Config{Topology: config.SharedIP}
	return s, fs
}

// Under shared-ip the peer of a proxied request is always the endpoint's loopback
// hop, so the header is the only source of the real address.
func TestForwardedHonouredOnLoopbackUnderSharedIP(t *testing.T) {
	s, _ := sharedServer(t)
	got := s.clientAddr(req("127.0.0.1", listenerPublic, realClient))
	if got != netip.MustParseAddr(realClient) {
		t.Fatalf("clientAddr = %s, want %s", got, realClient)
	}
}

// Both conditions are required. Each of these cases satisfies one of them and
// must still be refused — a header trusted on topology alone lets any peer on the
// container network forge an address, and one trusted on loopback alone would be
// honoured under dual-ip, where nothing legitimately sets it.
func TestForwardedIgnoredWithoutBothConditions(t *testing.T) {
	dual, _ := newTestServer(t)
	dual.cfg = &config.Config{Topology: config.DualIP}
	shared, _ := sharedServer(t)

	cases := []struct {
		name string
		srv  *Server
		r    *http.Request
		want string
	}{
		{
			name: "dual-ip, loopback peer, header present",
			srv:  dual,
			r:    req("127.0.0.1", listenerPublic, realClient),
			want: "127.0.0.1",
		},
		{
			name: "shared-ip, non-loopback peer forging a header",
			srv:  shared,
			r:    req("172.18.0.9", listenerPublic, realClient),
			want: "172.18.0.9",
		},
		{
			name: "shared-ip, break-glass listener, header present",
			srv:  shared,
			r:    req("127.0.0.1", listenerBreakGlass, realClient),
			want: "127.0.0.1",
		},
		{
			name: "dual-ip, public peer forging a header",
			srv:  dual,
			r:    req("203.0.113.99", listenerPublic, realClient),
			want: "203.0.113.99",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.srv.clientAddr(tc.r); got != netip.MustParseAddr(tc.want) {
				t.Fatalf("clientAddr = %s, want %s (header must be ignored here)", got, tc.want)
			}
		})
	}
}

// The endpoint overwrites the header, but if a future upstream ever appended
// instead, the entry we may believe is the last one — the one added by the hop
// closest to us. Taking the first would hand the value straight to the client.
func TestForwardedTakesTheLastElement(t *testing.T) {
	s, _ := sharedServer(t)
	got := s.clientAddr(req("127.0.0.1", listenerPublic, "10.0.0.1, 192.0.2.5, "+realClient))
	if got != netip.MustParseAddr(realClient) {
		t.Fatalf("clientAddr = %s, want the last element %s", got, realClient)
	}
}

// A malformed header must not become an invalid address that the limiter then
// waves through (ipLimiter.allow permits an invalid address by design).
func TestForwardedGarbageFallsBackToPeer(t *testing.T) {
	s, _ := sharedServer(t)
	for _, v := range []string{"not-an-ip", " ", ",", "example.com"} {
		got := s.clientAddr(req("127.0.0.1", listenerPublic, v))
		if got != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("header %q: clientAddr = %s, want the peer", v, got)
		}
	}
}

func TestForwardedAcceptsHostPortAndV6Forms(t *testing.T) {
	s, _ := sharedServer(t)
	for header, want := range map[string]string{
		realClient + ":51234":  realClient,
		"[2001:db8::1]:443":    "2001:db8::1",
		"2001:db8::1":          "2001:db8::1",
		"::ffff:198.51.100.7":  realClient, // v4-mapped is the same address
		" " + realClient + " ": realClient,
	} {
		if got := s.clientAddr(req("127.0.0.1", listenerPublic, header)); got != netip.MustParseAddr(want) {
			t.Errorf("header %q: clientAddr = %s, want %s", header, got, want)
		}
	}
}

// The isolation property: a flood on the public listener must not cost the
// break-glass door its tokens. Without this, an anonymous attacker
// on the internet can make the recovery path unusable at the moment it is needed.
func TestPublicFloodLeavesBreakGlassServing(t *testing.T) {
	s, _ := sharedServer(t)
	s.limiters[listenerPublic] = newIPLimiter(rate.Every(time.Hour), 2)
	s.limiters[listenerBreakGlass] = newIPLimiter(rate.Every(time.Hour), 2)

	// Drain the public bucket from one source, as an attacker would.
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		s.route(rec, req("127.0.0.1", listenerPublic, "203.0.113.66"))
	}
	rec := httptest.NewRecorder()
	s.route(rec, req("127.0.0.1", listenerPublic, "203.0.113.66"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("public listener = %d, want the throttled 500 (the flood should be capped)", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.route(rec, req("127.0.0.1", listenerBreakGlass, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("break-glass listener = %d, want 200 — a public flood must not close the recovery door", rec.Code)
	}
}

// With the header, distinct sources get distinct buckets: one attacker cannot
// throttle everyone else. This is what patches/0002 buys.
func TestForwardedAddressesGetIndependentBuckets(t *testing.T) {
	s, _ := sharedServer(t)
	s.limiters[listenerPublic] = newIPLimiter(rate.Every(time.Hour), 2)

	for i := 0; i < 6; i++ {
		rec := httptest.NewRecorder()
		s.route(rec, req("127.0.0.1", listenerPublic, "203.0.113.66"))
	}
	rec := httptest.NewRecorder()
	s.route(rec, req("127.0.0.1", listenerPublic, "203.0.113.66"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("attacker = %d, want 500", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.route(rec, req("127.0.0.1", listenerPublic, "198.51.100.20"))
	if rec.Code != http.StatusOK {
		t.Fatalf("second client = %d, want 200 — buckets are keyed on the forwarded address", rec.Code)
	}
}

// Without the header every request keys on 127.0.0.1, which is the degradation
// the startup warning describes. Asserted so the collapse is a known, tested
// property rather than a surprise if 0002 is ever dropped.
func TestWithoutForwardedAllClientsShareOneBucket(t *testing.T) {
	s, _ := sharedServer(t)
	s.limiters[listenerPublic] = newIPLimiter(rate.Every(time.Hour), 2)

	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		s.route(rec, req("127.0.0.1", listenerPublic, ""))
	}
	rec := httptest.NewRecorder()
	s.route(rec, req("127.0.0.1", listenerPublic, ""))
	if rec.Code != http.StatusInternalServerError {
		t.Fatal("expected the shared bucket to be exhausted without the forwarded header")
	}
}

// Under dual-ip a loopback peer really is Docker's userland proxy rewriting the
// source, so the warning must stay. Under shared-ip on the public listener it is
// the expected reverse-proxy hop, and warning about it would send an operator
// chasing a daemon.json setting that is not the problem.
func TestUserlandProxyWarningSuppressedOnlyWhereItIsWrong(t *testing.T) {
	shared, _ := sharedServer(t)
	if out := captureLog(t, func() {
		shared.observeClient(req("127.0.0.1", listenerPublic, ""))
	}); strings.Contains(out, "userland") {
		t.Errorf("warned about a loopback peer on the shared-ip origin listener, where it is expected: %s", out)
	}

	dual, _ := newTestServer(t)
	dual.cfg = &config.Config{Topology: config.DualIP}
	dual.gateway = netip.MustParseAddr("172.18.0.1")
	if out := captureLog(t, func() {
		dual.observeClient(req("127.0.0.1", listenerPublic, ""))
	}); !strings.Contains(out, "userland") {
		t.Error("did not warn about a loopback peer under dual-ip, where it means the userland proxy is in the path")
	}
}

// The missing-header case must be audible. A silent fallback to one global bucket
// is precisely the failure mode this package refuses to ship.
func TestMissingForwardedHeaderWarnsOnce(t *testing.T) {
	s, _ := sharedServer(t)
	out := captureLog(t, func() {
		for i := 0; i < 3; i++ {
			s.clientAddr(req("127.0.0.1", listenerPublic, ""))
		}
	})
	if !strings.Contains(out, forwardedHeader) || !strings.Contains(out, "0002") {
		t.Errorf("warning does not name the header and the missing patch: %q", out)
	}
	if n := strings.Count(out, "GLOBAL"); n != 1 {
		t.Errorf("warned %d times, want exactly once (it is a startup-class message, not per-request)", n)
	}
}

// captureLog redirects the standard logger for the duration of fn.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()
	fn()
	return buf.String()
}
