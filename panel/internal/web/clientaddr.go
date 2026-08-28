package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// listenerKind identifies which of the panel's listeners served a request. It
// exists because the two listeners have different threat models under shared-ip:
//
//   - listenerPublic is reachable from the internet — directly under dual-ip, and
//     through the endpoint's reverse proxy under shared-ip.
//   - listenerBreakGlass is the panel's own TLS listener under shared-ip,
//     published on 127.0.0.1 only and reached over an SSH tunnel. It is the way
//     back in when the endpoint is down or restart-looping.
//
// They must not share a rate-limit bucket: a flood on the public listener would
// otherwise empty the bucket the recovery path draws from, making the fix for an
// outage unreachable from the internet, by an attacker on the internet.
type listenerKind int

const (
	listenerPublic listenerKind = iota
	listenerBreakGlass
)

func (k listenerKind) String() string {
	if k == listenerBreakGlass {
		return "break-glass"
	}
	return "public"
}

type listenerKeyType struct{}

var listenerKey listenerKeyType

// withListener tags a request with the listener that accepted it.
func withListener(r *http.Request, k listenerKind) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), listenerKey, k))
}

// listenerOf reports which listener served a request. An untagged request counts
// as public: the conservative reading, since the public bucket is the smaller
// privilege and an untagged request is more likely a test or a future listener
// someone forgot to tag than the break-glass door.
func listenerOf(r *http.Request) listenerKind {
	if k, ok := r.Context().Value(listenerKey).(listenerKind); ok {
		return k
	}
	return listenerPublic
}

// forwardedHeader is what patches/0002-reverse-proxy-forwarded-for.patch sets on
// the endpoint's reverse-proxy hop. The endpoint OVERWRITES it with the address
// it observed at the TLS layer, so a client-supplied value never survives the
// hop — but see trustForwarded for why we still do not take that on faith.
const forwardedHeader = "X-Forwarded-For"

// clientAddr resolves the address a request is attributed to: rate limiting,
// session records (sessions.ip_enc), and the Docker-NAT warning all key on it.
//
// Under dual-ip this is simply the peer. Under shared-ip the peer of a
// reverse-proxied request is always 127.0.0.1 (the endpoint opens a fresh
// loopback connection per stream and passes no client identity of its own), so
// the forwarded header carries the real address.
//
// The header is honoured only when BOTH hold:
//
//	the topology is shared-ip, AND the peer is loopback.
//
// Two conditions, not one. Either alone is a spoofing hole: trusting the header
// on topology alone would let a container-network peer forge any address, and
// trusting it on loopback alone would honour it under dual-ip, where nothing
// legitimately sets it. Anywhere else the header is attacker-controlled input and
// is ignored outright.
func (s *Server) clientAddr(r *http.Request) netip.Addr {
	peer := peerAddr(r)
	if !s.trustForwarded(r, peer) {
		return peer
	}
	if fwd, ok := forwardedAddr(r.Header.Get(forwardedHeader)); ok {
		return fwd
	}

	// Loopback peer, shared-ip, and no usable header: the endpoint is running
	// without patches/0002. Everything still works, but every request now shares
	// one rate-limit bucket, so a single source can hold the panel at the stock
	// 500 for everyone, and every session records 127.0.0.1. Say so once — the
	// failure this warning exists to prevent is the silent kind.
	s.xffOnce.Do(func() {
		logf("WARNING: no %s on a reverse-proxied request — the endpoint appears to be built "+
			"without patches/0002-reverse-proxy-forwarded-for.patch. Rate limiting is now GLOBAL "+
			"(one bucket for every client, so any single source can lock everyone out) and session "+
			"addresses are recorded as 127.0.0.1", forwardedHeader)
	})
	return peer
}

func (s *Server) trustForwarded(r *http.Request, peer netip.Addr) bool {
	return s.cfg.Topology.Shared() &&
		listenerOf(r) == listenerPublic &&
		peer.IsValid() && peer.IsLoopback()
}

// forwardedAddr parses the header value. The endpoint sets a single address, but
// the header is a comma-separated list by definition, and the LAST element is the
// one added by the hop closest to us — the only element we have any reason to
// believe. Taking the first would hand an attacker control of the value by
// sending their own X-Forwarded-For, if a future upstream ever appends rather
// than overwrites.
func forwardedAddr(v string) (netip.Addr, bool) {
	if v == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(v, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if last == "" {
		return netip.Addr{}, false
	}
	// Tolerate an "addr:port" form; the address is what we want either way.
	if host, _, err := net.SplitHostPort(last); err == nil {
		last = host
	}
	addr, err := netip.ParseAddr(strings.Trim(last, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// peerAddr is the transport-level source of the connection.
func peerAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
