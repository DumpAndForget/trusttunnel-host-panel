// Package netcheck detects whether the container is seeing real client
// addresses or Docker's NAT.
//
// The whole point of the two-address topology is that both services
// observe true client IPs: it is what makes rules.toml CIDR rules meaningful and
// what lets the panel rate-limit per client. Docker's legacy userland proxy
// silently defeats this by rewriting the source address to the bridge gateway,
// and the symptom — every client appearing to come from one address — is easy to
// misread as a bug in our own code.
package netcheck

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
)

// ProcRoute is the default source for the container's routing table.
const ProcRoute = "/proc/net/route"

// DefaultGatewayV4 returns the container's IPv4 default gateway.
//
// /proc/net/route is a Linux-only, tab-separated table whose Gateway column is a
// little-endian hex word:
//
//	Iface  Destination  Gateway   Flags ...
//	eth0   00000000     010011AC  0003  ...
//
// A Destination of all-zeroes marks the default route.
func DefaultGatewayV4(path string) (netip.Addr, bool) {
	if path == "" {
		path = ProcRoute
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return netip.Addr{}, false
	}

	for i, line := range strings.Split(string(b), "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue // header
		}
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(f[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		var v4 [4]byte
		binary.LittleEndian.PutUint32(v4[:], binary.BigEndian.Uint32(raw))
		addr := netip.AddrFrom4(v4)
		if addr.IsUnspecified() {
			continue
		}
		return addr, true
	}
	return netip.Addr{}, false
}

// LooksProxied reports whether client is more plausibly Docker's NAT than a real
// peer. Both signals are heuristics, so callers should warn rather than refuse.
func LooksProxied(client, gateway netip.Addr) bool {
	client = client.Unmap()
	if !client.IsValid() {
		return false
	}
	if client.IsLoopback() {
		return true
	}
	return gateway.IsValid() && client == gateway.Unmap()
}

// Advice is the remediation to print when LooksProxied fires.
const Advice = `every client appears to come from one address — Docker's userland proxy is ` +
	`probably rewriting source IPs. Set {"userland-proxy": false} in the daemon's ` +
	`daemon.json and restart Docker, or CIDR rules and rate limiting will not work.`
