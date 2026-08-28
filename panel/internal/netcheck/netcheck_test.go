package netcheck

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Real /proc/net/route content from a container on the default bridge.
// Gateway 010011AC is little-endian for 172.17.0.1.
const sampleRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	010011AC	0003	0	0	0	00000000	0	0	0
eth0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
`

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultGatewayV4(t *testing.T) {
	gw, ok := DefaultGatewayV4(writeTemp(t, sampleRoute))
	if !ok {
		t.Fatal("expected a gateway")
	}
	if want := netip.MustParseAddr("172.17.0.1"); gw != want {
		t.Errorf("gateway = %s, want %s", gw, want)
	}
}

func TestDefaultGatewayV4NoDefaultRoute(t *testing.T) {
	const noDefault = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
`
	if _, ok := DefaultGatewayV4(writeTemp(t, noDefault)); ok {
		t.Error("expected no gateway")
	}
}

func TestDefaultGatewayV4MissingFile(t *testing.T) {
	// Non-Linux hosts have no /proc/net/route; degrade quietly rather than fail.
	if _, ok := DefaultGatewayV4(filepath.Join(t.TempDir(), "absent")); ok {
		t.Error("expected no gateway for a missing file")
	}
}

func TestLooksProxied(t *testing.T) {
	gw := netip.MustParseAddr("172.17.0.1")
	cases := []struct {
		name   string
		client string
		want   bool
	}{
		{"real public client", "198.51.100.7", false},
		{"docker gateway means NAT rewrote the source", "172.17.0.1", true},
		{"loopback", "127.0.0.1", true},
		{"other container on the same bridge", "172.17.0.5", false},
		{"IPv4-mapped gateway still matches", "::ffff:172.17.0.1", true},
		{"IPv6 client", "2001:db8::1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := LooksProxied(netip.MustParseAddr(tc.client), gw)
			if got != tc.want {
				t.Errorf("LooksProxied(%s) = %v, want %v", tc.client, got, tc.want)
			}
		})
	}
}

func TestLooksProxiedWithoutGateway(t *testing.T) {
	// Gateway detection failing must not turn every client into a false positive.
	if LooksProxied(netip.MustParseAddr("198.51.100.7"), netip.Addr{}) {
		t.Error("no gateway should not imply proxied")
	}
	if !LooksProxied(netip.MustParseAddr("127.0.0.1"), netip.Addr{}) {
		t.Error("loopback should still be flagged")
	}
}
