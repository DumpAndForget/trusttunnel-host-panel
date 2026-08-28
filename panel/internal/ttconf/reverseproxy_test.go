package ttconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goldenInput is baseInput with the endpoint tunables filled in at their real
// defaults rather than left at Go's zero values. testdata/dualip_golden was
// rendered from exactly this input, so the two must stay in step: a golden
// full of `tls_handshake_timeout_secs = 0` would pin bytes no deployment ever
// produces.
func goldenInput() Input {
	in := baseInput()
	in.IPv6Available = true
	in.AllowPrivateNetwork = false
	in.AuthFailureStatusCode = 407
	in.TLSHandshakeTimeout = 10
	in.ClientListenerTimeout = 600
	in.ConnEstablishmentTimeout = 30
	in.TCPTimeout = 604800
	in.UDPTimeout = 300
	return in
}

// sharedInput is goldenInput plus the shared-ip wiring.
func sharedInput() Input {
	in := goldenInput()
	in.ReverseProxy = &ReverseProxy{
		OriginAddress: "127.0.0.1:8445",
		Host: ReverseProxyHost{
			Hostname:       "panel.example.com",
			CertChainPath:  "certs/panel/fullchain.pem",
			PrivateKeyPath: "certs/panel/privkey.pem",
		},
	}
	return in
}

// testdata/dualip_golden holds the four files as rendered before the
// shared-ip topology was added — generated from the code at that point, not
// from the code under test. A dual-ip render must still produce those exact
// bytes.
//
// This is not pedantry about whitespace. The reconciler decides whether to
// restart the endpoint by hashing the rendered files; a single byte of drift
// makes every existing deployment restart its endpoint on upgrade, dropping every
// live tunnel, for a feature it does not even use.
func TestDualIPRenderIsByteIdentical(t *testing.T) {
	got, err := Render(goldenInput())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, have string }{
		{"vpn.toml", got.VPN},
		{"hosts.toml", got.Hosts},
		{"credentials.toml", got.Credentials},
		{"rules.toml", got.Rules},
	} {
		want, err := os.ReadFile(filepath.Join("testdata", "dualip_golden", tc.name))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.have != string(want) {
			t.Errorf("%s drifted from the golden render.\n--- want ---\n%s\n--- got ---\n%s",
				tc.name, want, tc.have)
		}
	}
}

// The absence of the blocks under dual-ip is the mechanism behind the gate
// above, so assert it directly too: a future refactor that emits an empty
// [reverse_proxy] table would be a valid TOML file and a broken endpoint.
func TestDualIPEmitsNoReverseProxy(t *testing.T) {
	got, err := Render(goldenInput())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.VPN, "reverse_proxy") {
		t.Error("vpn.toml mentions reverse_proxy under dual-ip")
	}
	if strings.Contains(got.Hosts, "reverse_proxy_hosts") {
		t.Error("hosts.toml has a reverse_proxy_hosts entry under dual-ip")
	}
}

func TestSharedIPRendersBothBlocks(t *testing.T) {
	got, err := Render(sharedInput())
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"[reverse_proxy]",
		`server_address = "127.0.0.1:8445"`,
		`path_mask = "` + ReverseProxyPathMask + `"`,
		"h3_backward_compatibility = false",
	} {
		if !strings.Contains(got.VPN, want) {
			t.Errorf("vpn.toml missing %q", want)
		}
	}
	for _, want := range []string{
		"[[reverse_proxy_hosts]]",
		`hostname = "panel.example.com"`,
		`cert_chain_path = "certs/panel/fullchain.pem"`,
		`private_key_path = "certs/panel/privkey.pem"`,
	} {
		if !strings.Contains(got.Hosts, want) {
			t.Errorf("hosts.toml missing %q", want)
		}
	}

	// The main host must survive intact — the reverse-proxy entry is additive.
	if !strings.Contains(got.Hosts, "[[main_hosts]]") ||
		!strings.Contains(got.Hosts, `hostname = "tt.example.com"`) {
		t.Error("hosts.toml lost its main host")
	}
}

// The single most dangerous value in this file. "/" matches
// every path on the MAIN hosts, so it diverts non-CONNECT forwarded requests off
// the tunnel and into the panel — while the panel itself keeps working, which is
// what makes it hard to spot. Upstream validation accepts "/" happily; this
// constant is the only thing standing in the way.
func TestPathMaskCannotBeRootOrEmpty(t *testing.T) {
	if ReverseProxyPathMask == "/" {
		t.Fatal(`path_mask is "/": every non-CONNECT request on the tunnel host now goes to the panel`)
	}
	if !strings.HasPrefix(ReverseProxyPathMask, "/") {
		t.Fatalf("path_mask %q must start with / (upstream ReverseProxySettings::validate rejects it otherwise)",
			ReverseProxyPathMask)
	}
	if len(ReverseProxyPathMask) < 4 {
		t.Fatalf("path_mask %q is short enough to collide with a real request path", ReverseProxyPathMask)
	}
}

func TestSharedIPRenderIsDeterministic(t *testing.T) {
	in := sharedInput()
	first, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		got, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		if got != first {
			t.Fatalf("shared-ip render %d differs from the first", i)
		}
	}
}

// Upstream refuses to start when a hostname appears in two host classes, and the
// panic it produces (exit 101) names neither variable. Catching it here reports
// the actual mistake.
func TestReverseProxyHostnameCollisions(t *testing.T) {
	t.Run("same as main host", func(t *testing.T) {
		in := sharedInput()
		in.ReverseProxy.Host.Hostname = in.Hosts[0].Hostname
		if _, err := Render(in); err == nil {
			t.Fatal("expected a collision error, got none")
		}
	})

	t.Run("listed as an allowed_sni of the main host", func(t *testing.T) {
		in := sharedInput()
		in.Hosts[0].AllowedSNI = append(in.Hosts[0].AllowedSNI, in.ReverseProxy.Host.Hostname)
		if _, err := Render(in); err == nil {
			t.Fatal("expected a collision error, got none")
		}
	})
}

func TestReverseProxyRequiresCompleteWiring(t *testing.T) {
	for name, mutate := range map[string]func(*ReverseProxy){
		"no origin":   func(rp *ReverseProxy) { rp.OriginAddress = "" },
		"no hostname": func(rp *ReverseProxy) { rp.Host.Hostname = "" },
		"no cert":     func(rp *ReverseProxy) { rp.Host.CertChainPath = "" },
		"no key":      func(rp *ReverseProxy) { rp.Host.PrivateKeyPath = "" },
	} {
		t.Run(name, func(t *testing.T) {
			in := sharedInput()
			mutate(in.ReverseProxy)
			if _, err := Render(in); err == nil {
				t.Fatal("expected an error for incomplete reverse-proxy wiring")
			}
		})
	}
}
