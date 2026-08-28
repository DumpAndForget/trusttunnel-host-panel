package ttconf

import (
	"strings"
	"testing"

	"tt-panel/internal/settings"
)

func TestApplyEndpointSettingsRendersIntoRightFiles(t *testing.T) {
	in := Input{
		ListenAddress:   "0.0.0.0:8443",
		CredentialsFile: "credentials.toml",
		RulesFile:       "rules.toml",
		Hosts: []Host{{
			Hostname: "tt.example.com", CertChainPath: "certs/tt/fullchain.pem",
			PrivateKeyPath: "certs/tt/privkey.pem",
		}},
		Clients: []Client{{Username: "u", Password: "p"}},
	}
	// Seed the compiled defaults, then overlay a set of overrides.
	in.ApplyEndpointSettings(settings.DefaultsWith(nil))
	in.ApplyEndpointSettings(map[string]string{
		"ipv6_available":               "false",
		"auth_failure_status_code":     "405",
		"tcp_connections_timeout_secs": "12345",
		"enable_quic":                  "false",
		"allowed_sni":                  "a.example,b.example",
	})

	files, err := Render(in)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	// vpn.toml carries the restart-class overrides.
	for _, want := range []string{
		"ipv6_available = false",
		"auth_failure_status_code = 405",
		"tcp_connections_timeout_secs = 12345",
	} {
		if !strings.Contains(files.VPN, want) {
			t.Errorf("vpn.toml missing %q", want)
		}
	}
	// QUIC off → no quic listener block.
	if strings.Contains(files.VPN, "[listen_protocols.quic]") {
		t.Error("quic disabled but the quic block was rendered")
	}

	// allowed_sni is SIGHUP-class: it belongs in hosts.toml, never vpn.toml.
	if !strings.Contains(files.Hosts, "a.example") || !strings.Contains(files.Hosts, "b.example") {
		t.Errorf("hosts.toml missing allowed_sni:\n%s", files.Hosts)
	}
	if strings.Contains(files.VPN, "a.example") {
		t.Error("allowed_sni leaked into vpn.toml (wrong reload class)")
	}
}

// A defaults-only render is deterministic and produces a QUIC block by default.
func TestDefaultsRenderIsSaneAndDeterministic(t *testing.T) {
	build := func() string {
		in := Input{
			ListenAddress: "0.0.0.0:8443", CredentialsFile: "credentials.toml", RulesFile: "rules.toml",
			Hosts:   []Host{{Hostname: "h", CertChainPath: "c", PrivateKeyPath: "k"}},
			Clients: []Client{{Username: "u", Password: "p"}},
		}
		in.ApplyEndpointSettings(settings.DefaultsWith(nil))
		f, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		return f.VPN
	}
	a, b := build(), build()
	if a != b {
		t.Error("render is not deterministic")
	}
	if !strings.Contains(a, "auth_failure_status_code = 407") {
		t.Error("default auth_failure_status_code should be 407")
	}
}
