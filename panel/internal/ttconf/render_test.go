package ttconf

import (
	"strings"
	"testing"
)

func baseInput() Input {
	return Input{
		ListenAddress:   "0.0.0.0:8443",
		ICMPInterface:   "eth0",
		EnableQUIC:      true,
		SpeedtestEnable: true,
		SpeedtestPath:   "/letsgo",
		PingEnable:      false,
		PingPath:        "/ping",
		CredentialsFile: "credentials.toml",
		RulesFile:       "rules.toml",
		Hosts: []Host{{
			Hostname:       "tt.example.com",
			CertChainPath:  "certs/tt/fullchain.pem",
			PrivateKeyPath: "certs/tt/privkey.pem",
			AllowedSNI:     []string{"www.microsoft.com"},
		}},
		Clients: []Client{
			{Username: "bob", Password: "pw-bob"},
			{Username: "alice", Password: "pw-alice"},
		},
		Rules: []Rule{
			{CIDR: "10.0.0.0/8", Action: "deny"},
			{ClientRandomPrefix: "aabbcc", Action: "allow"},
		},
	}
}

// Identical input must produce byte-identical output, every time. If it
// doesn't, the reconciler's hash flaps and the endpoint restart-loops.
// Rendered many times to defeat Go's randomised map iteration.
func TestRenderIsDeterministic(t *testing.T) {
	in := baseInput()
	first, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		got, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		if got != first {
			t.Fatalf("render %d differs from the first render", i)
		}
	}
}

// Client order in the DB must not change the output: credentials are sorted by
// username. baseInput lists bob before alice on purpose.
func TestClientOrderIndependence(t *testing.T) {
	in := baseInput()
	a, _ := Render(in)

	in.Clients[0], in.Clients[1] = in.Clients[1], in.Clients[0]
	b, _ := Render(in)

	if a.Credentials != b.Credentials {
		t.Error("credentials output depends on client order; hash would flap")
	}
	// alice must appear before bob regardless of input order.
	if strings.Index(a.Credentials, "alice") > strings.Index(a.Credentials, "bob") {
		t.Error("credentials not sorted by username")
	}
}

// Rule order, by contrast, is SEMANTIC and must be preserved exactly.
func TestRuleOrderPreserved(t *testing.T) {
	in := baseInput()
	out, _ := Render(in)
	deny := strings.Index(out.Rules, "10.0.0.0/8")
	allow := strings.Index(out.Rules, "aabbcc")
	if deny < 0 || allow < 0 || deny > allow {
		t.Errorf("rule order not preserved:\n%s", out.Rules)
	}
}

func TestQUICOmittedWhenDisabled(t *testing.T) {
	in := baseInput()
	on, _ := Render(in)
	if !strings.Contains(on.VPN, "[listen_protocols.quic]") {
		t.Error("QUIC block missing when enabled")
	}
	in.EnableQUIC = false
	off, _ := Render(in)
	if strings.Contains(off.VPN, "[listen_protocols.quic]") {
		t.Error("QUIC block present when disabled")
	}
	// An empty table is not the same as absence, and would fail the endpoint;
	// the whole block must be gone, not just its body.
	if strings.Contains(off.VPN, "quic") {
		t.Error("residual quic reference when disabled")
	}
}

func TestValidationRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Input)
	}{
		{"no listen addr", func(in *Input) { in.ListenAddress = "" }},
		{"no hosts", func(in *Input) { in.Hosts = nil }},
		{"bad action", func(in *Input) { in.Rules = []Rule{{CIDR: "10.0.0.0/8", Action: "maybe"}} }},
		{"empty rule", func(in *Input) { in.Rules = []Rule{{Action: "allow"}} }},
		// The endpoint mangles quote/backslash in credential values, so a
		// value containing them must be rejected, not silently corrupted.
		{"password with quote", func(in *Input) { in.Clients = []Client{{Username: "u", Password: `p"w`}} }},
		{"password with backslash", func(in *Input) { in.Clients = []Client{{Username: "u", Password: `p\w`}} }},
		{"username with control char", func(in *Input) { in.Clients = []Client{{Username: "u\x01", Password: "p"}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput()
			tc.mut(&in)
			if _, err := Render(in); err == nil {
				t.Error("expected validation error")
			}
		})
	}
}

func TestAllowedSNIRendersAsArray(t *testing.T) {
	in := baseInput()
	in.Hosts[0].AllowedSNI = []string{"a.example.com", "b.example.net"}
	out, _ := Render(in)
	if !strings.Contains(out.Hosts, `allowed_sni = ["a.example.com", "b.example.net"]`) {
		t.Errorf("allowed_sni array wrong:\n%s", out.Hosts)
	}
	// Absent when empty.
	in.Hosts[0].AllowedSNI = nil
	out, _ = Render(in)
	if strings.Contains(out.Hosts, "allowed_sni") {
		t.Error("allowed_sni should be omitted when empty")
	}
}
