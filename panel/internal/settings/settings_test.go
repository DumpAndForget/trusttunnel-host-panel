package settings

import "testing"

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"ipv6_available", "on", "true", false},
		{"ipv6_available", "false", "false", false},
		{"ipv6_available", "maybe", "", true},
		{"auth_failure_status_code", "405", "405", false},
		{"auth_failure_status_code", "418", "", true},
		{"tls_handshake_timeout_secs", "10", "10", false},
		{"tls_handshake_timeout_secs", "0", "", true},     // below Min
		{"tls_handshake_timeout_secs", "99999", "", true}, // above Max
		{"tls_handshake_timeout_secs", "abc", "", true},   // not a number
		{"speedtest_path", "/letsgo", "/letsgo", false},
		{"speedtest_path", "letsgo", "", true},                  // not absolute
		{"speedtest_path", "/a\"b", "", true},                   // not TOML-safe
		{"allowed_sni", "a.com, b.com ,", "a.com,b.com", false}, // trims + drops empties
		{"allowed_sni", "", "", false},
		{"allowed_sni", "a\\b.com", "", true}, // not TOML-safe
	}
	for _, tc := range cases {
		d, ok := Get(tc.name)
		if !ok {
			t.Fatalf("unknown setting %q", tc.name)
		}
		got, err := d.Validate(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%s(%q): want error, got %q", tc.name, tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s(%q) = (%q, %v), want %q", tc.name, tc.in, got, err, tc.want)
		}
	}
}

// Every compiled default must itself validate — otherwise the endpoint would
// refuse the config we ship by default.
func TestDefaultsAreValid(t *testing.T) {
	for _, d := range Defs {
		if _, err := d.Validate(d.Default); err != nil {
			t.Errorf("default for %s (%q) is invalid: %v", d.Name, d.Default, err)
		}
	}
}

func TestDefaultsWith(t *testing.T) {
	m := DefaultsWith(map[string]string{
		"enable_quic": "false",  // ENV override
		"unknown_key": "ignore", // not a real setting → dropped
		"allowed_sni": "x.com",
	})
	if m["enable_quic"] != "false" {
		t.Errorf("enable_quic = %q, want the ENV override false", m["enable_quic"])
	}
	if m["ipv6_available"] != "true" {
		t.Errorf("ipv6_available = %q, want compiled default true", m["ipv6_available"])
	}
	if _, ok := m["unknown_key"]; ok {
		t.Error("unknown key leaked into the defaults map")
	}
	if m["allowed_sni"] != "x.com" {
		t.Errorf("allowed_sni = %q", m["allowed_sni"])
	}
}

// Everything that reaches vpn.toml is restart-class. The only live settings are
// allowed_sni (hosts.toml, SIGHUP) and deeplink_protocol (panel-side only, so it
// costs nothing at all) — a new entry must not quietly join them.
func TestOnlyKnownSettingsAreLive(t *testing.T) {
	live := map[string]bool{"allowed_sni": true, DeeplinkProtocol: true}
	for _, d := range Defs {
		if isLive := d.Class == ClassSIGHUP; isLive != live[d.Name] {
			t.Errorf("%s: class SIGHUP=%v, want %v", d.Name, isLive, live[d.Name])
		}
	}
}
