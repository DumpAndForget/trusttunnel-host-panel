package config

import (
	"strings"
	"testing"

	"tt-panel/internal/phrase"
)

// valid is the baseline: two distinct addresses, distinct subdomains, adequate salt.
func valid() map[string]string {
	return map[string]string{
		"BASE_DOMAIN_NAME":  "example.com",
		"TT_SUBDOMAIN":      "tt",
		"PANEL_SUBDOMAIN":   "panel",
		"TT_LISTEN_IP":      "203.0.113.10",
		"PANEL_LISTEN_IP":   "203.0.113.11",
		"PANEL_SALT":        strings.Repeat("s", 48),
		"POSTGRES_PASSWORD": "pw",
	}
}

// with overrides baseline keys; an empty value means "unset" (MapEnv returns ""
// for absent keys either way).
func with(over map[string]string) map[string]string {
	m := valid()
	for k, v := range over {
		m[k] = v
	}
	return m
}

// TestRejects checks that every invalid configuration is refused, and refused
// with a message that names the offending variable — an error the operator
// cannot act on is barely better than no error.
func TestRejects(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		wantSubs []string
	}{
		{
			name:     "identical IPs",
			env:      with(map[string]string{"PANEL_LISTEN_IP": "203.0.113.10"}),
			wantSubs: []string{"TT_LISTEN_IP", "PANEL_LISTEN_IP", "different addresses"},
		},
		{
			// The case naive string equality gets wrong: a wildcard bind covers
			// the other service's address, so it is the same collision.
			name:     "IPv4 wildcard",
			env:      with(map[string]string{"TT_LISTEN_IP": "0.0.0.0"}),
			wantSubs: []string{"TT_LISTEN_IP", "wildcard"},
		},
		{
			name:     "IPv6 wildcard",
			env:      with(map[string]string{"PANEL_LISTEN_IP": "::"}),
			wantSubs: []string{"PANEL_LISTEN_IP", "wildcard"},
		},
		{
			// ::ffff:203.0.113.10 IS 203.0.113.10. Comparing before Unmap would
			// let this through and produce two services fighting over one port.
			name:     "IPv4-mapped IPv6 duplicate",
			env:      with(map[string]string{"PANEL_LISTEN_IP": "::ffff:203.0.113.10"}),
			wantSubs: []string{"different addresses"},
		},
		{
			name:     "missing TT_LISTEN_IP",
			env:      with(map[string]string{"TT_LISTEN_IP": ""}),
			wantSubs: []string{"TT_LISTEN_IP", "required"},
		},
		{
			name:     "missing PANEL_LISTEN_IP",
			env:      with(map[string]string{"PANEL_LISTEN_IP": ""}),
			wantSubs: []string{"PANEL_LISTEN_IP", "required"},
		},
		{
			name:     "unparseable IP",
			env:      with(map[string]string{"TT_LISTEN_IP": "not-an-ip"}),
			wantSubs: []string{"TT_LISTEN_IP", "not a valid IP"},
		},
		{
			name:     "hostname instead of IP",
			env:      with(map[string]string{"PANEL_LISTEN_IP": "panel.example.com"}),
			wantSubs: []string{"PANEL_LISTEN_IP", "not a valid IP"},
		},
		{
			name:     "multicast",
			env:      with(map[string]string{"TT_LISTEN_IP": "224.0.0.1"}),
			wantSubs: []string{"multicast"},
		},
		{
			name:     "identical subdomains",
			env:      with(map[string]string{"PANEL_SUBDOMAIN": "tt"}),
			wantSubs: []string{"TT_SUBDOMAIN", "PANEL_SUBDOMAIN", "differ"},
		},
		{
			name:     "missing base domain",
			env:      with(map[string]string{"BASE_DOMAIN_NAME": ""}),
			wantSubs: []string{"BASE_DOMAIN_NAME", "required"},
		},
		{
			name:     "base domain is not a domain",
			env:      with(map[string]string{"BASE_DOMAIN_NAME": "localhost"}),
			wantSubs: []string{"BASE_DOMAIN_NAME", "not a domain"},
		},
		{
			name:     "port out of range",
			env:      with(map[string]string{"TT_LISTEN_PORT": "70000"}),
			wantSubs: []string{"TT_LISTEN_PORT", "out of range"},
		},
		{
			name:     "port not a number",
			env:      with(map[string]string{"PANEL_LISTEN_PORT": "https"}),
			wantSubs: []string{"PANEL_LISTEN_PORT", "not a number"},
		},
		{
			name:     "missing salt",
			env:      with(map[string]string{"PANEL_SALT": ""}),
			wantSubs: []string{"PANEL_SALT", "required"},
		},
		{
			name:     "salt too short",
			env:      with(map[string]string{"PANEL_SALT": "short"}),
			wantSubs: []string{"PANEL_SALT", "at least 32"},
		},
		{
			name:     "phrase words below the floor",
			env:      with(map[string]string{"PANEL_PHRASE_WORDS": "3"}),
			wantSubs: []string{"PANEL_PHRASE_WORDS", "out of range"},
		},
		{
			name:     "phrase words not a number",
			env:      with(map[string]string{"PANEL_PHRASE_WORDS": "twelve"}),
			wantSubs: []string{"PANEL_PHRASE_WORDS", "not a number"},
		},
		{
			name:     "unknown deep-link protocol",
			env:      with(map[string]string{"TT_DEEPLINK_PROTOCOL": "quic"}),
			wantSubs: []string{"TT_DEEPLINK_PROTOCOL", "auto, http2, or http3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(MapEnv(tc.env))
			if err == nil {
				t.Fatalf("expected rejection, got none")
			}
			msg := err.Error()
			for _, sub := range tc.wantSubs {
				if !strings.Contains(msg, sub) {
					t.Errorf("message does not mention %q\ngot: %s", sub, msg)
				}
			}
		})
	}
}

func TestAcceptsValid(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"baseline", valid()},
		{"same IP family, different ports is still two IPs", with(map[string]string{
			"TT_LISTEN_PORT": "443", "PANEL_LISTEN_PORT": "8443",
		})},
		{"IPv6 panel, IPv4 endpoint", with(map[string]string{
			"PANEL_LISTEN_IP": "2001:db8::1",
		})},
		{"loopback pair for local testing", with(map[string]string{
			"TT_LISTEN_IP": "127.0.0.1", "PANEL_LISTEN_IP": "127.0.0.2",
		})},
		{"salt from a long base64 value", with(map[string]string{
			"PANEL_SALT": strings.Repeat("A", 64),
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(MapEnv(tc.env)); err != nil {
				t.Fatalf("unexpected rejection: %v", err)
			}
		})
	}
}

func TestDerivedDefaults(t *testing.T) {
	c, err := Load(MapEnv(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.TTHostname, "tt.example.com"; got != want {
		t.Errorf("TTHostname = %q, want %q", got, want)
	}
	if got, want := c.PanelHostname, "panel.example.com"; got != want {
		t.Errorf("PanelHostname = %q, want %q", got, want)
	}
	if got, want := c.TTListen.String(), "203.0.113.10:443"; got != want {
		t.Errorf("TTListen = %q, want %q", got, want)
	}
	// TT_PUBLIC_ADDRESS defaults to the hostname, never to the possibly
	// non-routable literal in TT_LISTEN_IP.
	if got, want := c.TTPublicAddrs[0], "tt.example.com:443"; got != want {
		t.Errorf("TTPublicAddrs[0] = %q, want %q", got, want)
	}
	if c.PhraseWords != phrase.DefaultLength {
		t.Errorf("PhraseWords = %d, want the compiled default %d", c.PhraseWords, phrase.DefaultLength)
	}
	if c.DeeplinkProtocol != "auto" {
		t.Errorf("DeeplinkProtocol = %q, want auto", c.DeeplinkProtocol)
	}
}

// Both new knobs are read, and the protocol is case-insensitive — an operator
// writing HTTP2 in .env means http2.
func TestPhraseWordsAndDeeplinkProtocol(t *testing.T) {
	c, err := Load(MapEnv(with(map[string]string{
		"PANEL_PHRASE_WORDS":   "18",
		"TT_DEEPLINK_PROTOCOL": "HTTP2",
	})))
	if err != nil {
		t.Fatal(err)
	}
	if c.PhraseWords != 18 {
		t.Errorf("PhraseWords = %d, want 18", c.PhraseWords)
	}
	if c.DeeplinkProtocol != "http2" {
		t.Errorf("DeeplinkProtocol = %q, want http2", c.DeeplinkProtocol)
	}
	if got := c.EndpointSettingDefaults()["deeplink_protocol"]; got != "http2" {
		t.Errorf("deeplink_protocol default = %q, want http2", got)
	}
}

func TestDefaultPortAppliesToBoth(t *testing.T) {
	c, err := Load(MapEnv(with(map[string]string{"DEFAULT_PORT": "8443"})))
	if err != nil {
		t.Fatal(err)
	}
	if c.TTListen.Port() != 8443 || c.PanelListen.Port() != 8443 {
		t.Errorf("DEFAULT_PORT not applied: tt=%d panel=%d", c.TTListen.Port(), c.PanelListen.Port())
	}
}

func TestExplicitPortOverridesDefault(t *testing.T) {
	c, err := Load(MapEnv(with(map[string]string{
		"DEFAULT_PORT": "8443", "TT_LISTEN_PORT": "443",
	})))
	if err != nil {
		t.Fatal(err)
	}
	if c.TTListen.Port() != 443 || c.PanelListen.Port() != 8443 {
		t.Errorf("override wrong: tt=%d panel=%d", c.TTListen.Port(), c.PanelListen.Port())
	}
}

func TestAllowedSNIAndPublicAddrParsing(t *testing.T) {
	c, err := Load(MapEnv(with(map[string]string{
		"TT_ALLOWED_SNI":    " www.microsoft.com , cdn.example.net ,, ",
		"TT_PUBLIC_ADDRESS": "203.0.113.10:443, tt.example.com:443",
	})))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.TTAllowedSNI) != 2 || c.TTAllowedSNI[0] != "www.microsoft.com" {
		t.Errorf("TTAllowedSNI = %#v", c.TTAllowedSNI)
	}
	if len(c.TTPublicAddrs) != 2 {
		t.Errorf("TTPublicAddrs = %#v", c.TTPublicAddrs)
	}
}

// A single pass must surface every problem: fixing a deployment one error per
// restart is the loop this avoids.
func TestReportsAllProblemsAtOnce(t *testing.T) {
	_, err := Load(MapEnv(map[string]string{}))
	if err == nil {
		t.Fatal("expected errors")
	}
	msg := err.Error()
	for _, want := range []string{"BASE_DOMAIN_NAME", "TT_LISTEN_IP", "PANEL_LISTEN_IP", "PANEL_SALT"} {
		if !strings.Contains(msg, want) {
			t.Errorf("empty environment did not report %s\ngot: %s", want, msg)
		}
	}
}

func TestSummaryNeverLeaksSalt(t *testing.T) {
	secret := strings.Repeat("S3CR3T", 8)
	c, err := Load(MapEnv(with(map[string]string{"PANEL_SALT": secret})))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.Summary(), "S3CR3T") {
		t.Error("Summary() leaked the salt")
	}
}
