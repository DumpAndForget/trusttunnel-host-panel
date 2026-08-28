package config

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func mustLoad(t *testing.T, over map[string]string) *Config {
	t.Helper()
	c, err := Load(MapEnv(with(over)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func staticLookup(m map[string][]string) Lookup {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		raw, ok := m[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		out := make([]netip.Addr, 0, len(raw))
		for _, s := range raw {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
}

func TestCheckDNS(t *testing.T) {
	const ttIP, panelIP = "203.0.113.10", "203.0.113.11"

	cases := []struct {
		name      string
		records   map[string][]string
		wantErr   string // substring; empty means no error expected
		wantWarn  string
		wantClean bool
	}{
		{
			name: "correct records",
			records: map[string][]string{
				"tt.example.com":    {ttIP},
				"panel.example.com": {panelIP},
			},
			wantClean: true,
		},
		{
			// The failure this check exists for: ACME answers each challenge on
			// the IP the hostname resolves to, so crossed records break issuance
			// for exactly one certificate.
			name: "crossed records",
			records: map[string][]string{
				"tt.example.com":    {panelIP},
				"panel.example.com": {ttIP},
			},
			wantErr: "crossed",
		},
		{
			name: "both names on one address",
			records: map[string][]string{
				"tt.example.com":    {ttIP},
				"panel.example.com": {ttIP},
			},
			wantErr: "both resolve to",
		},
		{
			// A host behind NAT binds a private address while DNS publishes the
			// public one. Refusing to start here would break real deployments.
			name: "NAT: resolves to a third address",
			records: map[string][]string{
				"tt.example.com":    {"198.51.100.7"},
				"panel.example.com": {"198.51.100.8"},
			},
			wantWarn: "fine behind NAT",
		},
		{
			// A resolver hiccup on restart must not take down a working VPN.
			name:     "resolution failure is not fatal",
			records:  map[string][]string{},
			wantWarn: "could not resolve",
		},
		{
			name: "multiple A records, one correct",
			records: map[string][]string{
				"tt.example.com":    {"198.51.100.7", ttIP},
				"panel.example.com": {panelIP},
			},
			wantClean: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustLoad(t, map[string]string{
				"TT_LISTEN_IP": ttIP, "PANEL_LISTEN_IP": panelIP,
			})
			d := c.CheckDNSWith(context.Background(), staticLookup(tc.records))

			joined := ""
			for _, e := range d.Errors {
				joined += e.Error() + "\n"
			}
			warns := strings.Join(d.Warnings, "\n")

			if tc.wantErr != "" {
				if !strings.Contains(joined, tc.wantErr) {
					t.Errorf("want error containing %q, got %q", tc.wantErr, joined)
				}
			} else if len(d.Errors) > 0 {
				t.Errorf("unexpected errors: %s", joined)
			}

			if tc.wantWarn != "" && !strings.Contains(warns, tc.wantWarn) {
				t.Errorf("want warning containing %q, got %q", tc.wantWarn, warns)
			}
			if tc.wantClean && len(d.Warnings) > 0 {
				t.Errorf("expected a clean result, got warnings: %s", warns)
			}
		})
	}
}

func TestCheckDNSSkip(t *testing.T) {
	c := mustLoad(t, map[string]string{"PANEL_SKIP_DNS_CHECK": "1"})
	d := c.CheckDNSWith(context.Background(), staticLookup(nil))
	if len(d.Errors) != 0 {
		t.Errorf("skip should suppress errors, got %v", d.Errors)
	}
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "skipped") {
		t.Errorf("skip should still say so: %v", d.Warnings)
	}
}
