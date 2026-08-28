package config

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// sharedEnv is the documented shared-ip form: one address, PANEL_LISTEN_IP unset.
func sharedEnv(over map[string]string) map[string]string {
	m := with(map[string]string{"PANEL_TOPOLOGY": "shared-ip", "PANEL_LISTEN_IP": ""})
	for k, v := range over {
		m[k] = v
	}
	return m
}

func TestTopologyDefaultsToDualIP(t *testing.T) {
	c, err := Load(MapEnv(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Topology != DualIP {
		t.Fatalf("topology = %q, want %q", c.Topology, DualIP)
	}
	if c.Topology.Shared() {
		t.Fatal("dual-ip reported itself as shared")
	}
}

// An unrecognised value must not fall back to a topology nobody chose: with one
// address configured, silently defaulting to dual-ip would fail on the "IPs must
// differ" rule and report the wrong problem entirely.
func TestUnknownTopologyIsRejected(t *testing.T) {
	for _, v := range []string{"shared", "shared_ip", "single-ip", "sharedip", "yes"} {
		_, err := Load(MapEnv(with(map[string]string{"PANEL_TOPOLOGY": v})))
		if err == nil {
			t.Fatalf("PANEL_TOPOLOGY=%q was accepted", v)
		}
		if !strings.Contains(err.Error(), "PANEL_TOPOLOGY") {
			t.Errorf("PANEL_TOPOLOGY=%q: error does not name the variable: %v", v, err)
		}
	}
}

func TestSharedIPAcceptsUnsetPanelIP(t *testing.T) {
	c, err := Load(MapEnv(sharedEnv(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Topology.Shared() {
		t.Fatal("topology is not shared")
	}
	if c.PanelListen != c.TTListen {
		t.Fatalf("panel listen %s != tt listen %s", c.PanelListen, c.TTListen)
	}
}

// Converting a dual-ip deployment should be a one-variable edit, so an explicitly
// equal PANEL_LISTEN_IP is accepted rather than pedantically refused.
func TestSharedIPAcceptsEqualPanelIP(t *testing.T) {
	c, err := Load(MapEnv(sharedEnv(map[string]string{"PANEL_LISTEN_IP": "203.0.113.10"})))
	if err != nil {
		t.Fatal(err)
	}
	if c.PanelListen.Addr() != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("panel listen = %s", c.PanelListen)
	}
}

// The inverted constraint: two addresses under the topology that has one.
func TestSharedIPRejectsDifferentPanelIP(t *testing.T) {
	_, err := Load(MapEnv(sharedEnv(map[string]string{"PANEL_LISTEN_IP": "203.0.113.11"})))
	if err == nil {
		t.Fatal("a second address was accepted under shared-ip")
	}
	for _, want := range []string{"PANEL_LISTEN_IP", "TT_LISTEN_IP", string(SharedIP)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

// ::ffff:203.0.113.10 and 203.0.113.10 are the same address. The dual-ip rule
// already compared after Unmap; the shared-ip rule must too, or the equality
// check rejects a correct configuration written in the other notation.
func TestSharedIPComparesAfterUnmap(t *testing.T) {
	if _, err := Load(MapEnv(sharedEnv(map[string]string{
		"PANEL_LISTEN_IP": "::ffff:203.0.113.10",
	}))); err != nil {
		t.Fatalf("v4-mapped form of the same address was rejected: %v", err)
	}
}

func TestSharedIPRejectsDifferentPanelPort(t *testing.T) {
	_, err := Load(MapEnv(sharedEnv(map[string]string{"PANEL_LISTEN_PORT": "8443"})))
	if err == nil {
		t.Fatal("a second port was accepted under shared-ip")
	}
	if !strings.Contains(err.Error(), "PANEL_LISTEN_PORT") {
		t.Errorf("error does not name the variable: %v", err)
	}
}

// dual-ip keeps its original rule, unchanged.
func TestDualIPStillRejectsEqualIPs(t *testing.T) {
	_, err := Load(MapEnv(with(map[string]string{"PANEL_LISTEN_IP": "203.0.113.10"})))
	if err == nil {
		t.Fatal("equal addresses accepted under dual-ip")
	}
	// The message should point at the way out, not just the wall.
	if !strings.Contains(err.Error(), string(SharedIP)) {
		t.Errorf("error does not mention the shared-ip alternative: %v", err)
	}
}

// PANEL_LISTEN_IP stays required under dual-ip: unset is only meaningful when one
// address serves both.
func TestDualIPStillRequiresPanelIP(t *testing.T) {
	if _, err := Load(MapEnv(with(map[string]string{"PANEL_LISTEN_IP": ""}))); err == nil {
		t.Fatal("dual-ip accepted a missing PANEL_LISTEN_IP")
	}
}

// A wildcard is rejected in both topologies. Under shared-ip it is still wrong:
// the endpoint binds the container address, and 0.0.0.0 as a *publish* address
// would put the panel on every host interface.
func TestSharedIPStillRejectsWildcard(t *testing.T) {
	if _, err := Load(MapEnv(sharedEnv(map[string]string{"TT_LISTEN_IP": "0.0.0.0"}))); err == nil {
		t.Fatal("wildcard accepted under shared-ip")
	}
}

// Under shared-ip both hostnames are SUPPOSED to resolve to the one address, so
// the dual-ip "both names resolve to the same address" error must not fire — it
// would refuse to start the correct configuration.
func TestDNSSharedIPAcceptsBothNamesOnOneAddress(t *testing.T) {
	c, err := Load(MapEnv(sharedEnv(nil)))
	if err != nil {
		t.Fatal(err)
	}
	shared := []netip.Addr{netip.MustParseAddr("203.0.113.10")}
	d := c.CheckDNSWith(context.Background(), func(context.Context, string) ([]netip.Addr, error) {
		return shared, nil
	})
	if len(d.Errors) != 0 {
		t.Fatalf("correct shared-ip DNS reported errors: %v", d.Errors)
	}
	if len(d.Warnings) != 0 {
		t.Fatalf("correct shared-ip DNS reported warnings: %v", d.Warnings)
	}
}

// A panel record left pointing at the old address warns but does not stop the
// boot: it may equally be a NAT deployment, and refusing to start would take a
// working VPN down over a record that only affects reaching the panel.
func TestDNSSharedIPWarnsOnStalePanelRecord(t *testing.T) {
	c, err := Load(MapEnv(sharedEnv(nil)))
	if err != nil {
		t.Fatal(err)
	}
	d := c.CheckDNSWith(context.Background(), func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == c.PanelHostname {
			return []netip.Addr{netip.MustParseAddr("203.0.113.11")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	})
	if len(d.Errors) != 0 {
		t.Fatalf("stale panel record was fatal: %v", d.Errors)
	}
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], c.PanelHostname) {
		t.Fatalf("expected one warning naming the panel host, got %v", d.Warnings)
	}
}

// dual-ip keeps the crossed-record error, which is the whole reason the check
// exists.
func TestDNSDualIPStillCatchesCrossedRecords(t *testing.T) {
	c, err := Load(MapEnv(valid()))
	if err != nil {
		t.Fatal(err)
	}
	d := c.CheckDNSWith(context.Background(), func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == c.TTHostname {
			return []netip.Addr{c.PanelListen.Addr()}, nil
		}
		return []netip.Addr{c.TTListen.Addr()}, nil
	})
	if len(d.Errors) == 0 {
		t.Fatal("crossed records no longer produce an error")
	}
}

func TestSummaryNamesTheTopology(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{valid(), string(DualIP)},
		{sharedEnv(nil), string(SharedIP)},
	} {
		c, err := Load(MapEnv(tc.env))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(c.Summary(), tc.want) {
			t.Errorf("summary does not name topology %q:\n%s", tc.want, c.Summary())
		}
	}
}
