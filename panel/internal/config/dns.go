package config

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// Diagnosis separates conditions that must stop the boot from conditions the
// operator should see but that do not justify taking a working deployment down.
type Diagnosis struct {
	Errors   []error
	Warnings []string
}

func (d *Diagnosis) errf(format string, a ...any) {
	d.Errors = append(d.Errors, fmt.Errorf(format, a...))
}

func (d *Diagnosis) warnf(format string, a ...any) {
	d.Warnings = append(d.Warnings, fmt.Sprintf(format, a...))
}

// CheckDNS looks for the specific misconfiguration that is expensive to debug
// later: records crossed between the two hostnames. ACME HTTP-01 answers each
// challenge on the IP its hostname resolves to, so crossed records fail issuance
// for exactly one of the two certificates — a failure that reads like a certbot
// bug rather than a DNS mistake.
//
// Deliberately NOT an error when a hostname resolves to some third address: a
// host behind NAT legitimately binds a private address while DNS publishes the
// public one. Treating that as fatal would refuse to start perfectly good
// deployments. Likewise a resolver failure is a warning, not an error — a
// transient DNS hiccup at boot must not take down a working VPN on restart.
func (c *Config) CheckDNS(ctx context.Context, r *net.Resolver) Diagnosis {
	if r == nil {
		r = net.DefaultResolver
	}
	return c.CheckDNSWith(ctx, func(ctx context.Context, host string) ([]netip.Addr, error) {
		return r.LookupNetIP(ctx, "ip", host)
	})
}

// Lookup resolves a hostname. Injected so the crossed-record logic is testable
// without a live resolver.
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

// CheckDNSWith is CheckDNS against an arbitrary resolver.
func (c *Config) CheckDNSWith(ctx context.Context, lookup Lookup) Diagnosis {
	var d Diagnosis
	if c.SkipDNSCheck {
		d.warnf("DNS verification skipped (PANEL_SKIP_DNS_CHECK is set)")
		return d
	}

	ttAddrs := c.resolve(ctx, lookup, c.TTHostname, &d)
	panelAddrs := c.resolve(ctx, lookup, c.PanelHostname, &d)

	// Under shared-ip the crossed-record failure cannot exist: there is one
	// address, so both challenges are answered on it and both names are SUPPOSED
	// to resolve there. What is worth saying is the opposite case — a panel record
	// left pointing at the old dual-ip address, which sends admins somewhere that
	// no longer serves the panel while everything else looks healthy.
	if c.Topology.Shared() {
		shared := c.TTListen.Addr()
		for _, h := range []struct {
			host string
			got  []netip.Addr
		}{{c.TTHostname, ttAddrs}, {c.PanelHostname, panelAddrs}} {
			if len(h.got) == 0 || containsAddr(h.got, shared) {
				continue
			}
			d.warnf("%s resolves to %s but the shared listen address is %s; "+
				"fine behind NAT, otherwise a stale record from a %s deployment",
				h.host, formatAddrs(h.got), shared, DualIP)
		}
		return d
	}

	check := func(host string, got []netip.Addr, own, other netip.Addr, ownVar, otherHost string) {
		if len(got) == 0 {
			return
		}
		switch {
		case containsAddr(got, own):
			// correct
		case containsAddr(got, other):
			d.errf("DNS is crossed: %s resolves to %s, which is %s — the address serving %s. "+
				"ACME will fail for one of the two certificates",
				host, other, otherHost, otherHost)
		default:
			d.warnf("%s resolves to %s but %s is %s; fine behind NAT, wrong otherwise",
				host, formatAddrs(got), ownVar, own)
		}
	}

	check(c.TTHostname, ttAddrs, c.TTListen.Addr(), c.PanelListen.Addr(),
		"TT_LISTEN_IP", c.PanelHostname)
	check(c.PanelHostname, panelAddrs, c.PanelListen.Addr(), c.TTListen.Addr(),
		"PANEL_LISTEN_IP", c.TTHostname)

	// Both names pointing at one address cannot be right, whatever that address
	// is: the two services are on different addresses by construction.
	if len(ttAddrs) > 0 && len(panelAddrs) > 0 && sameAddrSet(ttAddrs, panelAddrs) {
		d.errf("%s and %s both resolve to %s — they must resolve to the two different listen addresses",
			c.TTHostname, c.PanelHostname, formatAddrs(ttAddrs))
	}

	return d
}

func (c *Config) resolve(ctx context.Context, lookup Lookup, host string, d *Diagnosis) []netip.Addr {
	if host == "" {
		return nil
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		d.warnf("could not resolve %s: %v (certificate issuance will fail until DNS is correct)", host, err)
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out
}

func containsAddr(haystack []netip.Addr, needle netip.Addr) bool {
	if !needle.IsValid() {
		return false
	}
	for _, a := range haystack {
		if a == needle.Unmap() {
			return true
		}
	}
	return false
}

func sameAddrSet(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !containsAddr(b, x) {
			return false
		}
	}
	return true
}

func formatAddrs(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	if len(s) == 1 {
		return s[0]
	}
	return "[" + join(s, ", ") + "]"
}

func join(s []string, sep string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += sep
		}
		out += v
	}
	return out
}
