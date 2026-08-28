// Package settings defines the curated set of endpoint tunables an admin can
// change after deployment.
//
// Each setting has a reload class that decides what applying it costs:
//
//	ClassSIGHUP  → renders into hosts.toml → live tunnels survive (allowed_sni)
//	ClassRestart → renders into vpn.toml   → every live connection is terminated
//
// The package is pure domain: definitions, validation, and typed reads over a
// name→value map. Storage (the settings table, pending/active staging) lives in
// the store; rendering into TOML lives in ttconf; the reconciler and the admin UI
// consume the definitions here.
package settings

import (
	"fmt"
	"strconv"
	"strings"
)

// Class is the endpoint reload a setting change requires.
type Class int

const (
	ClassSIGHUP  Class = iota // hosts.toml — applies live
	ClassRestart              // vpn.toml — terminates every live connection
)

func (c Class) Critical() bool { return c == ClassRestart }

// Kind is a setting's value type, driving validation and the form control.
type Kind int

const (
	KindBool Kind = iota
	KindInt
	KindEnum
	KindPath
	KindList // comma-separated hostnames (allowed_sni)
)

// Def defines one setting.
type Def struct {
	Name     string   // e.g. "ipv6_available" — the vpn.toml/hosts.toml key
	Label    string   // human label for the UI
	Help     string   // one-line explanation
	Class    Class    // reload class
	Kind     Kind     // value type
	Options  []string // KindEnum
	Min, Max int64    // KindInt bounds (inclusive)
	Warn     string   // extra warning shown in the UI (security-sensitive settings)
	Default  string   // compiled default (raw form)
}

// DeeplinkProtocol is the one setting here the endpoint never sees: it changes
// what the panel writes into a deep link, not what the endpoint serves. It lives
// in this set anyway so an admin changes it where every other tunable lives, and
// ttconf simply has no mapping for it. SIGHUP class because it costs nothing —
// no restart, no dropped tunnel.
const DeeplinkProtocol = "deeplink_protocol"

// Key is the settings-table key for the active value.
func (d Def) Key() string { return "endpoint." + d.Name }

// Critical reports whether changing this setting drops live connections.
func (d Def) Critical() bool { return d.Class.Critical() }

// Defs is the curated set, in display order. The first two entries are the
// non-critical (SIGHUP) settings; the rest render into vpn.toml and restart.
var Defs = []Def{
	{Name: "allowed_sni", Label: "Allowed SNI", Class: ClassSIGHUP, Kind: KindList, Default: "",
		Help: "Alternative SNI hostnames accepted for the tunnel host. Applies live — no disconnect."},
	{Name: DeeplinkProtocol, Label: "Deep-link protocol", Class: ClassSIGHUP, Kind: KindEnum,
		Options: []string{"auto", "http2", "http3"}, Default: "auto",
		Help: "Upstream protocol advertised in QR codes and tt:// links. auto follows QUIC / HTTP-3; " +
			"http2 hands out HTTP/2 profiles even while the endpoint still serves HTTP/3, " +
			"which is what a client on a network that blocks UDP/443 needs. " +
			"Only affects links issued from now on — a client that already installed a profile keeps it."},
	{Name: "enable_quic", Label: "QUIC / HTTP-3", Class: ClassRestart, Kind: KindBool, Default: "true",
		Help: "Serve the HTTP/3 (QUIC) upstream alongside HTTP/2. Also the default deep-link protocol."},
	{Name: "speedtest_enable", Label: "Speedtest", Class: ClassRestart, Kind: KindBool, Default: "true",
		Help: "Expose the speedtest path on the tunnel host."},
	{Name: "speedtest_path", Label: "Speedtest path", Class: ClassRestart, Kind: KindPath, Default: "/letsgo"},
	{Name: "ping_enable", Label: "Ping", Class: ClassRestart, Kind: KindBool, Default: "false",
		Help: "Expose the ping path on the tunnel host."},
	{Name: "ping_path", Label: "Ping path", Class: ClassRestart, Kind: KindPath, Default: "/ping"},
	{Name: "ipv6_available", Label: "IPv6 available", Class: ClassRestart, Kind: KindBool, Default: "true",
		Help: "Route IPv6 connections instead of returning unreachable."},
	{Name: "allow_private_network_connections", Label: "Allow private-network connections",
		Class: ClassRestart, Kind: KindBool, Default: "false",
		Help: "Let tunnel clients reach hosts on the endpoint's own private network.",
		Warn: "Security-sensitive. Enabling this lets any authenticated tunnel client reach hosts on " +
			"the endpoint's private network (an SSRF-style exposure). Leave off unless you specifically need it."},
	{Name: "auth_failure_status_code", Label: "Auth-failure status code", Class: ClassRestart,
		Kind: KindEnum, Options: []string{"407", "405"}, Default: "407",
		Help: "HTTP status returned to a client that fails proxy authentication."},
	{Name: "tls_handshake_timeout_secs", Label: "TLS handshake timeout (s)", Class: ClassRestart,
		Kind: KindInt, Min: 1, Max: 300, Default: "10"},
	{Name: "client_listener_timeout_secs", Label: "Client listener timeout (s)", Class: ClassRestart,
		Kind: KindInt, Min: 1, Max: 86400, Default: "600"},
	{Name: "connection_establishment_timeout_secs", Label: "Connection establishment timeout (s)",
		Class: ClassRestart, Kind: KindInt, Min: 1, Max: 3600, Default: "30"},
	{Name: "tcp_connections_timeout_secs", Label: "TCP idle timeout (s)", Class: ClassRestart,
		Kind: KindInt, Min: 1, Max: 2592000, Default: "604800"},
	{Name: "udp_connections_timeout_secs", Label: "UDP idle timeout (s)", Class: ClassRestart,
		Kind: KindInt, Min: 1, Max: 86400, Default: "300"},
}

var byName = func() map[string]Def {
	m := make(map[string]Def, len(Defs))
	for _, d := range Defs {
		m[d.Name] = d
	}
	return m
}()

// Get returns the definition for a setting name.
func Get(name string) (Def, bool) { d, ok := byName[name]; return d, ok }

// DefaultsWith returns the compiled defaults for every setting, overlaid with the
// caller's ENV-backed overrides (only keys that name a real setting are taken).
// This is the effective default an unset database setting resolves to.
func DefaultsWith(env map[string]string) map[string]string {
	m := make(map[string]string, len(Defs))
	for _, d := range Defs {
		m[d.Name] = d.Default
	}
	for k, v := range env {
		if _, ok := byName[k]; ok {
			m[k] = v
		}
	}
	return m
}

// Validate normalises and validates a raw value, returning the canonical stored
// form. It is the single gate for anything that reaches the endpoint config.
func (d Def) Validate(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	switch d.Kind {
	case KindBool:
		switch strings.ToLower(raw) {
		case "true", "on", "1", "yes":
			return "true", nil
		case "false", "off", "0", "no", "":
			return "false", nil
		}
		return "", fmt.Errorf("%s: not a boolean", d.Name)
	case KindInt:
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return "", fmt.Errorf("%s: not a whole number", d.Name)
		}
		if n < d.Min || n > d.Max {
			return "", fmt.Errorf("%s: must be between %d and %d", d.Name, d.Min, d.Max)
		}
		return strconv.FormatInt(n, 10), nil
	case KindEnum:
		for _, o := range d.Options {
			if raw == o {
				return raw, nil
			}
		}
		return "", fmt.Errorf("%s: must be one of %s", d.Name, strings.Join(d.Options, ", "))
	case KindPath:
		if !strings.HasPrefix(raw, "/") {
			return "", fmt.Errorf("%s: must be an absolute path", d.Name)
		}
		if !tomlSafe(raw) {
			return "", fmt.Errorf("%s: contains an unsupported character", d.Name)
		}
		return raw, nil
	case KindList:
		var out []string
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if !tomlSafe(p) {
				return "", fmt.Errorf("%s: %q contains an unsupported character", d.Name, p)
			}
			out = append(out, p)
		}
		return strings.Join(out, ","), nil
	}
	return raw, nil
}

// tomlSafe mirrors ttconf.mustRenderable: the endpoint's non-standard TOML reader
// mangles quotes and backslashes, so a value carrying one cannot be represented.
func tomlSafe(s string) bool {
	for _, r := range s {
		if r == '"' || r == '\\' || r < 0x20 {
			return false
		}
	}
	return true
}

// BoolValue reads a stored bool.
func BoolValue(v string) bool { return v == "true" }

// IntValue reads a stored int (0 on garbage — validation prevents that on write).
func IntValue(v string) int { n, _ := strconv.Atoi(v); return n }

// ListValue splits a stored comma-separated list.
func ListValue(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}
