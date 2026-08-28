// Package config parses and validates the panel's environment.
// Two topologies: dual-ip (separate addresses) and shared-ip (SNI split).
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"tt-panel/internal/phrase"
)

// Container-side ports (fixed, not operator-configurable).
const (
	EndpointPort = 8443
	PanelTLSPort = 8444
	ACMEPort     = 80

	// Panel's cleartext origin under shared-ip (loopback only).
	PanelOriginPort = 8445

	DefaultPort  = 443
	MinSaltBytes = 32
)

// Topology selects how the panel is exposed.
type Topology string

const (
	DualIP   Topology = "dual-ip"
	SharedIP Topology = "shared-ip"
)

// Shared reports whether topology is shared-ip.
func (t Topology) Shared() bool { return t == SharedIP }

// Env resolves an environment variable (injected for testability).
type Env func(string) string

func OSEnv(k string) string                { return os.Getenv(k) }
func MapEnv(m map[string]string) Env       { return func(k string) string { return m[k] } }

type Config struct {
	// Topology is deploy-time only; not editable live.
	Topology Topology

	TTListen    netip.AddrPort
	PanelListen netip.AddrPort

	BaseDomain     string
	TTSubdomain    string
	PanelSubdomain string
	TTHostname     string
	PanelHostname  string

	TTPublicAddrs []string
	TTAllowedSNI  []string

	Salt []byte

	ACMEEmail    string
	ACMEStaging  bool
	ACMEServer   string
	ACMECABundle string
	ACMERenew    time.Duration
	ACMEDisabled bool
	ProbeClient  string

	EnableQUIC       bool
	DeeplinkProtocol string
	SpeedtestEnable  bool
	SpeedtestPath    string
	PingEnable       bool
	PingPath         string

	// Passphrase entropy (words); security boundary.
	PhraseWords int

	LogLevel     string
	SkipDNSCheck bool

	DatabaseURLRaw                           string
	PGHost, PGPort, PGDB, PGUser, PGPassword string
}

// Load parses and validates, returning all errors in one pass.
func Load(env Env) (*Config, error) {
	c := &Config{}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	// ---------------------------------------------------------------- naming
	c.BaseDomain = strings.TrimSpace(env("BASE_DOMAIN_NAME"))
	c.TTSubdomain = orDefault(env("TT_SUBDOMAIN"), "tt")
	c.PanelSubdomain = orDefault(env("PANEL_SUBDOMAIN"), "panel")

	switch {
	case c.BaseDomain == "":
		bad("BASE_DOMAIN_NAME is required")
	case strings.ContainsAny(c.BaseDomain, " /:"), !strings.Contains(c.BaseDomain, "."):
		bad("BASE_DOMAIN_NAME %q is not a domain name", c.BaseDomain)
	}
	if c.TTSubdomain == c.PanelSubdomain {
		bad("TT_SUBDOMAIN and PANEL_SUBDOMAIN must differ (both are %q)", c.TTSubdomain)
	}

	if c.BaseDomain != "" {
		c.TTHostname = orDefault(env("TT_HOSTNAME"), c.TTSubdomain+"."+c.BaseDomain)
		c.PanelHostname = c.PanelSubdomain + "." + c.BaseDomain
	}

	// ------------------------------------------------------------- topology
	// Parsed before the addresses, because it decides what the address rules are.
	// An unrecognised value is an error rather than a fallback to the default: a
	// typo in PANEL_TOPOLOGY must not silently deploy the other topology.
	switch t := Topology(strings.ToLower(orDefault(env("PANEL_TOPOLOGY"), string(DualIP)))); t {
	case DualIP, SharedIP:
		c.Topology = t
	default:
		bad("PANEL_TOPOLOGY %q must be %q or %q", t, DualIP, SharedIP)
		c.Topology = DualIP // keep the remaining address checks meaningful
	}

	// ------------------------------------------------------------ addresses
	defPort := DefaultPort
	if raw := strings.TrimSpace(env("DEFAULT_PORT")); raw != "" {
		p, err := parsePort(raw)
		if err != nil {
			bad("DEFAULT_PORT: %v", err)
		} else {
			defPort = p
		}
	}

	ttAddr, err := parseListenIP("TT_LISTEN_IP", env("TT_LISTEN_IP"))
	if err != nil {
		bad("%v", err)
	}

	// PANEL_LISTEN_IP is required under dual-ip and optional under shared-ip,
	// where unset is the normal form and "equal to TT_LISTEN_IP" is accepted so
	// that converting an existing .env is a one-variable edit.
	var panelAddr netip.Addr
	rawPanelIP := strings.TrimSpace(env("PANEL_LISTEN_IP"))
	switch {
	case c.Topology.Shared() && rawPanelIP == "":
		panelAddr = ttAddr
	default:
		panelAddr, err = parseListenIP("PANEL_LISTEN_IP", rawPanelIP)
		if err != nil {
			bad("%v", err)
		}
	}

	ttPort := defPort
	if raw := strings.TrimSpace(env("TT_LISTEN_PORT")); raw != "" {
		if p, err := parsePort(raw); err != nil {
			bad("TT_LISTEN_PORT: %v", err)
		} else {
			ttPort = p
		}
	}
	panelPort := defPort
	if raw := strings.TrimSpace(env("PANEL_LISTEN_PORT")); raw != "" {
		if p, err := parsePort(raw); err != nil {
			bad("PANEL_LISTEN_PORT: %v", err)
		} else {
			panelPort = p
		}
	}

	if ttAddr.IsValid() {
		c.TTListen = netip.AddrPortFrom(ttAddr, uint16(ttPort))
	}
	if panelAddr.IsValid() {
		c.PanelListen = netip.AddrPortFrom(panelAddr, uint16(panelPort))
	}

	// The governing address constraint, and it inverts with the topology. Compared
	// after Unmap so that ::ffff:1.2.3.4 and 1.2.3.4 are recognised as the same
	// address rather than sneaking past in either direction.
	if ttAddr.IsValid() && panelAddr.IsValid() {
		switch {
		case !c.Topology.Shared() && ttAddr == panelAddr:
			bad("TT_LISTEN_IP and PANEL_LISTEN_IP must be different addresses under "+
				"PANEL_TOPOLOGY=%s (both are %s); set PANEL_TOPOLOGY=%s to serve both from "+
				"one address", DualIP, ttAddr, SharedIP)
		case c.Topology.Shared() && ttAddr != panelAddr:
			bad("PANEL_LISTEN_IP %s must be unset or equal to TT_LISTEN_IP %s under "+
				"PANEL_TOPOLOGY=%s (one address serves both, split by SNI)",
				panelAddr, ttAddr, SharedIP)
		}
	}

	// Under shared-ip there is one public listener, so a panel port that differs
	// from the endpoint's describes a second bind that does not exist. Accepting it
	// would put a wrong port in the boot summary and in every operator's mental
	// model of the deployment.
	if c.Topology.Shared() && panelPort != ttPort {
		bad("PANEL_LISTEN_PORT %d must be unset or equal to TT_LISTEN_PORT %d under "+
			"PANEL_TOPOLOGY=%s", panelPort, ttPort, SharedIP)
	}

	// --------------------------------------------------------------- crypto
	salt, err := loadSalt(env)
	if err != nil {
		bad("%v", err)
	}
	c.Salt = salt

	// ----------------------------------------------------------------- misc
	c.TTPublicAddrs = splitList(env("TT_PUBLIC_ADDRESS"))
	if len(c.TTPublicAddrs) == 0 && c.TTHostname != "" {
		c.TTPublicAddrs = []string{fmt.Sprintf("%s:%d", c.TTHostname, ttPort)}
	}
	c.TTAllowedSNI = splitList(env("TT_ALLOWED_SNI"))

	c.ACMEEmail = strings.TrimSpace(env("ACME_EMAIL"))
	c.ACMEStaging = isTrue(env("ACME_STAGING"))
	c.ACMEServer = strings.TrimSpace(env("ACME_SERVER"))
	c.ACMECABundle = strings.TrimSpace(env("ACME_CA_BUNDLE"))
	c.ProbeClient = orDefault(env("TT_M1_USER"), "m1user")

	// Without an account contact or an explicit directory URL there is nothing to
	// issue against. Staying on the self-signed placeholders is the right
	// behaviour for local bring-up, and saying so beats failing obscurely later.
	c.ACMEDisabled = c.ACMEEmail == "" && c.ACMEServer == ""

	// QUIC/HTTP3 defaults on. It is forced on when ACME is disabled (local
	// bring-up on self-signed), matching the endpoint config the reconciler
	// renders, so the deep link's upstream_protocol agrees with what the endpoint
	// actually serves.
	c.EnableQUIC = c.ACMEDisabled || envBool(env("TT_ENABLE_QUIC"), true)

	c.DeeplinkProtocol = strings.ToLower(orDefault(env("TT_DEEPLINK_PROTOCOL"), "auto"))
	switch c.DeeplinkProtocol {
	case "auto", "http2", "http3":
	default:
		bad("TT_DEEPLINK_PROTOCOL %q must be auto, http2, or http3", c.DeeplinkProtocol)
	}

	// Endpoint-tunable defaults. These seed the settings the admin can
	// later override live from the database.
	c.SpeedtestEnable = envBool(env("TT_SPEEDTEST_ENABLE"), true)
	c.SpeedtestPath = orDefault(env("TT_SPEEDTEST_PATH"), "/letsgo")
	c.PingEnable = envBool(env("TT_PING_ENABLE"), false)
	c.PingPath = orDefault(env("TT_PING_PATH"), "/ping")

	c.ACMERenew = 12 * time.Hour
	if raw := strings.TrimSpace(env("ACME_RENEW_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Minute {
			bad("ACME_RENEW_INTERVAL %q must be a duration of at least 1m (e.g. 12h)", raw)
		} else {
			c.ACMERenew = d
		}
	}

	// Passphrase length. Out-of-range is an error rather than a clamp: silently
	// handing out 6-word phrases to someone who asked for 3 is exactly the kind of
	// quiet weakening this config is meant to prevent.
	c.PhraseWords = phrase.DefaultLength
	if raw := strings.TrimSpace(env("PANEL_PHRASE_WORDS")); raw != "" {
		n, err := strconv.Atoi(raw)
		switch {
		case err != nil:
			bad("PANEL_PHRASE_WORDS %q is not a number", raw)
		case n < phrase.MinLength || n > phrase.MaxLength:
			bad("PANEL_PHRASE_WORDS %d is out of range %d-%d", n, phrase.MinLength, phrase.MaxLength)
		default:
			c.PhraseWords = n
		}
	}

	c.SkipDNSCheck = isTrue(env("PANEL_SKIP_DNS_CHECK"))
	c.LogLevel = orDefault(env("TT_LOG_LEVEL"), "info")

	// Database. A full DATABASE_URL wins; otherwise assemble from parts. The
	// password is the one credential we do not want to fail late on.
	c.DatabaseURLRaw = strings.TrimSpace(env("DATABASE_URL"))
	if c.DatabaseURLRaw == "" {
		c.PGHost = orDefault(env("POSTGRES_HOST"), "db")
		c.PGDB = orDefault(env("POSTGRES_DB"), "ttpanel")
		c.PGUser = orDefault(env("POSTGRES_USER"), "ttpanel")
		c.PGPassword = env("POSTGRES_PASSWORD")
		c.PGPort = orDefault(env("POSTGRES_PORT"), "5432")
		if c.PGPassword == "" {
			bad("POSTGRES_PASSWORD is required (or provide a full DATABASE_URL)")
		}
	}

	return c, errors.Join(errs...)
}

// DatabaseURL returns the DSN for pgx. A supplied DATABASE_URL is used verbatim;
// otherwise the parts are assembled with URL-safe escaping of the password.
func (c *Config) DatabaseURL() string {
	if c.DatabaseURLRaw != "" {
		return c.DatabaseURLRaw
	}
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.PGUser, c.PGPassword),
		Host:   net.JoinHostPort(c.PGHost, c.PGPort),
		Path:   "/" + c.PGDB,
	}
	q := u.Query()
	q.Set("sslmode", "disable") // panel<->db is on the private compose network
	u.RawQuery = q.Encode()
	return u.String()
}

// parseListenIP enforces the address rules for the two topologies.
func parseListenIP(name, raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, fmt.Errorf("%s is required (no default: the two listen IPs must be chosen explicitly and must differ)", name)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s %q is not a valid IP address", name, raw)
	}
	addr = addr.Unmap()

	// A wildcard bind swallows the other service's address. It is the same
	// collision as equal IPs, just spelled differently, so it gets the same
	// treatment rather than being discovered later as a port conflict.
	if addr.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("%s must be a specific address, not the wildcard %q "+
			"(a wildcard bind covers the other service's address too)", name, raw)
	}
	if addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%s %q is a multicast address", name, raw)
	}
	return addr, nil
}

func parsePort(raw string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", raw)
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("%d is out of range 1-65535", p)
	}
	return p, nil
}

// loadSalt reads PANEL_SALT_FILE in preference to PANEL_SALT, so a Docker secret
// beats a value sitting in the environment of every process in the container.
func loadSalt(env Env) ([]byte, error) {
	if path := strings.TrimSpace(env("PANEL_SALT_FILE")); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("PANEL_SALT_FILE %q: %v", path, err)
		}
		b = []byte(strings.TrimSpace(string(b)))
		if len(b) < MinSaltBytes {
			return nil, fmt.Errorf("PANEL_SALT_FILE %q holds %d bytes, need at least %d",
				path, len(b), MinSaltBytes)
		}
		return b, nil
	}

	raw := strings.TrimSpace(env("PANEL_SALT"))
	if raw == "" {
		return nil, errors.New("PANEL_SALT (or PANEL_SALT_FILE) is required — " +
			"generate one with: openssl rand -base64 48")
	}
	if len(raw) < MinSaltBytes {
		return nil, fmt.Errorf("PANEL_SALT is %d bytes, need at least %d", len(raw), MinSaltBytes)
	}
	return []byte(raw), nil
}

func orDefault(v, def string) string {
	if v = strings.TrimSpace(v); v != "" {
		return v
	}
	return def
}

func splitList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// envBool reads a boolean ENV value, returning def when it is unset.
func envBool(v string, def bool) bool {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return isTrue(v)
}

// EndpointSettingDefaults returns the ENV-backed defaults for the admin-tunable
// endpoint settings as a name→value map. The compiled defaults for the
// rest live in the settings package; a caller overlays this on top of those. An
// unset DB setting resolves to these values.
func (c *Config) EndpointSettingDefaults() map[string]string {
	m := map[string]string{
		"enable_quic":      boolStr(c.EnableQUIC),
		"speedtest_enable": boolStr(c.SpeedtestEnable),
		"ping_enable":      boolStr(c.PingEnable),
	}
	// Only non-empty string values override the compiled defaults — an unset path
	// falls through rather than blanking it.
	if c.DeeplinkProtocol != "" {
		m["deeplink_protocol"] = c.DeeplinkProtocol
	}
	if c.SpeedtestPath != "" {
		m["speedtest_path"] = c.SpeedtestPath
	}
	if c.PingPath != "" {
		m["ping_path"] = c.PingPath
	}
	if len(c.TTAllowedSNI) > 0 {
		m["allowed_sni"] = strings.Join(c.TTAllowedSNI, ",")
	}
	return m
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// Summary is the human-readable resolved configuration, for the boot log and the
// panel status page. It never includes the salt.
func (c *Config) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "  topology   %s\n", c.Topology)
	fmt.Fprintf(&b, "  endpoint   %s  ->  container :%d (tcp+udp)\n", c.TTListen, EndpointPort)
	if c.Topology.Shared() {
		fmt.Fprintf(&b, "  panel      %s (SNI %s)  ->  endpoint reverse proxy  ->  127.0.0.1:%d\n",
			c.TTListen, c.PanelHostname, PanelOriginPort)
		fmt.Fprintf(&b, "  break-glass  container :%d (publish on 127.0.0.1 only)\n", PanelTLSPort)
	} else {
		fmt.Fprintf(&b, "  panel      %s  ->  container :%d (tcp)\n", c.PanelListen, PanelTLSPort)
	}
	fmt.Fprintf(&b, "  tt host    %s\n", c.TTHostname)
	fmt.Fprintf(&b, "  panel host %s\n", c.PanelHostname)
	fmt.Fprintf(&b, "  deep-link  %s\n", strings.Join(c.TTPublicAddrs, ", "))
	if len(c.TTAllowedSNI) > 0 {
		fmt.Fprintf(&b, "  allowedSNI %s\n", strings.Join(c.TTAllowedSNI, ", "))
	}
	switch {
	case c.ACMEDisabled:
		fmt.Fprintf(&b, "  acme       disabled (no ACME_EMAIL) — using self-signed certificates\n")
	case c.ACMEServer != "":
		fmt.Fprintf(&b, "  acme       %s via %s\n", c.ACMEEmail, c.ACMEServer)
	default:
		fmt.Fprintf(&b, "  acme       %s (staging=%t)\n", c.ACMEEmail, c.ACMEStaging)
	}
	return b.String()
}

// CertHosts pairs each hostname with the directory the endpoint and panel read
// its certificate from. Two entries, two certificates — never one with both SANs.
func (c *Config) CertHosts(certRoot string) []struct{ Host, Dir string } {
	return []struct{ Host, Dir string }{
		{c.TTHostname, certRoot + "/tt"},
		{c.PanelHostname, certRoot + "/panel"},
	}
}
