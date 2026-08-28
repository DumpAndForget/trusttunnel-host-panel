package ttconf

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Files is the rendered configuration set. Split into the two classes that apply
// differently:
//
//	Hosts       -> hosts.toml, reloadable with SIGHUP (tunnels survive)
//	Credentials/Rules/VPN -> restart required (tunnels drop)
//
// Rendering is pure: the same Input always yields byte-identical output.
type Files struct {
	VPN         string
	Hosts       string
	Credentials string
	Rules       string
}

// Client is one credential pair for credentials.toml.
type Client struct {
	Username string
	Password string
}

// Rule is one entry in rules.toml. The upstream format (CONFIGURATION.md) lets a
// rule set cidr and/or client_random_prefix — a rule with both matches the
// conjunction. The mask, when present, is carried inline in the prefix string as
// "a0b0/f0f0" rather than as a separate field. At least one of the two must be
// set; Action is "allow" or "deny".
//
// (The exact conjunction/precedence semantics are verified against the real
// endpoint rather than assumed from the doc summary.)
type Rule struct {
	CIDR               string
	ClientRandomPrefix string
	Action             string
}

// Host is one [[main_hosts]] entry.
type Host struct {
	Hostname       string
	CertChainPath  string
	PrivateKeyPath string
	AllowedSNI     []string
}

// ReverseProxyHost is the [[reverse_proxy_hosts]] entry rendered under the
// shared-ip topology: the panel hostname, served by the endpoint and
// forwarded to the panel's loopback origin. It carries no allowed_sni — the panel
// is reached by exactly one name, and an alternative SNI for it would be a second
// way into the admin interface for no benefit.
type ReverseProxyHost struct {
	Hostname       string
	CertChainPath  string
	PrivateKeyPath string
}

// ReverseProxyPathMask is the path_mask rendered into [reverse_proxy].
//
// It is a CONSTANT, not a setting, and the value matters more than it looks.
// Upstream consults path_mask only for requests arriving on
// main_hosts — the TUNNEL host — where a match diverts the request to the reverse
// proxy instead of the tunnel. The obvious-looking "/" therefore hands every
// non-CONNECT forwarded request on the tunnel host to the panel; CONNECT survives
// only because an authority-form URI has an empty path. Upstream validation
// accepts "/" happily, so nothing but this constant stands between a deployment
// and that bug. Routing to the panel is done entirely by SNI; this value exists
// only because the field is mandatory, and it is chosen to match nothing.
const ReverseProxyPathMask = "/__tt_panel_rp"

// Input is everything needed to render, already resolved from the database and
// environment. Callers pass ordered slices; the renderer sorts nothing implicitly
// except where a stable canonical order is required (see render).
type Input struct {
	// vpn.toml is rendered from a template with these substitutions.
	ListenAddress   string
	ICMPInterface   string
	EnableQUIC      bool
	SpeedtestEnable bool
	SpeedtestPath   string
	PingEnable      bool
	PingPath        string
	CredentialsFile string
	RulesFile       string

	// Admin-tunable endpoint settings. Defaults are seeded from
	// config/ENV; the reconciler overrides them from the database via
	// ApplyEndpointSettings.
	IPv6Available            bool
	AllowPrivateNetwork      bool
	AuthFailureStatusCode    int
	TLSHandshakeTimeout      int
	ClientListenerTimeout    int
	ConnEstablishmentTimeout int
	TCPTimeout               int
	UDPTimeout               int

	Hosts   []Host
	Clients []Client
	Rules   []Rule

	// ReverseProxy is set ONLY under the shared-ip topology. When nil, neither the
	// [reverse_proxy] block nor any [[reverse_proxy_hosts]] entry is emitted, and
	// the rendered bytes are identical to what a dual-ip deployment has always
	// produced — which is load-bearing: the reconciler restarts the endpoint when
	// the rendered hash changes, so an incidental difference here would drop every
	// live tunnel on upgrade.
	ReverseProxy *ReverseProxy
}

// ReverseProxy is the shared-ip wiring: the endpoint terminates TLS for the panel
// hostname and forwards cleartext HTTP/1.1 to OriginAddress.
type ReverseProxy struct {
	// OriginAddress is the panel's loopback origin, e.g. "127.0.0.1:8445". It is
	// reachable despite allow_private_network_connections=false because the endpoint
	// exempts operator-configured destinations from the guard that protects against
	// client-initiated traffic reaching the private network — upstream behaviour
	// since TrustTunnel#138, which is why the build pins a ref
	// carrying that fix (patches/README.md).
	OriginAddress string
	// Host is the panel's TLS host entry.
	Host ReverseProxyHost
}

// Render produces the four files deterministically.
func Render(in Input) (Files, error) {
	if err := in.validate(); err != nil {
		return Files{}, err
	}
	return Files{
		VPN:         renderVPN(in),
		Hosts:       renderHosts(in.Hosts, in.ReverseProxy),
		Credentials: renderCredentials(in.Clients),
		Rules:       renderRules(in.Rules),
	}, nil
}

func (in Input) validate() error {
	if in.ListenAddress == "" {
		return fmt.Errorf("ttconf: ListenAddress is required")
	}
	if len(in.Hosts) == 0 {
		return fmt.Errorf("ttconf: at least one host is required")
	}
	if in.CredentialsFile == "" || in.RulesFile == "" {
		return fmt.Errorf("ttconf: credentials/rules file names are required")
	}
	// The endpoint does NOT implement standard TOML basic-string escaping
	// (verified against the upstream source): it reads `\\` as two backslashes and
	// mangles `\"`. So a value containing a quote, backslash, or control
	// character cannot be represented faithfully — escaping it would silently
	// corrupt the credential the client is handed. We reject such values at the
	// boundary rather than emit something the endpoint misreads. Generated
	// credentials use a TOML-safe alphabet (base64url/hex) and never trip this;
	// it is a guard against a bug elsewhere, not an expected path.
	//
	// UTF-8 validity is also required — TOML cannot represent invalid UTF-8.
	for _, c := range in.Clients {
		if err := mustRenderable("client username", c.Username); err != nil {
			return err
		}
		if err := mustRenderable("client password", c.Password); err != nil {
			return err
		}
	}
	for _, h := range in.Hosts {
		if err := mustRenderable("hostname", h.Hostname); err != nil {
			return err
		}
		for _, sni := range h.AllowedSNI {
			if err := mustRenderable("allowed_sni", sni); err != nil {
				return err
			}
		}
	}
	for _, r := range in.Rules {
		if err := mustRenderable("rule cidr", r.CIDR); err != nil {
			return err
		}
		if err := mustRenderable("rule prefix", r.ClientRandomPrefix); err != nil {
			return err
		}
	}
	for _, r := range in.Rules {
		if r.Action != "allow" && r.Action != "deny" {
			return fmt.Errorf("ttconf: rule action %q must be allow or deny", r.Action)
		}
		if r.CIDR == "" && r.ClientRandomPrefix == "" {
			return fmt.Errorf("ttconf: rule must set at least one of cidr / client_random_prefix")
		}
	}

	if rp := in.ReverseProxy; rp != nil {
		if err := mustRenderable("reverse proxy hostname", rp.Host.Hostname); err != nil {
			return err
		}
		if rp.Host.Hostname == "" || rp.OriginAddress == "" ||
			rp.Host.CertChainPath == "" || rp.Host.PrivateKeyPath == "" {
			return fmt.Errorf("ttconf: reverse proxy needs a hostname, origin address and certificate paths")
		}
		// Upstream validates hostname uniqueness across ALL host classes and
		// refuses to start on a collision (TlsHostsSettings::validate). Catching it
		// here names the actual mistake — TT_HOSTNAME and the panel hostname are the
		// same — instead of leaving an exit-101 panic to be decoded from the log.
		for _, h := range in.Hosts {
			if h.Hostname == rp.Host.Hostname {
				return fmt.Errorf("ttconf: %q is both a main host and the reverse-proxy host; "+
					"the tunnel and panel hostnames must differ", h.Hostname)
			}
			for _, sni := range h.AllowedSNI {
				if sni == rp.Host.Hostname {
					return fmt.Errorf("ttconf: %q is the reverse-proxy (panel) host and cannot also be "+
						"an allowed_sni of main host %q — the panel name would resolve to the tunnel",
						sni, h.Hostname)
				}
			}
		}
	}
	return nil
}

// mustRenderable rejects any value the endpoint cannot round-trip: invalid
// UTF-8, or a character the endpoint's non-standard TOML string handling would
// corrupt (quote, backslash, or a control character).
func mustRenderable(field, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("ttconf: %s contains invalid UTF-8 and cannot be rendered as TOML", field)
	}
	for _, r := range s {
		if r == '"' || r == '\\' {
			return fmt.Errorf("ttconf: %s contains %q, which the endpoint's TOML parser corrupts; "+
				"credential values must avoid quote and backslash", field, r)
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("ttconf: %s contains a control character (U+%04X) that cannot be rendered", field, r)
		}
	}
	return nil
}

// renderCredentials emits [[client]] blocks. Sorted by username so the output is
// independent of the database row order — a prerequisite for a stable hash.
func renderCredentials(clients []Client) string {
	sorted := append([]Client(nil), clients...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Username < sorted[j].Username })

	var b strings.Builder
	b.WriteString(credentialsHeader)
	for _, c := range sorted {
		b.WriteString("\n[[client]]\n")
		fmt.Fprintf(&b, "username = %s\n", tomlBasicString(c.Username))
		fmt.Fprintf(&b, "password = %s\n", tomlBasicString(c.Password))
	}
	return b.String()
}

// renderHosts emits [[main_hosts]] blocks. Sorted by hostname for determinism.
// allowed_sni preserves the caller's order (it is a configured list, not a set).
func renderHosts(hosts []Host, rp *ReverseProxy) string {
	sorted := append([]Host(nil), hosts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Hostname < sorted[j].Hostname })

	var b strings.Builder
	b.WriteString(hostsHeader)
	for _, h := range sorted {
		b.WriteString("\n[[main_hosts]]\n")
		fmt.Fprintf(&b, "hostname = %s\n", tomlBasicString(h.Hostname))
		fmt.Fprintf(&b, "cert_chain_path = %s\n", tomlBasicString(h.CertChainPath))
		fmt.Fprintf(&b, "private_key_path = %s\n", tomlBasicString(h.PrivateKeyPath))
		if len(h.AllowedSNI) > 0 {
			fmt.Fprintf(&b, "allowed_sni = %s\n", tomlStringArray(h.AllowedSNI))
		}
	}

	// shared-ip only. Appended after the main hosts so a dual-ip render is
	// byte-identical to what it was before this block existed. Being in
	// hosts.toml, the panel's certificate reloads with SIGHUP — which is what
	// keeps panel certificate renewal zero-downtime under shared-ip.
	if rp != nil {
		b.WriteString("\n# The panel, served by the endpoint and forwarded to its loopback origin.\n")
		b.WriteString("# Matched by SNI; path_mask plays no part in reaching it.\n")
		b.WriteString("[[reverse_proxy_hosts]]\n")
		fmt.Fprintf(&b, "hostname = %s\n", tomlBasicString(rp.Host.Hostname))
		fmt.Fprintf(&b, "cert_chain_path = %s\n", tomlBasicString(rp.Host.CertChainPath))
		fmt.Fprintf(&b, "private_key_path = %s\n", tomlBasicString(rp.Host.PrivateKeyPath))
	}
	return b.String()
}

// renderRules emits [[rule]] blocks in the caller's order — rule order is
// SEMANTIC (the endpoint evaluates them top to bottom), so it must NOT be sorted.
// Determinism here is the caller's job: the store returns rules ordered by their
// position column.
func renderRules(rules []Rule) string {
	var b strings.Builder
	b.WriteString(rulesHeader)
	for _, r := range rules {
		b.WriteString("\n[[rule]]\n")
		if r.CIDR != "" {
			fmt.Fprintf(&b, "cidr = %s\n", tomlBasicString(r.CIDR))
		}
		if r.ClientRandomPrefix != "" {
			fmt.Fprintf(&b, "client_random_prefix = %s\n", tomlBasicString(r.ClientRandomPrefix))
		}
		fmt.Fprintf(&b, "action = %s\n", tomlBasicString(r.Action))
	}
	return b.String()
}
