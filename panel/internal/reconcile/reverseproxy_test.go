package reconcile

import (
	"testing"

	"tt-panel/internal/ttconf"
)

func sharedBase() ttconf.Input {
	return ttconf.Input{
		ListenAddress:   "0.0.0.0:8443",
		ICMPInterface:   "eth0",
		CredentialsFile: "credentials.toml",
		RulesFile:       "rules.toml",
		EnableQUIC:      true,
		Hosts: []ttconf.Host{{
			Hostname:       "tt.example.com",
			CertChainPath:  "certs/tt/fullchain.pem",
			PrivateKeyPath: "certs/tt/privkey.pem",
		}},
		Clients: []ttconf.Client{{Username: "u", Password: "p"}},
		ReverseProxy: &ttconf.ReverseProxy{
			OriginAddress: "127.0.0.1:8445",
			Host: ttconf.ReverseProxyHost{
				Hostname:       "panel.example.com",
				CertChainPath:  "certs/panel/fullchain.pem",
				PrivateKeyPath: "certs/panel/privkey.pem",
			},
		},
	}
}

// classOf mirrors the reconciler's split: hosts.toml is hashed on its own, the
// other three together (reconcile.go), and decideAction turns that into the
// weakest sufficient action.
func classOf(t *testing.T, before, after ttconf.Input) string {
	t.Helper()
	a, err := ttconf.Render(before)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ttconf.Render(after)
	if err != nil {
		t.Fatal(err)
	}
	hostsChanged := a.Hosts != b.Hosts
	coreChanged := a.VPN != b.VPN || a.Credentials != b.Credentials || a.Rules != b.Rules
	return decideAction(hostsChanged, coreChanged)
}

// The panel's certificate lives in hosts.toml under shared-ip, so its renewal
// must be SIGHUP-class. Getting this backwards would make every panel
// certificate renewal drop every live tunnel — twice a quarter, silently, for a
// file the tunnel does not even use.
func TestPanelCertRenewalIsSighupClass(t *testing.T) {
	before := sharedBase()
	after := sharedBase()
	after.ReverseProxy.Host.CertChainPath = "certs/panel/fullchain-2.pem"

	if got := classOf(t, before, after); got != actionSighup {
		t.Fatalf("panel certificate change → %q, want %q", got, actionSighup)
	}
}

// The [reverse_proxy] block is vpn.toml, which the endpoint only reads at
// startup — so changing the origin is restart-class, and claiming otherwise
// would SIGHUP an endpoint that then keeps proxying to the old address.
func TestReverseProxyOriginChangeIsRestartClass(t *testing.T) {
	before := sharedBase()
	after := sharedBase()
	after.ReverseProxy.OriginAddress = "127.0.0.1:9999"

	if got := classOf(t, before, after); got != actionRestart {
		t.Fatalf("origin change → %q, want %q", got, actionRestart)
	}
}

// Turning the topology on is a restart: it adds a vpn.toml block. Worth pinning
// so nobody "optimises" the first shared-ip reconcile into a SIGHUP that leaves
// the endpoint with reverse_proxy_hosts it has no [reverse_proxy] to serve them
// with — upstream ignores the hosts entirely in that state, so the panel would
// be unreachable with a config that looks correct on disk.
func TestEnablingSharedIPIsRestartClass(t *testing.T) {
	before := sharedBase()
	before.ReverseProxy = nil

	if got := classOf(t, before, sharedBase()); got != actionRestart {
		t.Fatalf("enabling shared-ip → %q, want %q", got, actionRestart)
	}
}

// An unrelated reconcile under shared-ip must not churn: same input, no action.
func TestSharedIPSteadyStateIsNoAction(t *testing.T) {
	if got := classOf(t, sharedBase(), sharedBase()); got != actionNone {
		t.Fatalf("identical shared-ip renders → %q, want %q", got, actionNone)
	}
}
