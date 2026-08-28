package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"tt-panel/internal/config"
	"tt-panel/internal/crypto"
	"tt-panel/internal/endpoint"
	"tt-panel/internal/reconcile"
	"tt-panel/internal/settings"
	"tt-panel/internal/store"
	"tt-panel/internal/ttconf"
)

const endpointConfDir = "/trusttunnel_endpoint"

// buildReconciler wires a reconciler from resolved config and an open store. The
// base Input carries the fixed fields (listen address, host + cert paths,
// protocol toggles); the reconciler fills clients and rules from the database.
func buildReconciler(cfg *config.Config, st *store.Store) *reconcile.Reconciler {
	host := ttconf.Host{
		Hostname:       cfg.TTHostname,
		CertChainPath:  "certs/tt/fullchain.pem",
		PrivateKeyPath: "certs/tt/privkey.pem",
		// AllowedSNI is seeded via ApplyEndpointSettings below (it is an
		// admin-tunable setting, so its default comes from the same resolution as
		// the rest).
	}
	base := ttconf.Input{
		ListenAddress:   fmt.Sprintf("0.0.0.0:%d", config.EndpointPort),
		ICMPInterface:   getenv("TT_ICMP_INTERFACE", "eth0"),
		CredentialsFile: "credentials.toml",
		RulesFile:       "rules.toml",
		Hosts:           []ttconf.Host{host},
	}

	// shared-ip: the endpoint also fronts the panel, matched by SNI and forwarded
	// to the panel's loopback origin. Left nil under dual-ip, where
	// the rendered bytes must stay exactly what they have always been.
	//
	// The cert paths are the panel's own — the same files certbot writes and the
	// break-glass listener reads. Being in hosts.toml, they reload with SIGHUP, so
	// panel certificate renewal costs no live tunnels.
	if cfg.Topology.Shared() {
		base.ReverseProxy = &ttconf.ReverseProxy{
			OriginAddress: fmt.Sprintf("127.0.0.1:%d", config.PanelOriginPort),
			Host: ttconf.ReverseProxyHost{
				Hostname:       cfg.PanelHostname,
				CertChainPath:  "certs/panel/fullchain.pem",
				PrivateKeyPath: "certs/panel/privkey.pem",
			},
		}
	}
	// Seed every tunable field from the effective defaults (compiled defaults
	// overlaid with the ENV-backed ones). The reconciler later overlays the
	// database's active settings on top of this at render time.
	base.ApplyEndpointSettings(settings.DefaultsWith(cfg.EndpointSettingDefaults()))

	// The pre-apply validation dry run must name a client that is actually in the
	// live credentials.toml (naming an absent one panics the endpoint). Control
	// reads the file and probes with whoever is in it; cfg.ProbeClient (the
	// bootstrap fixture user) is only the fallback for the window before the file
	// exists.
	ctl := endpoint.New(cfg.ProbeClient)

	return reconcile.New(st, ctl, reconcile.Config{
		ConfDir: endpointConfDir,
		Base:    base,
		// shared-ip: the endpoint carries the panel, so an automatic restart takes
		// the admin's own session down with the tunnel — and does it two seconds
		// after the mutation, which lands on their next click rather than on the
		// response already sent. Restart-class changes wait for Apply instead.
		// dual-ip keeps applying them automatically, where the cost is live
		// tunnels only.
		HoldRestarts: cfg.Topology.Shared(),
	})
}

// runReconcileOnce opens the store and performs a single synchronous reconcile,
// then exits. Used to verify the DB→config→endpoint chain and as a manual
// "apply now" from the CLI.
func runReconcileOnce() int {
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: reconcile: configuration is invalid: %v\n", err)
		return 1
	}
	keys, err := crypto.DeriveKeys(cfg.Salt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: reconcile: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, err := store.Open(ctx, cfg.DatabaseURL(), keys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: reconcile: %v\n", err)
		return 1
	}
	defer st.Close()

	r := buildReconciler(cfg, st)
	if err := r.ReconcileNow(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "panel: reconcile: %v\n", err)
		return 1
	}
	fmt.Println("  reconcile complete")
	return 0
}

// small env helper, local to the command layer.
func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
