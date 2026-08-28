// Command panel is the TrustTunnel host panel and operational CLI.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"tt-panel/internal/acme"
	"tt-panel/internal/config"
	"tt-panel/internal/crypto"
	"tt-panel/internal/store"
	"tt-panel/internal/web"
)

// version is stamped at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `panel — TrustTunnel host panel

usage: panel <command>

commands:
  serve             run the panel
  acme              serve HTTP-01 challenges and keep both certificates current
  cert-deployed     certbot --deploy-hook target: relink certs and reload the endpoint
  check-config      validate the environment and exit non-zero on any problem
  migrate           apply database migrations
  reconcile         render config from the database and apply it once
  bootstrap-admin   mint an additional admin passphrase, printed once
  version           print version and exit

environment: see .env.example
`

const (
	panelCertPath = acme.CertRoot + "/panel/fullchain.pem"
	panelKeyPath  = acme.CertRoot + "/panel/privkey.pem"

	// Registered with certbot at issuance so unattended renewals reload the
	// endpoint with no further wiring.
	deployHook = "/usr/local/bin/panel cert-deployed"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	switch cmd := os.Args[1]; cmd {
	case "version", "-v", "--version":
		fmt.Printf("panel %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)

	case "help", "-h", "--help":
		fmt.Print(usage)

	case "check-config":
		os.Exit(checkConfig())

	case "serve":
		os.Exit(serve())

	case "acme":
		os.Exit(runACME())

	case "cert-deployed":
		os.Exit(certDeployed())

	case "migrate":
		os.Exit(runMigrate())

	case "reconcile":
		os.Exit(runReconcileOnce())

	case "bootstrap-admin":
		os.Exit(bootstrapAdmin())

	default:
		fmt.Fprintf(os.Stderr, "panel: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

// Validates config and DNS, reporting all errors in one pass.
func checkConfig() int {
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "panel: configuration is invalid:")
		for _, e := range splitJoined(err) {
			fmt.Fprintf(os.Stderr, "  ✗ %s\n", e)
		}
		fmt.Fprintln(os.Stderr, "\nsee .env.example")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	diag := cfg.CheckDNS(ctx, nil)

	fmt.Print(cfg.Summary())
	for _, w := range diag.Warnings {
		fmt.Fprintf(os.Stderr, "  ! %s\n", w)
	}
	if len(diag.Errors) > 0 {
		fmt.Fprintln(os.Stderr, "panel: DNS is misconfigured:")
		for _, e := range diag.Errors {
			fmt.Fprintf(os.Stderr, "  ✗ %s\n", e)
		}
		return 1
	}

	fmt.Println("  config OK")
	return 0
}

func serve() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	cfg, keys, st, code := openStore(ctx, "serve")
	if code != 0 {
		return code
	}
	defer st.Close()

	if err := maybeBootstrapAdmin(ctx, st); err != nil {
		fmt.Fprintf(os.Stderr, "panel: %v\n", err)
		return 1
	}

	// Reconciler runs in-process so mutation handlers take effect immediately.
	rec := buildReconciler(cfg, st)

	srv, err := web.New(cfg, panelCertPath, panelKeyPath, st, keys.SessionKey(), rec, newStatusProvider(cfg.ProbeClient))
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: %v\n", err)
		return 1
	}

	// Run reconciler and server; signal cancels both.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := rec.Run(runCtx); err != nil {
			fmt.Fprintf(os.Stderr, "panel: reconcile loop: %v\n", err)
		}
	}()

	serveErr := srv.ListenAndServe(runCtx)
	cancel()
	wg.Wait()

	if serveErr != nil {
		fmt.Fprintf(os.Stderr, "panel: %v\n", serveErr)
		return 1
	}
	return 0
}

func runACME() int {
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: refusing to start acme, configuration is invalid:\n")
		for _, e := range splitJoined(err) {
			fmt.Fprintf(os.Stderr, "  ✗ %s\n", e)
		}
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	mgr := acme.NewManager(cfg, acme.DefaultWebroot, acme.CertRoot, deployHook)
	if err := mgr.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "panel: acme: %v\n", err)
		return 1
	}
	return 0
}

// Certbot deploy hook: relinks certs and sends SIGHUP so renewal costs no downtime.
func certDeployed() int {
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: cert-deployed: configuration is invalid: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	mgr := acme.NewManager(cfg, acme.DefaultWebroot, acme.CertRoot, deployHook)
	if err := mgr.Deploy(ctx, true); err != nil {
		fmt.Fprintf(os.Stderr, "panel: cert-deployed: %v\n", err)
		return 1
	}
	return 0
}

// Opens store, running migrations. Idempotent.
func runMigrate() int {
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: migrate: configuration is invalid:\n")
		for _, e := range splitJoined(err) {
			fmt.Fprintf(os.Stderr, "  ✗ %s\n", e)
		}
		return 1
	}

	keys, err := crypto.DeriveKeys(cfg.Salt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: migrate: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, err := store.Open(ctx, cfg.DatabaseURL(), keys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: migrate: %v\n", err)
		return 1
	}
	st.Close()
	fmt.Println("  migrations applied, salt verified")
	return 0
}

// splitJoined unwraps the multi-error from config.Load into one line per problem.
func splitJoined(err error) []string {
	type unwrapper interface{ Unwrap() []error }
	if u, ok := err.(unwrapper); ok {
		out := make([]string, 0, len(u.Unwrap()))
		for _, e := range u.Unwrap() {
			out = append(out, e.Error())
		}
		return out
	}
	return []string{err.Error()}
}
