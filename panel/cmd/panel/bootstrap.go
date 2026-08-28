package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"tt-panel/internal/config"
	"tt-panel/internal/crypto"
	"tt-panel/internal/store"
)

const bootstrapAdminLabel = "bootstrap admin"

// Opens store and derives keys; prints errors and returns exit code on failure.
func openStore(ctx context.Context, what string) (*config.Config, *crypto.Keys, *store.Store, int) {
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: %s: configuration is invalid:\n", what)
		for _, e := range splitJoined(err) {
			fmt.Fprintf(os.Stderr, "  ✗ %s\n", e)
		}
		return nil, nil, nil, 1
	}
	keys, err := crypto.DeriveKeys(cfg.Salt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: %s: %v\n", what, err)
		return nil, nil, nil, 1
	}
	st, err := store.Open(ctx, cfg.DatabaseURL(), keys, store.WithPhraseWords(cfg.PhraseWords))
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: %s: %v\n", what, err)
		return nil, nil, nil, 1
	}
	return cfg, keys, st, 0
}

// Generates admin passphrase and provisions tunnel credentials.
func mintAdmin(ctx context.Context, st *store.Store, reason string) (string, error) {
	p, err := st.ProvisionUser(ctx, store.RoleAdmin, bootstrapAdminLabel)
	if err != nil {
		return "", fmt.Errorf("create admin: %w", err)
	}

	if err := st.Audit(ctx, nil, "admin.bootstrap",
		fmt.Sprintf("%s: created admin %s", reason, p.UserID)); err != nil {
		// Warn but don't fail — admin is usable even if audit failed.
		fmt.Fprintf(os.Stderr, "panel: warning: audit log write failed: %v\n", err)
	}
	return p.Passphrase, nil
}

func printAdminBanner(passphrase string) {
	const bar = "════════════════════════════════════════════════════════════════"
	fmt.Printf("\n%s\n", bar)
	fmt.Println("  ADMIN PASSPHRASE — SHOWN ONCE, NOT RECOVERABLE")
	fmt.Println("  Log in to the panel with this phrase, then store it safely.")
	fmt.Printf("\n  %s\n\n", passphrase)
	fmt.Printf("%s\n\n", bar)
}

// Mints first admin if database has none; idempotent on restart.
func maybeBootstrapAdmin(ctx context.Context, st *store.Store) error {
	has, err := st.HasActiveAdmin(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap check: %w", err)
	}
	if has {
		return nil
	}
	passphrase, err := mintAdmin(ctx, st, "empty-database bootstrap")
	if err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}
	printAdminBanner(passphrase)
	return nil
}

// Break-glass subcommand: mints new admin regardless of existing admins.
func bootstrapAdmin() int {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	_, _, st, code := openStore(ctx, "bootstrap-admin")
	if code != 0 {
		return code
	}
	defer st.Close()

	passphrase, err := mintAdmin(ctx, st, "break-glass CLI")
	if err != nil {
		fmt.Fprintf(os.Stderr, "panel: bootstrap-admin: %v\n", err)
		return 1
	}
	printAdminBanner(passphrase)
	return 0
}
