package reconcile

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"tt-panel/internal/crypto"
	"tt-panel/internal/store"
	"tt-panel/internal/ttconf"
)

// These need a real Postgres (the reconciler reads decrypted state through the
// store). Skipped without TEST_DATABASE_URL.
func testReconciler(t *testing.T) (*Reconciler, *store.Store, *fakeApplier, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run reconciler integration tests")
	}
	ctx := context.Background()
	if pool, err := pgxpool.New(ctx, dsn); err == nil {
		_, _ = pool.Exec(ctx, `TRUNCATE key_check`)
		pool.Close()
	}
	keys, err := crypto.DeriveKeys(bytes.Repeat([]byte("k"), 48))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dsn, keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(ctx, `TRUNCATE users, sessions, ip_rules, settings, audit_log, key_check CASCADE`)
		_, _ = st.Pool().Exec(ctx, `UPDATE config_state SET generation=0, applied_hosts_hash=NULL, applied_core_hash=NULL`)
		st.Close()
	})
	_, _ = st.Pool().Exec(ctx, `TRUNCATE users, sessions, ip_rules, settings, audit_log CASCADE`)
	_, _ = st.Pool().Exec(ctx, `UPDATE config_state SET generation=0, applied_hosts_hash=NULL, applied_core_hash=NULL`)

	confDir := t.TempDir()
	// A cert dir must exist so the base host paths resolve; contents unchecked
	// here because the applier is faked.
	_ = os.MkdirAll(filepath.Join(confDir, "certs", "tt"), 0o755)

	fa := &fakeApplier{}
	base := ttconf.Input{
		ListenAddress:   "0.0.0.0:8443",
		ICMPInterface:   "eth0",
		EnableQUIC:      true,
		SpeedtestEnable: true,
		SpeedtestPath:   "/letsgo",
		PingPath:        "/ping",
		CredentialsFile: "credentials.toml",
		RulesFile:       "rules.toml",
		Hosts: []ttconf.Host{{
			Hostname:       "tt.example.com",
			CertChainPath:  "certs/tt/fullchain.pem",
			PrivateKeyPath: "certs/tt/privkey.pem",
		}},
	}
	r := New(st, fa, Config{ConfDir: confDir, Base: base})
	return r, st, fa, confDir
}

func TestReconcileWritesFiles(t *testing.T) {
	r, _, fa, confDir := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vpn.toml", "hosts.toml", "credentials.toml", "rules.toml"} {
		if _, err := os.Stat(filepath.Join(confDir, name)); err != nil {
			t.Errorf("%s not written: %v", name, err)
		}
	}
	// First apply from an empty applied-hash writes and applies. With no prior
	// state both classes are "changed", so it restarts (the strongest action).
	if fa.restarts != 1 {
		t.Errorf("initial reconcile: restarts=%d, want 1", fa.restarts)
	}
	// credentials.toml must be 0600 — it holds cleartext tunnel passwords.
	fi, _ := os.Stat(filepath.Join(confDir, "credentials.toml"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("credentials.toml perm = %v, want 0600", fi.Mode().Perm())
	}
}

// The idle gate: once applied, reconciling again with no change must do
// nothing — no restart, no SIGHUP. Otherwise the endpoint flaps.
func TestReconcileIdleIsQuiet(t *testing.T) {
	r, _, fa, _ := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	base := fa.restarts + fa.sighups
	for i := 0; i < 5; i++ {
		if err := r.ReconcileNow(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := fa.restarts + fa.sighups; got != base {
		t.Errorf("idle reconciles caused %d extra applies", got-base)
	}
}

// Adding a user changes credentials.toml (core) → restart.
func TestAddUserTriggersRestart(t *testing.T) {
	r, st, fa, _ := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	beforeRestarts := fa.restarts

	if _, err := st.CreateUser(ctx, store.NewUser{
		Role: store.RoleUser, Passphrase: "a brand new tunnel user here",
		TTUsername: "newuser", TTPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}

	if fa.restarts != beforeRestarts+1 {
		t.Errorf("adding a user should restart once: restarts %d -> %d", beforeRestarts, fa.restarts)
	}
	// The new credential must be in the file.
	creds, _ := os.ReadFile(filepath.Join(r.confDir, "credentials.toml"))
	if !bytes.Contains(creds, []byte("newuser")) {
		t.Error("new user not rendered into credentials.toml")
	}
}

// Changing ONLY hosts.toml (e.g. a cert rotation the panel drives) → SIGHUP, not
// restart. Simulated by editing the base host and reconciling.
func TestHostsOnlyChangeTriggersSighup(t *testing.T) {
	r, _, fa, _ := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	restartsBefore, sighupsBefore := fa.restarts, fa.sighups

	// Change only the hosts input (add an allowed_sni), leaving credentials/rules
	// untouched, then reconcile.
	r.baseVPN.Hosts[0].AllowedSNI = []string{"www.microsoft.com"}
	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}

	if fa.restarts != restartsBefore {
		t.Errorf("hosts-only change should NOT restart (restarts %d -> %d)", restartsBefore, fa.restarts)
	}
	if fa.sighups != sighupsBefore+1 {
		t.Errorf("hosts-only change should SIGHUP once (sighups %d -> %d)", sighupsBefore, fa.sighups)
	}
}

// Drift heal: a hand-edited file on the volume must be restored on the next
// drift-checking reconcile.
func TestDriftHeal(t *testing.T) {
	r, _, fa, confDir := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(confDir, "rules.toml")
	original, _ := os.ReadFile(rulesPath)

	// Someone edits the volume.
	if err := os.WriteFile(rulesPath, []byte("# tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	restartsBefore := fa.restarts

	// A non-drift reconcile would see the recorded hash unchanged and skip. The
	// drift-checking path must notice the disk mismatch and rewrite.
	if err := r.reconcileOnce(ctx, applyDrift); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(rulesPath)
	if !bytes.Equal(restored, original) {
		t.Error("drift reconcile did not restore the tampered file")
	}
	if fa.restarts <= restartsBefore {
		t.Error("drift reconcile should have re-applied")
	}
}

// The hold: under shared-ip an automatic path must never restart the
// endpoint, because the endpoint is also the panel and the restart lands on
// the admin's next click rather than on the response already sent. The change
// stays pending — including on disk, or a crash-restart would publish it — until
// an operator applies it.
func TestHoldRestartsDefersAutomaticRestart(t *testing.T) {
	r, st, fa, confDir := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	r.holdRestarts = true // as cmd/panel sets it under shared-ip
	restartsBefore := fa.restarts

	if _, err := st.CreateUser(ctx, store.NewUser{
		Role: store.RoleUser, Passphrase: "a held user waiting for apply",
		TTUsername: "helduser", TTPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}

	// Both automatic paths must stand down.
	if err := r.reconcileOnce(ctx, applyDebounced); err != nil {
		t.Fatal(err)
	}
	if err := r.reconcileOnce(ctx, applyDrift); err != nil {
		t.Fatal(err)
	}
	if fa.restarts != restartsBefore {
		t.Errorf("held change restarted anyway: restarts %d -> %d", restartsBefore, fa.restarts)
	}
	if creds, _ := os.ReadFile(filepath.Join(confDir, "credentials.toml")); bytes.Contains(creds, []byte("helduser")) {
		t.Error("held change was written to disk — an endpoint crash-restart would publish it")
	}

	// The admin must be able to see that something is owed.
	pending, err := r.Pending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Error("a held change must report as pending, or the banner never appears")
	}

	// Apply publishes it.
	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	if fa.restarts != restartsBefore+1 {
		t.Errorf("Apply should restart once: restarts %d -> %d", restartsBefore, fa.restarts)
	}
	if creds, _ := os.ReadFile(filepath.Join(confDir, "credentials.toml")); !bytes.Contains(creds, []byte("helduser")) {
		t.Error("Apply did not write the held change")
	}
}

// The hold is about restarts only. A hosts-only change costs no connection, so it
// still applies automatically under shared-ip — this is what keeps allowed_sni
// live-editable and certificate renewal zero-downtime there.
func TestHoldRestartsStillAppliesSighupChanges(t *testing.T) {
	r, _, fa, _ := testReconciler(t)
	ctx := context.Background()

	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	r.holdRestarts = true
	restartsBefore, sighupsBefore := fa.restarts, fa.sighups

	r.baseVPN.Hosts[0].AllowedSNI = []string{"www.microsoft.com"}
	if err := r.reconcileOnce(ctx, applyDebounced); err != nil {
		t.Fatal(err)
	}

	if fa.sighups != sighupsBefore+1 {
		t.Errorf("hosts-only change should still SIGHUP under the hold (sighups %d -> %d)", sighupsBefore, fa.sighups)
	}
	if fa.restarts != restartsBefore {
		t.Errorf("hosts-only change must not restart (restarts %d -> %d)", restartsBefore, fa.restarts)
	}
}

// The startup pass is not held: nothing is mid-request when the process starts,
// and refusing there would leave the endpoint serving a config the database has
// already moved past, with no admin action having caused it.
func TestHoldRestartsDoesNotBlockStartup(t *testing.T) {
	r, _, fa, _ := testReconciler(t)
	r.holdRestarts = true

	if err := r.reconcileOnce(context.Background(), applyNow); err != nil {
		t.Fatal(err)
	}
	if fa.restarts != 1 {
		t.Errorf("startup reconcile under the hold: restarts=%d, want 1", fa.restarts)
	}
}

// The validation gate: if the rendered config fails validation, NO apply
// action is taken — the endpoint is never signalled with bad input.
func TestValidationFailureBlocksApply(t *testing.T) {
	r, st, fa, _ := testReconciler(t)
	ctx := context.Background()
	if err := r.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}

	fa.validateErr = context.DeadlineExceeded // stand-in for a parse failure
	restartsBefore, sighupsBefore := fa.restarts, fa.sighups

	// Force a change so an apply would be attempted.
	if _, err := st.CreateUser(ctx, store.NewUser{
		Role: store.RoleUser, Passphrase: "another user to force a change",
		TTUsername: "u2", TTPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	err := r.ReconcileNow(ctx)
	if err == nil {
		t.Fatal("expected reconcile to report the validation failure")
	}
	if fa.restarts != restartsBefore || fa.sighups != sighupsBefore {
		t.Error("apply happened despite validation failure — endpoint could have been signalled with bad config")
	}
	_ = time.Now
}
