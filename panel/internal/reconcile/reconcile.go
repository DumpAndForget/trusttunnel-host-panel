// Package reconcile syncs endpoint config from database via SIGHUP or restart.
// hosts.toml changes cost only SIGHUP; credentials/rules/vpn.toml require restart.
package reconcile

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tt-panel/internal/store"
	"tt-panel/internal/ttconf"
)

func logf(format string, a ...any) { log.Printf("[reconcile] "+format, a...) }

// Applier enumerates endpoint control operations (testable).
type Applier interface {
	Validate(ctx context.Context) error
	Sighup(ctx context.Context) error
	Restart(ctx context.Context) error
}

type Reconciler struct {
	store   *store.Store
	applier Applier

	confDir string
	baseVPN ttconf.Input // fixed fields (listen addr, hosts, toggles) merged with DB data

	debounce  time.Duration
	driftTick time.Duration

	// holdRestarts gates the automatic apply paths — see Config.HoldRestarts.
	holdRestarts bool

	// restart-storm guard
	maxRestarts   int
	restartWindow time.Duration

	mu           sync.Mutex
	restartTimes []time.Time
	heldLogged   bool // one log line per held episode, not one per drift tick

	trigger chan struct{}
}

// Config configures a Reconciler.
type Config struct {
	ConfDir       string
	Base          ttconf.Input // ListenAddress, Hosts, toggles, file names — DB fills Clients/Rules
	Debounce      time.Duration
	DriftTick     time.Duration
	MaxRestarts   int
	RestartWindow time.Duration

	// HoldRestarts prevents automatic restarts under shared-ip topology;
	// held changes apply on explicit Apply() call instead of on debounce.
	// SIGHUP-class changes (certs, SNI) apply immediately regardless.
	HoldRestarts bool
}

func New(st *store.Store, applier Applier, cfg Config) *Reconciler {
	if cfg.Debounce == 0 {
		cfg.Debounce = 2 * time.Second
	}
	if cfg.DriftTick == 0 {
		cfg.DriftTick = 60 * time.Second
	}
	if cfg.MaxRestarts == 0 {
		cfg.MaxRestarts = 5
	}
	if cfg.RestartWindow == 0 {
		cfg.RestartWindow = 2 * time.Minute
	}
	return &Reconciler{
		store:         st,
		applier:       applier,
		confDir:       cfg.ConfDir,
		baseVPN:       cfg.Base,
		debounce:      cfg.Debounce,
		driftTick:     cfg.DriftTick,
		holdRestarts:  cfg.HoldRestarts,
		maxRestarts:   cfg.MaxRestarts,
		restartWindow: cfg.RestartWindow,
		trigger:       make(chan struct{}, 1),
	}
}

// Trigger requests a reconcile. Non-blocking and coalescing: many triggers
// between debounce windows collapse into one apply.
func (r *Reconciler) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default: // already pending
	}
}

// applyMode says which path asked for a reconcile. It decides two things: whether
// the on-disk bytes are compared as well as the recorded hashes, and whether
// HoldRestarts applies.
type applyMode int

const (
	// applyNow is operator-initiated — Apply, a revocation — or the startup pass,
	// where the files must match the database before anything serves. Never held:
	// the operator chose this moment.
	applyNow applyMode = iota
	// applyDebounced is a mutation's own follow-up, one debounce later. Held.
	applyDebounced
	// applyDrift is the periodic tick, which also compares the on-disk bytes so a
	// hand-edited volume file is corrected. Held.
	applyDrift
)

func (m applyMode) held() bool { return m != applyNow }

// Runs the reconcile loop until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context) error {
	// Initial reconcile before serving; never held.
	if err := r.reconcileOnce(ctx, applyNow); err != nil {
		logf("initial reconcile: %v", err)
	}

	drift := time.NewTicker(r.driftTick)
	defer drift.Stop()

	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil

		case <-r.trigger:
			// Coalesce triggers within debounce window.
			debounce = time.After(r.debounce)

		case <-debounce:
			debounce = nil
			if err := r.reconcileOnce(ctx, applyDebounced); err != nil {
				logf("reconcile: %v", err)
			}

		case <-drift.C:
			// Detect hand-edited or stale files.
			if err := r.reconcileOnce(ctx, applyDrift); err != nil {
				logf("drift reconcile: %v", err)
			}
		}
	}
}

// Synchronous reconcile for revocation and Apply; never held.
func (r *Reconciler) ReconcileNow(ctx context.Context) error {
	return r.reconcileOnce(ctx, applyNow)
}

// Pending reports whether the config rendered from the current database differs
// from what was last applied to the endpoint — i.e. whether a reconcile is owed.
// It renders and compares hashes without writing or signalling anything, so the
// admin UI can show a "pending changes" banner. Under normal operation a mutation
// auto-triggers a reconcile and this is briefly true; it stays true if an apply
// failed validation.
func (r *Reconciler) Pending(ctx context.Context) (bool, error) {
	files, err := r.render(ctx)
	if err != nil {
		return false, err
	}
	state, err := r.store.GetConfigState(ctx)
	if err != nil {
		return false, err
	}
	hostsChanged := !equalHash(hash(files.Hosts), state.AppliedHostsHash)
	coreChanged := !equalHash(hash(files.VPN+"\x00"+files.Credentials+"\x00"+files.Rules), state.AppliedCoreHash)
	return hostsChanged || coreChanged, nil
}

// reconcileOnce renders from the DB, compares hashes, and applies the minimum
// action. On the drift tick it also compares against the bytes currently on disk,
// not just the recorded hashes, so a hand-edited file is corrected.
func (r *Reconciler) reconcileOnce(ctx context.Context, mode applyMode) error {
	files, err := r.render(ctx)
	if err != nil {
		return err
	}

	hostsHash := hash(files.Hosts)
	coreHash := hash(files.VPN + "\x00" + files.Credentials + "\x00" + files.Rules)

	state, err := r.store.GetConfigState(ctx)
	if err != nil {
		return err
	}

	hostsChanged := !equalHash(hostsHash, state.AppliedHostsHash)
	coreChanged := !equalHash(coreHash, state.AppliedCoreHash)

	if mode == applyDrift && !hostsChanged && !coreChanged {
		// On the drift tick, also treat an on-disk mismatch as a change even if
		// the recorded hash matches — someone may have edited the volume.
		//
		// Only when the hashes agree, though. If an apply is already owed — most
		// obviously a held change, which is deliberately not on disk —
		// then the disk is SUPPOSED to differ from the render, and comparing would
		// report drift every single tick for as long as it is owed. The hash
		// comparison has already decided an apply is needed in that case, and the
		// apply rewrites all four files regardless, so nothing is lost by not
		// asking.
		if r.diskDiffers(files) {
			logf("on-disk config drifted from the database; rewriting")
			hostsChanged = true
			coreChanged = true
		}
	}

	if !hostsChanged && !coreChanged {
		r.clearHeld()
		return nil // nothing to do
	}

	// The hold, decided here, before anything is written: a held
	// change must leave no trace on disk either, or a crash-restart of the endpoint
	// would publish it — which is the surprise this exists to prevent, arriving by
	// a different door. The change stays in the database, Pending reports it, and
	// Apply publishes it.
	//
	// Note this holds a mixed hosts+core change whole, rather than SIGHUP-ing the
	// hosts half now: one render is one snapshot, and splitting it would apply half
	// an operator's edit. A hosts-only change is unaffected and still goes out at
	// once — that is the point of deciding on the action rather than on the mode.
	if mode.held() && r.holdRestarts && decideAction(hostsChanged, coreChanged) == actionRestart {
		r.logHeldOnce()
		return nil
	}

	// Write all four files atomically, then validate the set BEFORE signalling.
	if err := r.writeFiles(files); err != nil {
		return err
	}
	if err := r.applier.Validate(ctx); err != nil {
		// The rendered config does not parse / certs unreadable. Do NOT signal:
		// an unvalidated SIGHUP panics the endpoint. Leave the files in place for
		// diagnosis but return the error so the caller/log surfaces it.
		return fmt.Errorf("rendered config failed validation, not applying: %w", err)
	}

	// Apply the weakest sufficient action.
	switch decideAction(hostsChanged, coreChanged) {
	case actionRestart:
		// A restart also reloads hosts, so it covers a simultaneous hosts change.
		if err := r.guardedRestart(ctx); err != nil {
			return err
		}
		logf("applied via restart (credentials/rules/vpn changed; live tunnels dropped)")
	case actionSighup:
		if err := r.applier.Sighup(ctx); err != nil {
			return err
		}
		logf("applied via SIGHUP (hosts changed; live tunnels preserved)")
	}

	r.clearHeld()
	return r.store.MarkApplied(ctx, hostsHash, coreHash)
}

// logHeldOnce says why nothing was applied — once per held episode, not once per
// drift tick, which would otherwise write this line every minute for as long as
// the change sits there.
func (r *Reconciler) logHeldOnce() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.heldLogged {
		return
	}
	r.heldLogged = true
	logf("restart-class changes are pending and NOT applied automatically on this deployment " +
		"(shared-ip: a restart drops the panel with the tunnel). They stay pending until an " +
		"admin presses Apply.")
}

// clearHeld re-arms the log line, so the next held episode is announced again.
func (r *Reconciler) clearHeld() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.heldLogged = false
}

// Apply actions, in order of increasing disruption.
const (
	actionNone    = "none"
	actionSighup  = "sighup"  // hosts.toml only: live tunnels survive
	actionRestart = "restart" // credentials/rules/vpn: live tunnels drop
)

// decideAction picks the weakest sufficient apply action. A core change always
// needs a restart, which also reloads hosts, so it subsumes a simultaneous hosts
// change. This is the single source of truth for the decision.
func decideAction(hostsChanged, coreChanged bool) string {
	switch {
	case coreChanged:
		return actionRestart
	case hostsChanged:
		return actionSighup
	default:
		return actionNone
	}
}

// render pulls DB state and merges it with the fixed base into rendered files.
func (r *Reconciler) render(ctx context.Context) (ttconf.Files, error) {
	data, err := r.store.LoadReconcileData(ctx)
	if err != nil {
		return ttconf.Files{}, err
	}

	in := r.baseVPN
	// Deep-copy Hosts: ApplyEndpointSettings rewrites the tt host's AllowedSNI, and
	// the base is reused across renders, so it must not be mutated in place.
	in.Hosts = append([]ttconf.Host(nil), r.baseVPN.Hosts...)
	in.Clients = make([]ttconf.Client, len(data.Clients))
	for i, c := range data.Clients {
		in.Clients[i] = ttconf.Client{Username: c.Username, Password: c.Password}
	}
	in.Rules = make([]ttconf.Rule, len(data.IPRules))
	for i, rule := range data.IPRules {
		in.Rules[i] = ttconf.Rule{
			CIDR:               rule.CIDR,
			ClientRandomPrefix: rule.ClientRandomPrefix,
			Action:             rule.Action,
		}
	}
	// Overlay active endpoint settings on the ENV/compiled defaults
	// already in the base. allowed_sni lands in hosts.toml (SIGHUP); the rest in
	// vpn.toml (restart) — so the reload class falls out of the existing hashing.
	in.ApplyEndpointSettings(data.Settings)
	return ttconf.Render(in)
}

func (r *Reconciler) fileMap(files ttconf.Files) map[string]string {
	return map[string]string{
		"vpn.toml":         files.VPN,
		"hosts.toml":       files.Hosts,
		"credentials.toml": files.Credentials,
		"rules.toml":       files.Rules,
	}
}

// writeFiles writes each file via a temp file + atomic rename, so a reader (the
// endpoint on SIGHUP) never observes a half-written file.
func (r *Reconciler) writeFiles(files ttconf.Files) error {
	for name, content := range r.fileMap(files) {
		path := filepath.Join(r.confDir, name)
		tmp := path + ".tmp"
		perm := os.FileMode(0o644)
		if name == "credentials.toml" {
			perm = 0o600 // contains cleartext tunnel passwords
		}
		if err := os.WriteFile(tmp, []byte(content), perm); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("replace %s: %w", name, err)
		}
	}
	return nil
}

// diskDiffers reports whether any rendered file differs from what is on disk.
func (r *Reconciler) diskDiffers(files ttconf.Files) bool {
	for name, content := range r.fileMap(files) {
		got, err := os.ReadFile(filepath.Join(r.confDir, name))
		if err != nil || string(got) != content {
			return true
		}
	}
	return false
}

// guardedRestart enforces the restart-storm ceiling: if too many restarts happen
// within the window, it refuses further ones rather than flap the endpoint into
// a repeated outage. A misrendered-but-valid config that keeps changing should
// not be able to hammer the tunnel.
func (r *Reconciler) guardedRestart(ctx context.Context) error {
	r.mu.Lock()
	now := time.Now()
	cutoff := now.Add(-r.restartWindow)
	kept := r.restartTimes[:0]
	for _, t := range r.restartTimes {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	r.restartTimes = kept
	if len(r.restartTimes) >= r.maxRestarts {
		r.mu.Unlock()
		return fmt.Errorf("restart-storm guard: %d restarts within %s; refusing another",
			len(r.restartTimes), r.restartWindow)
	}
	r.restartTimes = append(r.restartTimes, now)
	r.mu.Unlock()

	return r.applier.Restart(ctx)
}

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func equalHash(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
