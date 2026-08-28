package acme

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tt-panel/internal/config"
	"tt-panel/internal/endpoint"
)

// CertRoot is where the endpoint and the panel read certificates from. The paths
// under it are stable; what changes is where they point (see Link).
const CertRoot = "/trusttunnel_endpoint/certs"

// DefaultWebroot is shared with certbot's --webroot plugin.
const DefaultWebroot = "/var/www/acme"

// Manager owns port 80, obtains both certificates, and keeps them renewed.
type Manager struct {
	cfg     *config.Config
	certbot *Certbot
	resp    *Responder
	ctl     *endpoint.Control
	root    string

	stampPath string // overridable for tests
}

func NewManager(cfg *config.Config, webroot, certRoot, deployHook string) *Manager {
	return &Manager{
		cfg: cfg,
		certbot: &Certbot{
			Webroot:    webroot,
			Email:      cfg.ACMEEmail,
			Staging:    cfg.ACMEStaging,
			Server:     cfg.ACMEServer,
			CABundle:   cfg.ACMECABundle,
			DeployHook: deployHook,
		},
		resp: &Responder{
			Webroot:   webroot,
			PanelHost: cfg.PanelHostname,
			PanelPort: int(cfg.PanelListen.Port()),
		},
		ctl:  endpoint.New(cfg.ProbeClient),
		root: certRoot,
	}
}

// Run serves challenges and maintains certificates until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() { errCh <- m.resp.ListenAndServe(ctx, DefaultAddr()) }()

	if m.cfg.ACMEDisabled {
		// Still serve :80 — the port is published either way, and answering
		// nothing on it is the intended behaviour for non-challenge traffic.
		logf("ACME disabled (no ACME_EMAIL and no ACME_SERVER); keeping self-signed certificates")
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			return nil
		}
	}

	// Give the responder a moment to bind before a challenge can arrive.
	select {
	case err := <-errCh:
		return fmt.Errorf("challenge responder failed to start: %w", err)
	case <-time.After(500 * time.Millisecond):
	case <-ctx.Done():
		return nil
	}

	if err := m.ensure(ctx); err != nil {
		// A failure here must not kill the service: the responder has to keep
		// running for the next attempt, and the self-signed certificates keep
		// both services reachable meanwhile.
		logf("initial issuance incomplete: %v", err)
	}

	ticker := time.NewTicker(m.cfg.ACMERenew)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			return err
		case <-ticker.C:
			if err := m.ensure(ctx); err != nil {
				logf("renewal cycle reported: %v", err)
			}
		}
	}
}

// certStamp fingerprints the certificates actually in force: the resolved target
// of each symlink plus its size and mtime.
//
// Resolving matters. certbot repoints live/<host>/fullchain.pem at a new
// archive/<host>/fullchainN.pem on renewal, so the link we own never changes
// while the certificate behind it does. Stat'ing only our own symlink would miss
// every renewal.
func (m *Manager) certStamp() string {
	var b strings.Builder
	for _, h := range m.cfg.CertHosts(m.root) {
		if h.Host == "" {
			continue
		}
		p := filepath.Join(h.Dir, "fullchain.pem")
		target, err := filepath.EvalSymlinks(p)
		if err != nil {
			fmt.Fprintf(&b, "%s:missing;", h.Host)
			continue
		}
		fi, err := os.Stat(target)
		if err != nil {
			fmt.Fprintf(&b, "%s:unstat;", h.Host)
			continue
		}
		fmt.Fprintf(&b, "%s:%s:%d:%d;", h.Host, target, fi.Size(), fi.ModTime().UnixNano())
	}
	return b.String()
}

// ensure issues anything missing, renews what exists, and deploys the result.
func (m *Manager) ensure(ctx context.Context) error {
	var errs []error

	for _, h := range m.cfg.CertHosts(m.root) {
		if h.Host == "" {
			continue
		}
		if !m.certbot.HasCert(h.Host) {
			// One host per invocation — never a shared two-SAN certificate.
			if err := m.certbot.Issue(ctx, h.Host); err != nil {
				errs = append(errs, err)
				continue
			}
		}
	}

	if err := m.certbot.Renew(ctx); err != nil {
		errs = append(errs, err)
	}

	if err := m.Deploy(ctx, false); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Deploy repoints the stable certificate paths at certbot's live directory and
// makes the endpoint pick them up.
//
// Idempotent by design: it runs both from the issuance loop and from certbot's
// --deploy-hook, and the two can race after a renewal.
//
// force is set by the deploy hook, which runs in its own process and so has no
// memory of the previous certificate state — certbot only invokes it when
// something was genuinely deployed, which is signal enough.
func (m *Manager) Deploy(ctx context.Context, force bool) error {
	changed := force
	var errs []error

	for _, h := range m.cfg.CertHosts(m.root) {
		if h.Host == "" || !m.certbot.HasCert(h.Host) {
			continue
		}
		certPath, keyPath := m.certbot.LivePaths(h.Host)
		if IsLinked(h.Dir, certPath) {
			continue
		}
		if err := Link(h.Dir, certPath, keyPath); err != nil {
			errs = append(errs, err)
			continue
		}
		logf("%s now served from %s", h.Host, certPath)
		changed = true
	}

	// Detect a renewal that landed behind an already-correct symlink.
	//
	// The stamp is persisted rather than held in memory because two processes
	// deploy: this loop, and `panel cert-deployed` invoked by certbot as its
	// deploy hook. With in-memory state the hook signals, then the loop sees a
	// stamp it has never observed and signals again — a redundant SIGHUP per
	// renewal, and a misleading input to the restart-rate ceiling.
	stamp := m.certStamp()
	prev := m.readStamp()
	switch {
	case prev == "":
		m.writeStamp(stamp) // first observation: adopt without signalling
	case stamp != prev:
		m.writeStamp(stamp)
		changed = true
	}

	// The stamp above covers BOTH certificates (CertHosts returns the tt host and
	// the panel host), so a renewal of either lands here. That is not incidental
	// under shared-ip: there the endpoint serves the panel certificate too, from
	// [[reverse_proxy_hosts]] in hosts.toml, so a panel renewal that did not reach
	// the endpoint would leave it serving the expired one until something else
	// restarted it. Under dual-ip the panel's own CertReloader picks
	// the file up on the next handshake and this reload is merely redundant —
	// cheap, validated, and not worth a topology branch to avoid.
	//
	// SIGHUP, never restart — certificates live in hosts.toml, which is the one
	// file the endpoint can reload in place. Control.Sighup validates first;
	// signalling with a bad hosts.toml panics the endpoint.
	if changed {
		if err := m.ctl.Sighup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("endpoint reload: %w", err))
		} else {
			logf("endpoint reloaded its certificates (live tunnels unaffected)")
			m.writeStamp(stamp)
		}
	}
	return errors.Join(errs...)
}

// StampPath records which certificates the endpoint was last given. It lives on
// the config volume so it is shared between the acme loop and the deploy hook,
// and survives a container recreate.
func (m *Manager) StampPath() string {
	if m.stampPath != "" {
		return m.stampPath
	}
	return filepath.Join(m.root, ".cert-stamp")
}

func (m *Manager) readStamp() string {
	b, err := os.ReadFile(m.StampPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (m *Manager) writeStamp(stamp string) {
	tmp := m.StampPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(stamp), 0o600); err != nil {
		logf("could not record certificate stamp: %v", err)
		return
	}
	if err := os.Rename(tmp, m.StampPath()); err != nil {
		logf("could not record certificate stamp: %v", err)
		_ = os.Remove(tmp)
	}
}
