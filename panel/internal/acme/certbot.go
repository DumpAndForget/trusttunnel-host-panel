package acme

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Certbot drives the certbot CLI. Argument construction is kept pure so the
// invariants below can be asserted in tests rather than hoped for.
type Certbot struct {
	Binary     string
	Webroot    string
	Email      string
	Staging    bool
	Server     string // ACME directory URL; overrides Staging when set
	ConfigDir  string // /etc/letsencrypt
	DeployHook string
	CABundle   string // trust anchor for a private ACME server (testing)
	Timeout    time.Duration
}

const DefaultLetsEncryptDir = "/etc/letsencrypt"

func (c *Certbot) binary() string {
	if c.Binary != "" {
		return c.Binary
	}
	return "certbot"
}

func (c *Certbot) configDir() string {
	if c.ConfigDir != "" {
		return c.ConfigDir
	}
	return DefaultLetsEncryptDir
}

// IssueArgs builds a certonly invocation for exactly ONE hostname.
//
// One host per certificate is deliberate: a shared two-SAN
// certificate would name the panel host inside the certificate served to every
// VPN client. Callers must never batch hosts into a single call, and
// TestOneHostPerCertificate guards it.
func (c *Certbot) IssueArgs(host string) []string {
	args := []string{
		"certonly",
		"--webroot", "-w", c.Webroot,
		"-d", host,
		"--cert-name", host,
		"--config-dir", c.configDir(),
		"--work-dir", filepath.Join(c.configDir(), "work"),
		"--logs-dir", filepath.Join(c.configDir(), "logs"),
		"--non-interactive",
		"--agree-tos",
		"--keep-until-expiring",
		"--preferred-challenges", "http-01",
	}
	if c.Email != "" {
		args = append(args, "--email", c.Email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	// A custom directory URL and --staging are mutually exclusive: --server wins,
	// since it is the more specific instruction.
	switch {
	case c.Server != "":
		args = append(args, "--server", c.Server)
	case c.Staging:
		args = append(args, "--staging")
	}
	if c.DeployHook != "" {
		args = append(args, "--deploy-hook", c.DeployHook)
	}
	return args
}

// RenewArgs renews everything certbot knows about. Per-certificate deploy hooks
// were recorded at issuance, so renewal needs no hook argument.
func (c *Certbot) RenewArgs() []string {
	return []string{
		"renew",
		"--config-dir", c.configDir(),
		"--work-dir", filepath.Join(c.configDir(), "work"),
		"--logs-dir", filepath.Join(c.configDir(), "logs"),
		"--non-interactive",
		"--webroot", "-w", c.Webroot,
	}
}

func (c *Certbot) run(ctx context.Context, args []string) (string, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, c.binary(), args...)
	cmd.Env = os.Environ()
	if c.CABundle != "" {
		// certbot is Python/requests based.
		cmd.Env = append(cmd.Env, "REQUESTS_CA_BUNDLE="+c.CABundle)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (c *Certbot) Issue(ctx context.Context, host string) error {
	logf("requesting a certificate for %s", host)
	out, err := c.run(ctx, c.IssueArgs(host))
	if err != nil {
		return fmt.Errorf("certbot certonly %s: %w\n%s", host, err, tail(out, 25))
	}
	logf("certificate obtained for %s", host)
	return nil
}

func (c *Certbot) Renew(ctx context.Context) error {
	out, err := c.run(ctx, c.RenewArgs())
	if err != nil {
		return fmt.Errorf("certbot renew: %w\n%s", err, tail(out, 25))
	}
	return nil
}

// LivePaths are where certbot keeps the current certificate for a hostname.
// Both are symlinks that certbot repoints on renewal.
func (c *Certbot) LivePaths(host string) (certPath, keyPath string) {
	dir := filepath.Join(c.configDir(), "live", host)
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
}

// HasCert reports whether a usable certificate already exists for host.
func (c *Certbot) HasCert(host string) bool {
	certPath, keyPath := c.LivePaths(host)
	for _, p := range []string{certPath, keyPath} {
		if fi, err := os.Stat(p); err != nil || fi.Size() == 0 {
			return false
		}
	}
	return true
}

// Link points the endpoint's stable certificate paths at certbot's live
// directory, replacing the self-signed placeholders written at cold start.
//
// Symlinks rather than copies: certbot repoints live/ on every renewal, so a
// symlink means the endpoint's hosts.toml paths never change and the panel's
// CertReloader sees the new file through a plain stat. Copying would need a
// second synchronisation step that could silently fall behind.
func Link(targetDir, certPath, keyPath string) error {
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err
	}
	for _, l := range []struct{ name, dest string }{
		{"fullchain.pem", certPath},
		{"privkey.pem", keyPath},
	} {
		link := filepath.Join(targetDir, l.name)
		tmp := link + ".tmp"
		_ = os.Remove(tmp)
		if err := os.Symlink(l.dest, tmp); err != nil {
			return fmt.Errorf("symlink %s -> %s: %w", tmp, l.dest, err)
		}
		// Rename over the existing path so nothing observes a missing file.
		if err := os.Rename(tmp, link); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("replace %s: %w", link, err)
		}
	}
	return nil
}

// IsLinked reports whether targetDir already points at certPath.
func IsLinked(targetDir, certPath string) bool {
	got, err := os.Readlink(filepath.Join(targetDir, "fullchain.pem"))
	return err == nil && got == certPath
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
