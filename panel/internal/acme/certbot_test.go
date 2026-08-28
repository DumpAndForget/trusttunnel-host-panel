package acme

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func argIndex(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}

func countArg(args []string, want string) int {
	n := 0
	for _, a := range args {
		if a == want {
			n++
		}
	}
	return n
}

// TestOneHostPerCertificate guards against issuing one certificate for both
// hosts: two separate certificates, never one with both SANs. A shared
// certificate would name the panel host inside the
// certificate handed to every VPN client that connects.
func TestOneHostPerCertificate(t *testing.T) {
	c := &Certbot{Webroot: "/var/www/acme", Email: "a@example.com"}
	for _, host := range []string{"tt.example.com", "panel.example.com"} {
		args := c.IssueArgs(host)
		if n := countArg(args, "-d"); n != 1 {
			t.Errorf("%s: got %d -d flags, want exactly 1 (a second would create a shared-SAN cert)", host, n)
		}
		if i := argIndex(args, "-d"); i < 0 || args[i+1] != host {
			t.Errorf("%s: -d does not name the host: %v", host, args)
		}
		if i := argIndex(args, "--cert-name"); i < 0 || args[i+1] != host {
			t.Errorf("%s: --cert-name should isolate the lineage: %v", host, args)
		}
	}
}

func TestIssueArgsStagingAndServer(t *testing.T) {
	cases := []struct {
		name       string
		certbot    Certbot
		wantHas    []string
		wantHasNot []string
	}{
		{
			name:       "staging",
			certbot:    Certbot{Staging: true, Email: "a@example.com"},
			wantHas:    []string{"--staging"},
			wantHasNot: []string{"--server", "--register-unsafely-without-email"},
		},
		{
			// --server is the more specific instruction, so it wins outright
			// rather than being combined into a contradictory invocation.
			name:       "explicit server overrides staging",
			certbot:    Certbot{Staging: true, Server: "https://pebble:14000/dir", Email: "a@example.com"},
			wantHas:    []string{"--server"},
			wantHasNot: []string{"--staging"},
		},
		{
			name:       "no email",
			certbot:    Certbot{Server: "https://pebble:14000/dir"},
			wantHas:    []string{"--register-unsafely-without-email"},
			wantHasNot: []string{"--email"},
		},
		{
			name:       "production",
			certbot:    Certbot{Email: "a@example.com"},
			wantHasNot: []string{"--staging", "--server"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := tc.certbot.IssueArgs("tt.example.com")
			for _, w := range tc.wantHas {
				if argIndex(args, w) < 0 {
					t.Errorf("missing %s in %v", w, args)
				}
			}
			for _, w := range tc.wantHasNot {
				if argIndex(args, w) >= 0 {
					t.Errorf("unexpected %s in %v", w, args)
				}
			}
		})
	}
}

func TestIssueArgsAlwaysNonInteractive(t *testing.T) {
	// certbot blocking on a prompt inside a supervised container would hang the
	// service with no visible cause.
	args := (&Certbot{Email: "a@example.com"}).IssueArgs("tt.example.com")
	for _, want := range []string{"--non-interactive", "--agree-tos", "--webroot"} {
		if argIndex(args, want) < 0 {
			t.Errorf("missing %s", want)
		}
	}
}

func TestDeployHookRecordedAtIssuance(t *testing.T) {
	// The hook must be attached at certonly time: certbot stores it in the
	// renewal config, which is what makes future unattended renewals reload the
	// endpoint without any further wiring.
	c := &Certbot{Email: "a@example.com", DeployHook: "/usr/local/bin/panel cert-deployed"}
	if i := argIndex(c.IssueArgs("tt.example.com"), "--deploy-hook"); i < 0 {
		t.Fatal("issuance must record the deploy hook")
	}
	if argIndex(c.RenewArgs(), "--deploy-hook") >= 0 {
		t.Error("renew should rely on the recorded per-certificate hook, not re-specify it")
	}
}

func TestLinkAndIsLinked(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live", "tt.example.com")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(live, "fullchain.pem")
	keyPath := filepath.Join(live, "privkey.pem")
	for _, p := range []string{certPath, keyPath} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	target := filepath.Join(dir, "certs", "tt")

	// Placeholder self-signed files exist first; Link must replace them.
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "fullchain.pem"), []byte("self-signed"), 0o644); err != nil {
		t.Fatal(err)
	}

	if IsLinked(target, certPath) {
		t.Fatal("a regular file should not report as linked")
	}
	if err := Link(target, certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	if !IsLinked(target, certPath) {
		t.Error("expected the link to be in place")
	}
	// Idempotent: running twice is normal, since both the loop and the deploy
	// hook call Deploy.
	if err := Link(target, certPath, keyPath); err != nil {
		t.Errorf("second Link failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "fullchain.pem.tmp")); !os.IsNotExist(err) {
		t.Error("temporary symlink left behind")
	}
}

func TestHasCert(t *testing.T) {
	dir := t.TempDir()
	c := &Certbot{ConfigDir: dir}
	if c.HasCert("tt.example.com") {
		t.Error("no certificate should exist yet")
	}

	live := filepath.Join(dir, "live", "tt.example.com")
	_ = os.MkdirAll(live, 0o755)
	_ = os.WriteFile(filepath.Join(live, "fullchain.pem"), []byte("x"), 0o644)
	if c.HasCert("tt.example.com") {
		t.Error("a certificate without its key must not count as present")
	}
	_ = os.WriteFile(filepath.Join(live, "privkey.pem"), []byte("k"), 0o644)
	if !c.HasCert("tt.example.com") {
		t.Error("both files present should count")
	}

	// A zero-length file is a truncated write, not a certificate.
	_ = os.WriteFile(filepath.Join(live, "privkey.pem"), nil, 0o644)
	if c.HasCert("tt.example.com") {
		t.Error("empty key file must not count as present")
	}
}

func TestConfigDirIsolation(t *testing.T) {
	// work/ and logs/ must live under the mounted volume, or certbot writes to
	// the container filesystem and its state is lost on every recreate.
	args := (&Certbot{ConfigDir: "/etc/letsencrypt", Email: "a@example.com"}).IssueArgs("tt.example.com")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--config-dir /etc/letsencrypt",
		"--work-dir /etc/letsencrypt/work",
		"--logs-dir /etc/letsencrypt/logs",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
}
