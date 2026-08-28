// Package endpoint controls the running trusttunnel_endpoint process.
//
// Two operations matter, and picking the wrong one is expensive:
//
//	SIGHUP  — reloads hosts.toml only. Live tunnels survive. Use for certificates.
//	restart — everything else. Drops every live tunnel.
//
// Both go through Validate first. That is not defensive coding: upstream's reload
// path is .expect()-based, so signalling with a malformed hosts.toml panics the
// endpoint (confirmed empirically: exit 101, then an s6 restart loop). An
// unguarded SIGHUP turns a routine certificate renewal into an outage.
package endpoint

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultConfigDir  = "/trusttunnel_endpoint"
	DefaultBinary     = "trusttunnel_endpoint"
	DefaultServiceDir = "/run/service/trusttunnel"
	DefaultS6Dir      = "/command"
)

type Control struct {
	ConfigDir  string
	Binary     string
	ServiceDir string
	S6Dir      string

	// ProbeClient is a FALLBACK client name for the dry run, used only when the
	// live credentials.toml cannot be read or holds no client. Normally Validate
	// probes with whoever is actually in credentials.toml — a fixed name cannot
	// work once the panel regenerates that file from the database and the fixture
	// user is gone (see probeClient). Naming an absent client makes upstream panic
	// ("There is no user config for specified username", exit 101), which would
	// then block every reconcile restart AND every acme SIGHUP, both of which
	// validate first.
	ProbeClient string

	Timeout time.Duration
}

func New(probeClient string) *Control {
	return &Control{
		ConfigDir:   DefaultConfigDir,
		Binary:      DefaultBinary,
		ServiceDir:  DefaultServiceDir,
		S6Dir:       DefaultS6Dir,
		ProbeClient: probeClient,
		Timeout:     20 * time.Second,
	}
}

// Validate parses the on-disk configuration without binding a socket.
//
// There is no --check flag; the client-export path (-c) is the substitute. It
// parses both files and returns before the async runtime starts.
//
// Two details are load-bearing:
//
//   - CWD must be ConfigDir. credentials_file, rules_file and the certificate
//     paths are resolved relative to the working directory, and upstream asserts
//     each file exists at parse time. Running from elsewhere fails a valid config.
//   - stdout is discarded, never logged. The export contains the probe client's
//     username and password in cleartext.
func (c *Control) Validate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	// --client_config=<value> (the =-form), not "-c <value>": a base64url username
	// can begin with '-', which the short form would parse as another flag ("a
	// value is required for --client_config but none was supplied", exit 2). The
	// attached long form takes everything after '=' as the value verbatim.
	cmd := exec.CommandContext(ctx, c.binary(), "vpn.toml", "hosts.toml",
		"--client_config="+c.probeClient(), "-a", "validation.invalid", "-f", "toml")
	cmd.Dir = c.dir()
	cmd.Stdout = io.Discard // contains credentials
	var stderr strings.Builder
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("endpoint config is invalid: %w\n%s", err, summarise(stderr.String()))
	}
	return nil
}

// Sighup reloads hosts.toml in place. Validates first, always.
func (c *Control) Sighup(ctx context.Context) error {
	if err := c.Validate(ctx); err != nil {
		return fmt.Errorf("refusing to SIGHUP: %w", err)
	}
	return c.s6(ctx, "-h")
}

// Restart drops every live tunnel. Only for credential and rules changes.
func (c *Control) Restart(ctx context.Context) error {
	if err := c.Validate(ctx); err != nil {
		return fmt.Errorf("refusing to restart: %w", err)
	}
	return c.s6(ctx, "-r")
}

// Status returns the endpoint's supervision state, e.g. "up (pid 190) 43 seconds"
// or "down (…)". It shells out to s6-svstat, so it reflects the live process, not
// a cached guess.
func (c *Control) Status(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	cmd := exec.CommandContext(ctx, c.S6Dir+"/s6-svstat", c.ServiceDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("s6-svstat %s: %w: %s", c.ServiceDir, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (c *Control) s6(ctx context.Context, flag string) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	cmd := exec.CommandContext(ctx, c.S6Dir+"/s6-svc", flag, c.ServiceDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("s6-svc %s %s: %w: %s", flag, c.ServiceDir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// probeClient chooses the client name for the -c dry run. It reads the live
// credentials.toml and returns whoever is actually in it, so validation never
// names an absent client (which panics upstream). The configured ProbeClient is
// only a fallback for the window before any credentials.toml exists.
func (c *Control) probeClient() string {
	if u, ok := firstUsername(filepath.Join(c.dir(), "credentials.toml")); ok {
		return u
	}
	return c.ProbeClient
}

// firstUsername returns the first client's username from a rendered
// credentials.toml. The renderer guarantees each value is a TOML basic string
// with no escapes (mustRenderable rejects quote, backslash, and control chars),
// so the text between the outer quotes is the username verbatim.
func firstUsername(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		rest, ok := strings.CutPrefix(line, "username")
		if !ok {
			continue
		}
		if rest = strings.TrimSpace(rest); !strings.HasPrefix(rest, "=") {
			continue // a key like "username_note", not the username field
		}
		if i := strings.IndexByte(rest, '"'); i >= 0 {
			if j := strings.LastIndexByte(rest, '"'); j > i {
				return rest[i+1 : j], true
			}
		}
	}
	return "", false
}

func (c *Control) dir() string {
	if c.ConfigDir != "" {
		return c.ConfigDir
	}
	return DefaultConfigDir
}

func (c *Control) binary() string {
	if c.Binary != "" {
		return c.Binary
	}
	return DefaultBinary
}

func (c *Control) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 20 * time.Second
}

// summarise keeps parse failures readable. Upstream embeds the entire source
// file in its error via `original: Some("...")`, which buries the actual message.
func summarise(s string) string {
	if i := strings.Index(s, `original: Some(`); i >= 0 {
		s = s[:i] + "original: <elided>"
	}
	const max = 600
	if len(s) > max {
		s = s[:max] + "…"
	}
	return strings.TrimSpace(s)
}
