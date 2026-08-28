package crypto

import (
	"encoding/base64"
	"testing"
)

// tomlSafe reports whether every rune is in the base64url alphabet, which
// contains no quote, backslash, or control character — the property that lets a
// generated credential round-trip through the endpoint's non-standard TOML reader.
func tomlSafe(s string) bool {
	for _, r := range s {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func TestGeneratedCredentialsAreTOMLSafe(t *testing.T) {
	for i := 0; i < 200; i++ {
		u, err := GenerateTTUsername()
		if err != nil {
			t.Fatal(err)
		}
		p, err := GenerateTTPassword()
		if err != nil {
			t.Fatal(err)
		}
		if u == "" || p == "" {
			t.Fatalf("empty credential: user=%q pass=%q", u, p)
		}
		if !tomlSafe(u) {
			t.Fatalf("username %q is not TOML-safe", u)
		}
		// A username is passed to the endpoint binary as a CLI argument, so it
		// must not look like a flag.
		if u[0] == '-' || u[0] == '_' {
			t.Fatalf("username %q begins with %q — would be misparsed as a CLI flag", u, u[:1])
		}
		if !tomlSafe(p) {
			t.Fatalf("password %q is not TOML-safe", p)
		}
	}
}

func TestGeneratedCredentialLengths(t *testing.T) {
	p, err := GenerateTTPassword()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		t.Fatalf("password is not valid base64url: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("password decodes to %d bytes, want 32", len(raw))
	}

	u, err := GenerateTTUsername()
	if err != nil {
		t.Fatal(err)
	}
	rawU, err := base64.RawURLEncoding.DecodeString(u)
	if err != nil {
		t.Fatalf("username is not valid base64url: %v", err)
	}
	if len(rawU) != 12 {
		t.Fatalf("username decodes to %d bytes, want 12", len(rawU))
	}
}

// Two draws must differ. A generator that repeats would hand two users the same
// tunnel identity, or (for the password) a guessable secret.
func TestGeneratedCredentialsAreDistinct(t *testing.T) {
	seen := make(map[string]bool, 2000)
	for i := 0; i < 1000; i++ {
		p, err := GenerateTTPassword()
		if err != nil {
			t.Fatal(err)
		}
		if seen[p] {
			t.Fatalf("duplicate password after %d draws: %q", i, p)
		}
		seen[p] = true

		u, err := GenerateTTUsername()
		if err != nil {
			t.Fatal(err)
		}
		if seen[u] {
			t.Fatalf("duplicate username after %d draws: %q", i, u)
		}
		seen[u] = true
	}
}
