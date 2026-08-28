package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// Tunnel credentials must survive the endpoint's non-standard TOML reader, which
// reads `\\` as two backslashes and mangles `\"` (verified against the upstream
// source). A base64url alphabet ([A-Za-z0-9_-]) contains no quote, backslash, or
// control character, so every generated credential round-trips through the
// endpoint's parser losslessly. The renderer's mustRenderable guard rejects
// anything else; the generator is the single place that guarantees the invariant
// by construction.
var credEnc = base64.RawURLEncoding

// The two generated tunnel credentials. The password is a 32-byte secret;
// the username only needs enough entropy to avoid colliding across
// users, not to be secret.
const (
	ttUsernameBytes = 12 // 16 base64url chars
	ttPasswordBytes = 32 // 43 base64url chars
)

// GenerateTTUsername returns a random, TOML-safe tunnel username that never
// begins with '-' or '_'. The endpoint binary takes a username as a CLI argument
// (validation dry runs, deep-link export), where a leading '-' would be parsed as
// a flag — so a first character in that alphabet is rejected and re-drawn. The
// value stays uniformly random over the remaining first-character space; the tail
// keeps the full base64url alphabet.
func GenerateTTUsername() (string, error) {
	for {
		t, err := randToken(ttUsernameBytes)
		if err != nil {
			return "", err
		}
		if t[0] != '-' && t[0] != '_' {
			return t, nil
		}
	}
}

// GenerateTTPassword returns a random, TOML-safe 32-byte tunnel password.
func GenerateTTPassword() (string, error) { return randToken(ttPasswordBytes) }

func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto: generate token: %w", err)
	}
	return credEnc.EncodeToString(b), nil
}
