package store

import (
	"context"
	"strings"
	"testing"

	"tt-panel/internal/phrase"
)

// ProvisionUser is the single path that mints a user (admin add-user and the CLI
// bootstrap both use it). The generated passphrase must authenticate, and the
// returned tunnel credentials must be exactly what was stored.
func TestProvisionUser(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	p, err := s.ProvisionUser(ctx, RoleUser, "Alice's laptop")
	if err != nil {
		t.Fatalf("ProvisionUser: %v", err)
	}
	if p.Passphrase == "" || p.TTUsername == "" || p.TTPassword == "" {
		t.Fatalf("empty secret in %+v", p)
	}

	// The passphrase it handed back must log the new user in.
	res, err := s.Authenticate(ctx, p.Passphrase)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if !res.Matched || res.User.ID != p.UserID {
		t.Fatalf("passphrase did not authenticate the provisioned user: matched=%v", res.Matched)
	}
	if res.User.Role != RoleUser || res.User.Label != "Alice's laptop" {
		t.Errorf("role/label = %q/%q, want user/Alice's laptop", res.User.Role, res.User.Label)
	}

	// The tunnel credentials returned for one-time display are exactly what is
	// stored (decrypted) for the user.
	u, err := s.GetUser(ctx, p.UserID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if u.TTUsername != p.TTUsername || u.TTPassword != p.TTPassword {
		t.Error("stored tunnel credentials differ from the ones shown at creation")
	}
	if got := len(strings.Fields(p.Passphrase)); got != phrase.DefaultLength {
		t.Errorf("passphrase has %d words, want the default %d", got, phrase.DefaultLength)
	}
}

// PANEL_PHRASE_WORDS reaches both mint paths — a store opened with a different
// word count must use it for new users and for regenerated passphrases alike,
// or an operator raising it would silently keep getting 12-word phrases.
func TestPhraseWordsOption(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	const want = 18
	WithPhraseWords(want)(s)

	p, err := s.ProvisionUser(ctx, RoleUser, "long phrase")
	if err != nil {
		t.Fatalf("ProvisionUser: %v", err)
	}
	if got := len(strings.Fields(p.Passphrase)); got != want {
		t.Errorf("provisioned passphrase has %d words, want %d", got, want)
	}

	regen, err := s.RegeneratePassphrase(ctx, p.UserID)
	if err != nil {
		t.Fatalf("RegeneratePassphrase: %v", err)
	}
	if got := len(strings.Fields(regen)); got != want {
		t.Errorf("regenerated passphrase has %d words, want %d", got, want)
	}

	// Out-of-range values are rejected by config.Load; the option itself must not
	// quietly install one that phrase.Generate would refuse.
	WithPhraseWords(phrase.MaxLength + 1)(s)
	if s.phraseWords != want {
		t.Errorf("out-of-range option took effect: phraseWords = %d", s.phraseWords)
	}
}
