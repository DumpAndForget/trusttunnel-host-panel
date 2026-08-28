package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"tt-panel/internal/crypto"
	"tt-panel/internal/phrase"
)

// Provisioned carries the one-time secrets from minting a user. The passphrase
// and tunnel password are in plaintext ONLY here, for a single display at
// creation; the database keeps a blind index + Argon2id verifier for the
// passphrase and an encrypted copy of the tunnel password, so neither is
// recoverable afterwards.
type Provisioned struct {
	UserID     uuid.UUID
	Passphrase string
	TTUsername string
	TTPassword string
}

// newPassphrase generates a passphrase at this store's configured word count
// (PANEL_PHRASE_WORDS, via WithPhraseWords). A Store built without Open — only
// tests do that — falls back to the compiled default rather than generating a
// zero-word phrase.
func (s *Store) newPassphrase() (string, error) {
	n := s.phraseWords
	if n == 0 {
		n = phrase.DefaultLength
	}
	return phrase.Generate(n)
}

// ProvisionUser generates a fresh passphrase and a pair of TOML-safe tunnel
// credentials, persists the user, and returns the plaintext secrets for a
// single display. It is the one place a user is minted — the admin UI's
// add-user and the CLI bootstrap both go through it, so the generation policy
// (seed phrase, base64url credentials) lives in exactly one spot.
func (s *Store) ProvisionUser(ctx context.Context, role, label string) (Provisioned, error) {
	passphrase, err := s.newPassphrase()
	if err != nil {
		return Provisioned{}, fmt.Errorf("generate passphrase: %w", err)
	}
	ttUser, err := crypto.GenerateTTUsername()
	if err != nil {
		return Provisioned{}, err
	}
	ttPass, err := crypto.GenerateTTPassword()
	if err != nil {
		return Provisioned{}, err
	}

	id, err := s.CreateUser(ctx, NewUser{
		Role:       role,
		Passphrase: passphrase,
		Label:      label,
		TTUsername: ttUser,
		TTPassword: ttPass,
	})
	if err != nil {
		return Provisioned{}, err
	}
	return Provisioned{UserID: id, Passphrase: passphrase, TTUsername: ttUser, TTPassword: ttPass}, nil
}
