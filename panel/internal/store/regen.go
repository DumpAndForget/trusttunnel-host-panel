package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"tt-panel/internal/crypto"
)

// RegeneratePassphrase issues the user a new panel passphrase and returns it for
// a single display. The old passphrase stops working at once: the blind index and
// Argon2id verifier are replaced and phrase_version is bumped. The user's sessions
// are dropped in the same transaction, because the credential they logged in with
// no longer exists.
func (s *Store) RegeneratePassphrase(ctx context.Context, id uuid.UUID) (string, error) {
	passphrase, err := s.newPassphrase()
	if err != nil {
		return "", err
	}
	bi := s.keys.BlindIndex(passphrase)
	verifier, err := crypto.HashPassphrase(passphrase, crypto.DefaultArgon2)
	if err != nil {
		return "", err
	}
	verifierEnc, err := s.field.EncryptString(verifier, "users", "verifier", id.String())
	if err != nil {
		return "", err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)

	ct, err := tx.Exec(ctx, `
		UPDATE users SET lookup_bi = $1, verifier_enc = $2, phrase_version = phrase_version + 1
		WHERE id = $3`, bi, verifierEnc, id)
	if err != nil {
		if isUniqueViolation(err) {
			return "", fmt.Errorf("passphrase collision (regenerate): %w", err)
		}
		return "", err
	}
	if ct.RowsAffected() == 0 {
		return "", ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return passphrase, nil
}

// RegenerateTunnelCredentials issues a new tunnel username and password and
// returns them for a single display. This invalidates any QR code or deep link
// the user already holds — those encode the old credentials — and changes
// credentials.toml, so the caller must reconcile (a restart) for it to take hold.
func (s *Store) RegenerateTunnelCredentials(ctx context.Context, id uuid.UUID) (username, password string, err error) {
	username, err = crypto.GenerateTTUsername()
	if err != nil {
		return "", "", err
	}
	password, err = crypto.GenerateTTPassword()
	if err != nil {
		return "", "", err
	}
	userEnc, err := s.field.EncryptString(username, "users", "tt_username", id.String())
	if err != nil {
		return "", "", err
	}
	passEnc, err := s.field.EncryptString(password, "users", "tt_password", id.String())
	if err != nil {
		return "", "", err
	}
	ct, err := s.pool.Exec(ctx, `
		UPDATE users SET tt_username_enc = $1, tt_password_enc = $2 WHERE id = $3`,
		userEnc, passEnc, id)
	if err != nil {
		return "", "", err
	}
	if ct.RowsAffected() == 0 {
		return "", "", ErrNotFound
	}
	return username, password, nil
}
