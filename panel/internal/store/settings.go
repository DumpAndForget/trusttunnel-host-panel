package store

import (
	"context"
	"fmt"
	"strings"
)

// Endpoint settings live in the `settings` table. The active value
// of a setting is stored under key "endpoint.<name>"; a staged (pending) value
// for a critical setting is stored under "endpoint.<name>.pending". The reconciler
// only ever reads active values, so a pending change is invisible to it until the
// admin applies it. value_enc is AAD-bound to the key like every other column.

const (
	settingPrefix = "endpoint."
	pendingSuffix = ".pending"
)

func (s *Store) putSetting(ctx context.Context, key, value string) error {
	enc, err := s.field.EncryptString(value, "settings", "value", key)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO settings (key, value_enc) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value_enc = EXCLUDED.value_enc`, key, enc)
	return err
}

// LoadEndpointSettings returns the active endpoint settings as name→value. Read
// inside the reconciler's load transaction so config renders from one snapshot.
func (s *Store) LoadEndpointSettings(ctx context.Context) (map[string]string, error) {
	return s.loadEndpointSettings(ctx, false)
}

// LoadPendingEndpointSettings returns the staged (not-yet-applied) settings.
func (s *Store) LoadPendingEndpointSettings(ctx context.Context) (map[string]string, error) {
	return s.loadEndpointSettings(ctx, true)
}

func (s *Store) loadEndpointSettings(ctx context.Context, wantPending bool) (map[string]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT key, value_enc FROM settings WHERE key LIKE $1`, settingPrefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]string{}
	for rows.Next() {
		var key string
		var enc []byte
		if err := rows.Scan(&key, &enc); err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(key, settingPrefix)
		isPending := strings.HasSuffix(name, pendingSuffix)
		if isPending != wantPending {
			continue
		}
		val, err := s.field.DecryptString(enc, "settings", "value", key)
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(name, pendingSuffix)] = val
	}
	return out, rows.Err()
}

// SetEndpointSettingActive writes an active value (applies on the next reconcile).
// Used for non-critical settings, which need no staging.
func (s *Store) SetEndpointSettingActive(ctx context.Context, name, value string) error {
	return s.putSetting(ctx, settingPrefix+name, value)
}

// StageEndpointSetting writes a pending value for a critical setting, leaving the
// active value (and the running endpoint) untouched.
func (s *Store) StageEndpointSetting(ctx context.Context, name, value string) error {
	return s.putSetting(ctx, settingPrefix+name+pendingSuffix, value)
}

// ClearEndpointSettingPending drops the staged value for one setting (used when
// an admin reverts a field back to its active value before applying).
func (s *Store) ClearEndpointSettingPending(ctx context.Context, name string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM settings WHERE key = $1`,
		settingPrefix+name+pendingSuffix)
	return err
}

// PromotePendingEndpointSettings makes every staged value active and clears the
// pending set, in one transaction. Values are re-encrypted under the active key
// (the AAD binds to the key, so the ciphertext cannot simply be moved). The
// caller reconciles afterwards to apply them.
func (s *Store) PromotePendingEndpointSettings(ctx context.Context) error {
	pending, err := s.LoadPendingEndpointSettings(ctx)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	for name, value := range pending {
		activeKey := settingPrefix + name
		enc, err := s.field.EncryptString(value, "settings", "value", activeKey)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO settings (key, value_enc) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value_enc = EXCLUDED.value_enc`, activeKey, enc); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM settings WHERE key = $1`,
			activeKey+pendingSuffix); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// DiscardPendingEndpointSettings drops every staged value, leaving the active
// configuration untouched.
func (s *Store) DiscardPendingEndpointSettings(ctx context.Context) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM settings WHERE key LIKE $1`, settingPrefix+"%"+pendingSuffix)
	if err != nil {
		return fmt.Errorf("discard pending settings: %w", err)
	}
	return nil
}
