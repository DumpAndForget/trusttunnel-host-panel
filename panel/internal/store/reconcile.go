package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ReconcileData is the decrypted state the reconciler renders into TOML. It is
// read in a single transaction so the four files always reflect one consistent
// snapshot of the database.
type ReconcileData struct {
	Clients  []ReconcileClient
	IPRules  []ReconcileRule
	Settings map[string]string // active endpoint settings, name→value
}

type ReconcileClient struct {
	Username string
	Password string
}

type ReconcileRule struct {
	CIDR               string
	ClientRandomPrefix string
	Action             string
	Position           int
}

// LoadReconcileData returns all active (non-revoked) users' tunnel credentials
// and all IP rules, decrypted, in a deterministic order. A revoked user is
// omitted so a restart removes them from credentials.toml.
func (s *Store) LoadReconcileData(ctx context.Context) (*ReconcileData, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	// --- active clients ---
	rows, err := tx.Query(ctx, `
		SELECT id, tt_username_enc, tt_password_enc
		FROM users WHERE revoked = false ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var data ReconcileData
	for rows.Next() {
		var id uuid.UUID
		var userEnc, passEnc []byte
		if err := rows.Scan(&id, &userEnc, &passEnc); err != nil {
			rows.Close()
			return nil, err
		}
		u, err := s.field.DecryptString(userEnc, "users", "tt_username", id.String())
		if err != nil {
			rows.Close()
			return nil, err
		}
		p, err := s.field.DecryptString(passEnc, "users", "tt_password", id.String())
		if err != nil {
			rows.Close()
			return nil, err
		}
		data.Clients = append(data.Clients, ReconcileClient{Username: u, Password: p})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// --- ip rules, in evaluation order ---
	rrows, err := tx.Query(ctx, `
		SELECT id, cidr_enc, action, position FROM ip_rules ORDER BY position`)
	if err != nil {
		return nil, err
	}
	for rrows.Next() {
		var id uuid.UUID
		var cidrEnc []byte
		var action string
		var pos int
		if err := rrows.Scan(&id, &cidrEnc, &action, &pos); err != nil {
			rrows.Close()
			return nil, err
		}
		cidr, err := s.field.DecryptString(cidrEnc, "ip_rules", "cidr", id.String())
		if err != nil {
			rrows.Close()
			return nil, err
		}
		data.IPRules = append(data.IPRules, ReconcileRule{CIDR: cidr, Action: action, Position: pos})
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return nil, err
	}

	// --- active endpoint settings ---
	// Same transaction, so the four files reflect one consistent snapshot. Only
	// active values (not ".pending" staged ones) are read.
	srows, err := tx.Query(ctx, `SELECT key, value_enc FROM settings WHERE key LIKE $1`, settingPrefix+"%")
	if err != nil {
		return nil, err
	}
	data.Settings = map[string]string{}
	for srows.Next() {
		var key string
		var enc []byte
		if err := srows.Scan(&key, &enc); err != nil {
			srows.Close()
			return nil, err
		}
		name := strings.TrimPrefix(key, settingPrefix)
		if strings.HasSuffix(name, pendingSuffix) {
			continue // staged value, invisible to the reconciler
		}
		val, err := s.field.DecryptString(enc, "settings", "value", key)
		if err != nil {
			srows.Close()
			return nil, err
		}
		data.Settings[name] = val
	}
	srows.Close()
	if err := srows.Err(); err != nil {
		return nil, err
	}

	return &data, tx.Commit(ctx)
}

// ConfigState is the reconciler's persisted bookkeeping.
type ConfigState struct {
	Generation       int64
	AppliedHostsHash []byte
	AppliedCoreHash  []byte
	AppliedAt        *time.Time
}

// BumpGeneration increments the config generation, signalling the reconciler
// that state changed. Called by every mutation (add/revoke/rule change).
func (s *Store) BumpGeneration(ctx context.Context) (int64, error) {
	var gen int64
	err := s.pool.QueryRow(ctx,
		`UPDATE config_state SET generation = generation + 1 WHERE id = 1 RETURNING generation`).
		Scan(&gen)
	return gen, err
}

// GetConfigState reads the current generation and applied hashes.
func (s *Store) GetConfigState(ctx context.Context) (ConfigState, error) {
	var cs ConfigState
	err := s.pool.QueryRow(ctx, `
		SELECT generation, applied_hosts_hash, applied_core_hash, applied_at
		FROM config_state WHERE id = 1`).
		Scan(&cs.Generation, &cs.AppliedHostsHash, &cs.AppliedCoreHash, &cs.AppliedAt)
	return cs, err
}

// MarkApplied records the hashes actually written to disk and applied.
func (s *Store) MarkApplied(ctx context.Context, hostsHash, coreHash []byte) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE config_state
		SET applied_hosts_hash = $1, applied_core_hash = $2, applied_at = now()
		WHERE id = 1`, hostsHash, coreHash)
	return err
}
