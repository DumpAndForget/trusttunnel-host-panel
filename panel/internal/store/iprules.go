package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IPRule is one decrypted allow/deny rule. Rules are evaluated in position order;
// the first match wins, and no match permits the connection.
type IPRule struct {
	ID       uuid.UUID
	CIDR     string
	Action   string // "allow" | "deny"
	Position int
}

// ListIPRules returns the rules in evaluation order.
func (s *Store) ListIPRules(ctx context.Context) ([]IPRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, cidr_enc, action, position FROM ip_rules ORDER BY position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IPRule
	for rows.Next() {
		var r IPRule
		var cidrEnc []byte
		if err := rows.Scan(&r.ID, &cidrEnc, &r.Action, &r.Position); err != nil {
			return nil, err
		}
		cidr, err := s.field.DecryptString(cidrEnc, "ip_rules", "cidr", r.ID.String())
		if err != nil {
			return nil, err
		}
		r.CIDR = cidr
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateIPRule appends a rule at the end of the order. The CIDR is validated and
// canonicalised (so "10.0.0.5/24" is stored as "10.0.0.0/24") to keep the config
// unambiguous, and the action must be allow or deny.
func (s *Store) CreateIPRule(ctx context.Context, cidr, action string) error {
	if action != "allow" && action != "deny" {
		return fmt.Errorf("invalid action %q", action)
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	canonical := prefix.Masked().String()

	id := uuid.New()
	cidrEnc, err := s.field.EncryptString(canonical, "ip_rules", "cidr", id.String())
	if err != nil {
		return err
	}
	// COALESCE(MAX+1) in the same statement keeps position assignment atomic.
	_, err = s.pool.Exec(ctx, `
		INSERT INTO ip_rules (id, cidr_enc, action, position)
		SELECT $1, $2, $3, COALESCE(MAX(position), -1) + 1 FROM ip_rules`,
		id, cidrEnc, action)
	return err
}

// DeleteIPRule removes a rule. Gaps in the position sequence are harmless — order
// is by position, not by contiguity.
func (s *Store) DeleteIPRule(ctx context.Context, id uuid.UUID) error {
	ct, err := s.pool.Exec(ctx, `DELETE FROM ip_rules WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MoveIPRule swaps a rule with its neighbour in the given direction, changing the
// evaluation order. At the edge it is a no-op. The swap goes through a temporary
// out-of-range position because the position column is UNIQUE — setting one row
// directly to the other's live value would violate it.
func (s *Store) MoveIPRule(ctx context.Context, id uuid.UUID, up bool) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var pos int
	if err := tx.QueryRow(ctx, `SELECT position FROM ip_rules WHERE id = $1`, id).Scan(&pos); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	neighbour := `SELECT id, position FROM ip_rules WHERE position > $1 ORDER BY position ASC LIMIT 1`
	if up {
		neighbour = `SELECT id, position FROM ip_rules WHERE position < $1 ORDER BY position DESC LIMIT 1`
	}
	var nID uuid.UUID
	var nPos int
	if err := tx.QueryRow(ctx, neighbour, pos).Scan(&nID, &nPos); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // already at the edge
		}
		return err
	}

	// -1 is a safe temporary: real positions are >= 0.
	if _, err := tx.Exec(ctx, `UPDATE ip_rules SET position = -1 WHERE id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ip_rules SET position = $1 WHERE id = $2`, pos, nID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE ip_rules SET position = $1 WHERE id = $2`, nPos, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
