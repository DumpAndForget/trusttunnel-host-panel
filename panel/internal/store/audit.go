package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Audit appends one entry to the audit log. detail is encrypted at
// rest like any other content, so it may name rows and actions freely — but it
// MUST NOT carry a secret: no passphrases, no tunnel passwords, nothing that
// would turn the audit trail into a second copy of the credential store.
//
// actor is the acting user's id, or nil for a system action with no logged-in
// operator, such as the empty-database bootstrap.
func (s *Store) Audit(ctx context.Context, actor *uuid.UUID, action, detail string) error {
	id := uuid.New()
	detailEnc, err := encNullable(s.field, "audit_log", "detail", id.String(), detail)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO audit_log (id, actor_id, action, detail_enc)
		VALUES ($1, $2, $3, $4)`,
		id, actor, action, detailEnc)
	if err != nil {
		return fmt.Errorf("audit %q: %w", action, err)
	}
	return nil
}

// AuditEntry is one decrypted audit row for the admin view.
type AuditEntry struct {
	At     time.Time
	Actor  *uuid.UUID
	Action string
	Detail string
}

// ListAudit returns the most recent audit entries, newest first, decrypting each
// detail. limit caps the result; a non-positive limit defaults to 200.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, at, actor_id, action, detail_enc
		FROM audit_log ORDER BY at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditEntry
	for rows.Next() {
		var id uuid.UUID
		var e AuditEntry
		var detailEnc []byte
		if err := rows.Scan(&id, &e.At, &e.Actor, &e.Action, &detailEnc); err != nil {
			return nil, err
		}
		if detailEnc != nil {
			if e.Detail, err = s.field.DecryptString(detailEnc, "audit_log", "detail", id.String()); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
