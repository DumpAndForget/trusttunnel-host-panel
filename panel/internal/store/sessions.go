package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateSession stores a session keyed by the HMAC of its cookie. Only the MAC
// is persisted — the cookie value never touches the database, so a dump cannot
// be replayed as a live session.
func (s *Store) CreateSession(ctx context.Context, userID uuid.UUID, tokenMAC []byte, expiresAt time.Time, ip string) error {
	id := uuid.New()
	ipEnc, err := encNullable(s.field, "sessions", "ip", id.String(), ip)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO sessions (id, user_id, token_mac, expires_at, ip_enc)
		VALUES ($1,$2,$3,$4,$5)`, id, userID, tokenMAC, expiresAt, ipEnc)
	return err
}

// SessionUser resolves a cookie MAC to its (non-revoked, unexpired) user.
// Expiry is enforced in the query so a stale row can never authenticate even if
// the sweeper has not yet deleted it.
func (s *Store) SessionUser(ctx context.Context, tokenMAC []byte) (*User, error) {
	var userID uuid.UUID
	err := s.pool.QueryRow(ctx, `
		SELECT s.user_id
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_mac = $1 AND s.expires_at > now() AND u.revoked = false`, tokenMAC).
		Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.loadUser(ctx, userID)
}

// DeleteSession removes one session by cookie MAC (logout). Idempotent.
func (s *Store) DeleteSession(ctx context.Context, tokenMAC []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_mac = $1`, tokenMAC)
	return err
}

// SweepExpiredSessions deletes expired rows and returns the count. Called
// periodically; expiry is already enforced at read time, so this is hygiene, not
// a security boundary.
func (s *Store) SweepExpiredSessions(ctx context.Context) (int64, error) {
	ct, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return ct.RowsAffected(), nil
}
