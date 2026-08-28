package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"tt-panel/internal/crypto"
)

// Role values.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// ErrNotFound is returned when a lookup matches no row.
var ErrNotFound = errors.New("not found")

// ErrLastAdmin is returned by Revoke when the target is the only admin that can
// still log in. Revoking it would lock the operator out of their own panel until
// the next restart re-bootstrapped a new one — recoverable only from the service
// log or the break-glass CLI, i.e. not from the panel that just locked them out.
var ErrLastAdmin = errors.New("cannot revoke the last active admin")

// User is a decrypted row. Secret fields are plaintext in memory only for as
// long as a request needs them.
type User struct {
	ID            uuid.UUID
	Role          string
	Label         string
	TTUsername    string
	TTPassword    string
	RandomPrefix  string
	Revoked       bool
	CreatedAt     time.Time
	LastSeenAt    *time.Time
	PhraseVersion int
}

// NewUser is the data needed to create a user. The passphrase is consumed here
// (hashed and indexed) and never stored.
type NewUser struct {
	Role         string
	Passphrase   string
	Label        string
	TTUsername   string
	TTPassword   string
	RandomPrefix string
}

// CreateUser inserts a user, computing the blind index and Argon2id verifier
// from the passphrase. The passphrase itself is discarded.
func (s *Store) CreateUser(ctx context.Context, nu NewUser) (uuid.UUID, error) {
	if nu.Role != RoleAdmin && nu.Role != RoleUser {
		return uuid.Nil, fmt.Errorf("invalid role %q", nu.Role)
	}
	id := uuid.New()
	rowID := id.String()

	bi := s.keys.BlindIndex(nu.Passphrase)
	verifier, err := crypto.HashPassphrase(nu.Passphrase, crypto.DefaultArgon2)
	if err != nil {
		return uuid.Nil, err
	}

	// Encrypt each field bound to its own coordinates.
	enc := func(col, val string) ([]byte, error) {
		return s.field.EncryptString(val, "users", col, rowID)
	}
	verifierEnc, err := enc("verifier", verifier)
	if err != nil {
		return uuid.Nil, err
	}
	labelEnc, err := encNullable(s.field, "users", "label", rowID, nu.Label)
	if err != nil {
		return uuid.Nil, err
	}
	userEnc, err := enc("tt_username", nu.TTUsername)
	if err != nil {
		return uuid.Nil, err
	}
	passEnc, err := enc("tt_password", nu.TTPassword)
	if err != nil {
		return uuid.Nil, err
	}
	prefixEnc, err := encNullable(s.field, "users", "random_prefix", rowID, nu.RandomPrefix)
	if err != nil {
		return uuid.Nil, err
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO users (id, role, lookup_bi, verifier_enc, label_enc,
		                   tt_username_enc, tt_password_enc, random_prefix_enc)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, nu.Role, bi, verifierEnc, labelEnc, userEnc, passEnc, prefixEnc)
	if err != nil {
		if isUniqueViolation(err) {
			// The unique blind index tripped: this exact passphrase already
			// exists. Astronomically unlikely for generated phrases, but a real
			// constraint rather than a silent overwrite.
			return uuid.Nil, fmt.Errorf("passphrase collision (regenerate): %w", err)
		}
		return uuid.Nil, fmt.Errorf("insert user: %w", err)
	}
	return id, nil
}

// HasActiveAdmin reports whether at least one usable admin exists. The
// empty-database bootstrap keys off this: a deployment with no working admin
// would be permanently locked out of its own panel.
//
// Revoked admins do not count. Revoke refuses to remove the last one, so this
// should only ever be false on a fresh database; the re-bootstrap on start
// remains as the backstop for a database that lost its admins some other way.
func (s *Store) HasActiveAdmin(ctx context.Context) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM users WHERE role = 'admin' AND revoked = false)`).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check for admin: %w", err)
	}
	return exists, nil
}

// IsLastActiveAdmin reports whether revoking id would leave no admin able to log
// in. The admin UI calls it to hide the revoke control with an explanation;
// Revoke enforces the rule for real, so a forged POST cannot get past it.
func (s *Store) IsLastActiveAdmin(ctx context.Context, id uuid.UUID) (bool, error) {
	var last bool
	err := s.pool.QueryRow(ctx, `
		SELECT u.role = 'admin' AND u.revoked = false
		       AND NOT EXISTS (SELECT 1 FROM users
		                       WHERE role = 'admin' AND revoked = false AND id <> u.id)
		FROM users u WHERE u.id = $1`, id).Scan(&last)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("last-admin check: %w", err)
	}
	return last, nil
}

// AuthResult carries the outcome of a passphrase lookup.
type AuthResult struct {
	User    *User
	Matched bool
}

// Authenticate resolves a passphrase to a user.
//
// Step 1 is an O(1) blind-index lookup — the whole reason the design avoids
// hashing every row. Step 2 verifies Argon2id on the single candidate. The
// caller is responsible for the constant-time floor around this call and for the
// dummy verify on a miss; this function does the minimum work each path needs
// and returns Matched=false rather than an error for "no such user", so the
// caller cannot accidentally branch on error text.
func (s *Store) Authenticate(ctx context.Context, passphrase string) (AuthResult, error) {
	bi := s.keys.BlindIndex(passphrase)

	var (
		id          uuid.UUID
		role        string
		verifierEnc []byte
		revoked     bool
	)
	err := s.pool.QueryRow(ctx, `
		SELECT id, role, verifier_enc, revoked FROM users WHERE lookup_bi = $1`, bi).
		Scan(&id, &role, &verifierEnc, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthResult{Matched: false}, nil
	}
	if err != nil {
		return AuthResult{}, fmt.Errorf("lookup: %w", err)
	}

	verifier, err := s.field.DecryptString(verifierEnc, "users", "verifier", id.String())
	if err != nil {
		return AuthResult{}, err
	}
	ok, rehash, err := crypto.VerifyPassphrase(passphrase, verifier)
	if err != nil {
		return AuthResult{}, err
	}
	if !ok {
		// A matching blind index but a failing verifier should be impossible
		// unless K_idx leaked and someone forged an index; treat as no match.
		return AuthResult{Matched: false}, nil
	}
	// A revoked user authenticates as "no match": the cover page must not behave
	// differently for a revoked user than for a nonexistent one.
	if revoked {
		return AuthResult{Matched: false}, nil
	}

	if rehash {
		s.rehash(ctx, id, passphrase)
	}

	u, err := s.loadUser(ctx, id)
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{User: u, Matched: true}, nil
}

// rehash upgrades a verifier whose cost is below current policy. Best-effort: a
// failure here must not fail the login that triggered it.
func (s *Store) rehash(ctx context.Context, id uuid.UUID, passphrase string) {
	verifier, err := crypto.HashPassphrase(passphrase, crypto.DefaultArgon2)
	if err != nil {
		return
	}
	enc, err := s.field.EncryptString(verifier, "users", "verifier", id.String())
	if err != nil {
		return
	}
	_, _ = s.pool.Exec(ctx, `UPDATE users SET verifier_enc = $1 WHERE id = $2`, enc, id)
}

func (s *Store) loadUser(ctx context.Context, id uuid.UUID) (*User, error) {
	var (
		u                  User
		labelEnc, userEnc  []byte
		passEnc, prefixEnc []byte
		lastSeen           *time.Time
	)
	err := s.pool.QueryRow(ctx, `
		SELECT id, role, label_enc, tt_username_enc, tt_password_enc,
		       random_prefix_enc, revoked, created_at, last_seen_at, phrase_version
		FROM users WHERE id = $1`, id).
		Scan(&u.ID, &u.Role, &labelEnc, &userEnc, &passEnc, &prefixEnc,
			&u.Revoked, &u.CreatedAt, &lastSeen, &u.PhraseVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.LastSeenAt = lastSeen

	dec := func(col string, blob []byte) (string, error) {
		return s.field.DecryptString(blob, "users", col, id.String())
	}
	if u.Label, err = dec("label", labelEnc); err != nil {
		return nil, err
	}
	if u.TTUsername, err = dec("tt_username", userEnc); err != nil {
		return nil, err
	}
	if u.TTPassword, err = dec("tt_password", passEnc); err != nil {
		return nil, err
	}
	if u.RandomPrefix, err = dec("random_prefix", prefixEnc); err != nil {
		return nil, err
	}
	return &u, nil
}

// GetUser loads one user by id.
func (s *Store) GetUser(ctx context.Context, id uuid.UUID) (*User, error) {
	return s.loadUser(ctx, id)
}

// ListUsers returns all users, newest first. Decrypts each row's content.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]*User, 0, len(ids))
	for _, id := range ids {
		u, err := s.loadUser(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// Revoke marks a user revoked and drops their sessions. Idempotent.
//
// It refuses to revoke the last active admin (ErrLastAdmin). The bootstrap admin
// is usually that one admin, and revoking it from the panel would sign the
// operator out of the panel they were using, with no way back in short of reading
// a restart banner off the service log.
func (s *Store) Revoke(ctx context.Context, id uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// The check runs inside the transaction and takes row locks, so two admins
	// revoking each other concurrently cannot each see the other as the survivor
	// and leave the panel with none: the second transaction re-reads the first's
	// committed row and finds no other active admin.
	var (
		role    string
		revoked bool
	)
	err = tx.QueryRow(ctx, `SELECT role, revoked FROM users WHERE id = $1 FOR UPDATE`, id).
		Scan(&role, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if role == RoleAdmin && !revoked {
		var others int
		err := tx.QueryRow(ctx, `
			SELECT count(*) FROM (
				SELECT 1 FROM users
				WHERE role = 'admin' AND revoked = false AND id <> $1
				FOR UPDATE
			) t`, id).Scan(&others)
		if err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}

	ct, err := tx.Exec(ctx, `UPDATE users SET revoked = true WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// TouchLastSeen records a successful authentication time. Best-effort.
func (s *Store) TouchLastSeen(ctx context.Context, id uuid.UUID) {
	_, _ = s.pool.Exec(ctx, `UPDATE users SET last_seen_at = now() WHERE id = $1`, id)
}

// DummyVerify runs the same Argon2id cost as a real verification, for the login
// miss path. Exposed so the auth handler can keep the hit and miss paths
// indistinguishable in time.
func (s *Store) DummyVerify(passphrase string) { s.keys.DummyVerify(passphrase) }

func encNullable(f *crypto.Field, table, col, rowID, val string) ([]byte, error) {
	if val == "" {
		return nil, nil // store NULL for an absent optional value
	}
	return f.EncryptString(val, table, col, rowID)
}
