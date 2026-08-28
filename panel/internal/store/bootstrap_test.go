package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// HasActiveAdmin drives the empty-database bootstrap, so its three states matter:
// no admin, an admin present, and only a revoked admin (which must read as "no
// usable admin" so the panel re-bootstraps rather than lock everyone out).
func TestHasActiveAdmin(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	if has, err := s.HasActiveAdmin(ctx); err != nil || has {
		t.Fatalf("empty DB: has=%v err=%v, want false/nil", has, err)
	}

	// A non-admin user does not count.
	if _, err := s.CreateUser(ctx, NewUser{
		Role: RoleUser, Passphrase: "one two three four five six seven eight",
		TTUsername: "u1", TTPassword: "p1",
	}); err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasActiveAdmin(ctx); err != nil || has {
		t.Fatalf("user only: has=%v err=%v, want false/nil", has, err)
	}

	// An admin does.
	adminID, err := s.CreateUser(ctx, NewUser{
		Role: RoleAdmin, Passphrase: "alpha bravo charlie delta echo foxtrot golf",
		TTUsername: "a1", TTPassword: "p2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasActiveAdmin(ctx); err != nil || !has {
		t.Fatalf("with admin: has=%v err=%v, want true/nil", has, err)
	}

	// A revoked admin does not. Revoke itself refuses to reach this state (see
	// TestRevokeRefusesLastAdmin), so the row is revoked directly — the point here
	// is what HasActiveAdmin reports for a database that got there some other way.
	if _, err := s.pool.Exec(ctx, `UPDATE users SET revoked = true WHERE id = $1`, adminID); err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasActiveAdmin(ctx); err != nil || has {
		t.Fatalf("revoked admin only: has=%v err=%v, want false/nil", has, err)
	}
}

// Revoking the last admin that can still log in would lock the operator out of
// the panel — the bootstrap admin is usually that one admin — so Revoke refuses
// it. A second admin lifts the refusal, and the survivor then becomes protected.
func TestRevokeRefusesLastAdmin(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	first, err := s.ProvisionUser(ctx, RoleAdmin, "bootstrap admin")
	if err != nil {
		t.Fatal(err)
	}
	if last, err := s.IsLastActiveAdmin(ctx, first.UserID); err != nil || !last {
		t.Fatalf("IsLastActiveAdmin(only admin) = %v, %v; want true, nil", last, err)
	}
	if err := s.Revoke(ctx, first.UserID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("Revoke(only admin) = %v, want ErrLastAdmin", err)
	}
	if has, err := s.HasActiveAdmin(ctx); err != nil || !has {
		t.Fatalf("admin lost to a refused revoke: has=%v err=%v", has, err)
	}

	// A non-admin is never protected, however few of them there are.
	u, err := s.ProvisionUser(ctx, RoleUser, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if last, err := s.IsLastActiveAdmin(ctx, u.UserID); err != nil || last {
		t.Fatalf("IsLastActiveAdmin(user) = %v, %v; want false, nil", last, err)
	}
	if err := s.Revoke(ctx, u.UserID); err != nil {
		t.Fatalf("Revoke(user): %v", err)
	}

	// With a second admin present, the first is revocable — and the second then
	// inherits the protection.
	second, err := s.ProvisionUser(ctx, RoleAdmin, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ctx, first.UserID); err != nil {
		t.Fatalf("Revoke(one of two admins): %v", err)
	}
	if err := s.Revoke(ctx, second.UserID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("Revoke(remaining admin) = %v, want ErrLastAdmin", err)
	}

	// An already-revoked admin is not "the last active admin", so re-revoking it
	// stays idempotent rather than tripping the guard.
	if err := s.Revoke(ctx, first.UserID); err != nil {
		t.Fatalf("re-revoke of a revoked admin: %v", err)
	}
}

func TestAuditRoundTrip(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	const action, detail = "admin.bootstrap", "empty-database bootstrap: created admin"
	if err := s.Audit(ctx, nil, action, detail); err != nil {
		t.Fatalf("Audit: %v", err)
	}

	var id uuid.UUID
	var actor *uuid.UUID
	var gotAction string
	var detailEnc []byte
	if err := s.pool.QueryRow(ctx,
		`SELECT id, actor_id, action, detail_enc FROM audit_log`,
	).Scan(&id, &actor, &gotAction, &detailEnc); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if actor != nil {
		t.Errorf("actor_id = %v, want NULL for a system action", actor)
	}
	if gotAction != action {
		t.Errorf("action = %q, want %q", gotAction, action)
	}

	// detail is encrypted at rest and AAD-bound to its own row.
	got, err := s.field.DecryptString(detailEnc, "audit_log", "detail", id.String())
	if err != nil {
		t.Fatalf("decrypt detail: %v", err)
	}
	if got != detail {
		t.Errorf("detail = %q, want %q", got, detail)
	}
}

// An empty detail is stored as SQL NULL, not as an encryption of "".
func TestAuditEmptyDetailIsNull(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	if err := s.Audit(ctx, nil, "noop", ""); err != nil {
		t.Fatalf("Audit: %v", err)
	}
	var detailEnc []byte
	if err := s.pool.QueryRow(ctx, `SELECT detail_enc FROM audit_log`).Scan(&detailEnc); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if detailEnc != nil {
		t.Errorf("empty detail stored as %v, want NULL", detailEnc)
	}
}
