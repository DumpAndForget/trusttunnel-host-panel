package store

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"tt-panel/internal/crypto"
)

// These tests need a real Postgres — the schema, constraints, and the goose
// migration are exactly what needs proving against the real thing, and a mock
// proves none of it. Set TEST_DATABASE_URL to run them; skipped otherwise so
// `go test ./...` stays green without a database.
func testStore(t *testing.T, salt []byte) *Store {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run store tests")
	}
	if salt == nil {
		salt = bytes.Repeat([]byte("k"), 48)
	}
	keys, err := crypto.DeriveKeys(salt)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Self-heal: a previous run (or a manual `migrate`) may have left a
	// key_check row under a different salt, which would make Open refuse. Clear
	// it before opening. Ignore errors — on a truly fresh DB the table does not
	// exist yet, and Open will create it.
	if pool, perr := pgxpool.New(ctx, dsn); perr == nil {
		_, _ = pool.Exec(ctx, `TRUNCATE key_check`)
		pool.Close()
	}

	s, err := Open(ctx, dsn, keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Clean slate for the NEXT test — including key_check, so a following
		// test may open with a different salt. (The mid-test truncate below must
		// NOT clear key_check: TestSaltMismatchRefused relies on the value this
		// Open just recorded surviving into its second Open.)
		_, _ = s.pool.Exec(ctx, `TRUNCATE users, sessions, ip_rules, settings, audit_log, key_check CASCADE`)
		s.Close()
	})
	// Start this test's data from empty, but keep key_check (recorded by Open).
	_, _ = s.pool.Exec(ctx, `TRUNCATE users, sessions, ip_rules, settings, audit_log CASCADE`)
	return s
}

func TestMigrateIdempotent(t *testing.T) {
	s := testStore(t, nil)
	// Opening again must not fail — goose tracks applied versions.
	keys, _ := crypto.DeriveKeys(bytes.Repeat([]byte("k"), 48))
	s2, err := Open(context.Background(), os.Getenv("TEST_DATABASE_URL"), keys)
	if err != nil {
		t.Fatalf("second Open (re-migrate) failed: %v", err)
	}
	s2.Close()
	_ = s
}

// The key-check guard: a different salt against an initialised database must
// be refused, not silently accepted.
func TestSaltMismatchRefused(t *testing.T) {
	s := testStore(t, bytes.Repeat([]byte("a"), 48))
	// First open recorded the key-check for salt "a". Opening with salt "b" must
	// fail rather than write unreadable ciphertext.
	otherKeys, _ := crypto.DeriveKeys(bytes.Repeat([]byte("b"), 48))
	_, err := Open(context.Background(), os.Getenv("TEST_DATABASE_URL"), otherKeys)
	if err == nil {
		t.Fatal("opening with the wrong salt should be refused")
	}
	_ = s
}

func TestCreateAndAuthenticate(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	id, err := s.CreateUser(ctx, NewUser{
		Role: RoleUser, Passphrase: "correct horse battery staple",
		Label: "Alice", TTUsername: "alice_tt", TTPassword: "s3cr3t-pw",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Correct passphrase resolves to the user.
	res, err := s.Authenticate(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Matched || res.User.ID != id {
		t.Fatalf("authentication failed for correct passphrase: %+v", res)
	}
	if res.User.TTUsername != "alice_tt" || res.User.TTPassword != "s3cr3t-pw" {
		t.Errorf("decrypted fields wrong: %+v", res.User)
	}

	// Normalized variant still authenticates.
	res, _ = s.Authenticate(ctx, "  CORRECT   horse Battery STAPLE ")
	if !res.Matched {
		t.Error("normalized passphrase should authenticate")
	}

	// Wrong passphrase does not.
	res, _ = s.Authenticate(ctx, "wrong passphrase entirely here")
	if res.Matched {
		t.Error("wrong passphrase should not authenticate")
	}
}

func TestNothingStoredInPlaintext(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	const secret = "UNIQUE-PLAINTEXT-MARKER-42"
	_, err := s.CreateUser(ctx, NewUser{
		Role: RoleUser, Passphrase: "phrase for plaintext test here",
		Label: secret, TTUsername: secret, TTPassword: secret, RandomPrefix: secret,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Scan the raw bytes of every _enc column: the marker must appear nowhere.
	rows, err := s.pool.Query(ctx, `
		SELECT label_enc, tt_username_enc, tt_password_enc, random_prefix_enc, verifier_enc
		FROM users`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range vals {
			if b, ok := v.([]byte); ok && bytes.Contains(b, []byte(secret)) {
				t.Errorf("column %d stored plaintext marker", i)
			}
		}
	}
}

func TestRevokeDropsSessionsAndAuth(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	id, _ := s.CreateUser(ctx, NewUser{
		Role: RoleUser, Passphrase: "revoke me please right now",
		TTUsername: "u", TTPassword: "p",
	})
	if err := s.CreateSession(ctx, id, []byte("cookie-mac-1"), time.Now().Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}

	if err := s.Revoke(ctx, id); err != nil {
		t.Fatal(err)
	}

	// A revoked user authenticates as "no match" — indistinguishable from a
	// nonexistent one.
	res, _ := s.Authenticate(ctx, "revoke me please right now")
	if res.Matched {
		t.Error("revoked user should not authenticate")
	}
	// Their session is gone.
	if _, err := s.SessionUser(ctx, []byte("cookie-mac-1")); err == nil {
		t.Error("revoke should have dropped the session")
	}
}

func TestDuplicatePassphraseRejected(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()
	nu := NewUser{Role: RoleUser, Passphrase: "the very same phrase twice", TTUsername: "u", TTPassword: "p"}
	if _, err := s.CreateUser(ctx, nu); err != nil {
		t.Fatal(err)
	}
	nu.TTUsername = "u2"
	if _, err := s.CreateUser(ctx, nu); err == nil {
		t.Error("a duplicate passphrase must be rejected by the unique blind index")
	}
}

func TestListUsersNewestFirst(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()
	for _, p := range []string{"first phrase here now ok", "second phrase here now ok", "third phrase here now ok"} {
		if _, err := s.CreateUser(ctx, NewUser{Role: RoleUser, Passphrase: p, TTUsername: "u", TTPassword: "p"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 {
		t.Fatalf("want 3 users, got %d", len(users))
	}
	for i := 1; i < len(users); i++ {
		if users[i-1].CreatedAt.Before(users[i].CreatedAt) {
			t.Error("ListUsers not ordered newest-first")
		}
	}
}
