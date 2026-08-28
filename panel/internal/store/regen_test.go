package store

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestRegeneratePassphrase(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	p, err := s.ProvisionUser(ctx, RoleUser, "Eve")
	if err != nil {
		t.Fatal(err)
	}
	// Give the user a live session; regen must drop it.
	mac := bytes.Repeat([]byte("m"), 32)
	if err := s.CreateSession(ctx, p.UserID, mac, time.Now().Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}

	newPhrase, err := s.RegeneratePassphrase(ctx, p.UserID)
	if err != nil {
		t.Fatalf("RegeneratePassphrase: %v", err)
	}
	if newPhrase == p.Passphrase {
		t.Fatal("regenerated passphrase equals the old one")
	}

	// Old passphrase no longer authenticates; new one does.
	if res, _ := s.Authenticate(ctx, p.Passphrase); res.Matched {
		t.Error("old passphrase still authenticates after regen")
	}
	res, err := s.Authenticate(ctx, newPhrase)
	if err != nil || !res.Matched || res.User.ID != p.UserID {
		t.Fatalf("new passphrase did not authenticate: matched=%v err=%v", res.Matched, err)
	}

	// Session dropped, phrase_version bumped.
	if _, err := s.SessionUser(ctx, mac); !errors.Is(err, ErrNotFound) {
		t.Error("session survived a passphrase regen")
	}
	if u, _ := s.GetUser(ctx, p.UserID); u.PhraseVersion != 2 {
		t.Errorf("phrase_version = %d, want 2", u.PhraseVersion)
	}
}

func TestRegenerateTunnelCredentials(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	p, err := s.ProvisionUser(ctx, RoleUser, "Frank")
	if err != nil {
		t.Fatal(err)
	}
	newU, newP, err := s.RegenerateTunnelCredentials(ctx, p.UserID)
	if err != nil {
		t.Fatalf("RegenerateTunnelCredentials: %v", err)
	}
	if newU == p.TTUsername || newP == p.TTPassword {
		t.Error("regenerated credentials equal the old ones")
	}
	u, err := s.GetUser(ctx, p.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if u.TTUsername != newU || u.TTPassword != newP {
		t.Error("stored credentials do not match the regenerated ones")
	}
}
