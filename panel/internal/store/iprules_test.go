package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestIPRulesCRUD(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	// Create canonicalises the host bits away and appends in order.
	if err := s.CreateIPRule(ctx, "10.0.0.5/24", "deny"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateIPRule(ctx, "192.168.1.0/24", "allow"); err != nil {
		t.Fatal(err)
	}

	rules, err := s.ListIPRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	if rules[0].CIDR != "10.0.0.0/24" {
		t.Errorf("CIDR not canonicalised: %q, want 10.0.0.0/24", rules[0].CIDR)
	}
	if rules[0].Position >= rules[1].Position {
		t.Error("rules not in ascending position order")
	}

	// Invalid input is rejected.
	if err := s.CreateIPRule(ctx, "not-a-cidr", "deny"); err == nil {
		t.Error("bad CIDR accepted")
	}
	if err := s.CreateIPRule(ctx, "10.0.0.0/24", "maybe"); err == nil {
		t.Error("bad action accepted")
	}

	// Move the second rule up → it becomes first.
	if err := s.MoveIPRule(ctx, rules[1].ID, true); err != nil {
		t.Fatal(err)
	}
	moved, _ := s.ListIPRules(ctx)
	if moved[0].ID != rules[1].ID {
		t.Error("move up did not reorder")
	}
	// Moving the top rule up again is a harmless no-op.
	if err := s.MoveIPRule(ctx, moved[0].ID, true); err != nil {
		t.Errorf("edge move errored: %v", err)
	}

	// Delete.
	if err := s.DeleteIPRule(ctx, moved[0].ID); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.ListIPRules(ctx); len(left) != 1 {
		t.Errorf("rules after delete = %d, want 1", len(left))
	}
	if err := s.DeleteIPRule(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete of a missing rule = %v, want ErrNotFound", err)
	}
}

func TestListAuditNewestFirst(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	if err := s.Audit(ctx, nil, "a.one", "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(ctx, nil, "a.two", "second"); err != nil {
		t.Fatal(err)
	}
	entries, err := s.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].At.Before(entries[1].At) {
		t.Error("audit entries not newest-first")
	}
	// Details decrypt correctly.
	got := map[string]string{entries[0].Action: entries[0].Detail, entries[1].Action: entries[1].Detail}
	if got["a.one"] != "first" || got["a.two"] != "second" {
		t.Errorf("audit details wrong: %v", got)
	}
}
