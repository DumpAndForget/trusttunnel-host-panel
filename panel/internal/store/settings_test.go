package store

import (
	"context"
	"testing"
)

func TestEndpointSettingsActiveAndPending(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	// Active write is visible immediately.
	if err := s.SetEndpointSettingActive(ctx, "allowed_sni", "a.com,b.com"); err != nil {
		t.Fatal(err)
	}
	active, err := s.LoadEndpointSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if active["allowed_sni"] != "a.com,b.com" {
		t.Errorf("active allowed_sni = %q", active["allowed_sni"])
	}

	// A staged (pending) value is invisible to the active load AND to the
	// reconciler's data load — the isolation the whole staging design rests on.
	if err := s.StageEndpointSetting(ctx, "ipv6_available", "false"); err != nil {
		t.Fatal(err)
	}
	active, _ = s.LoadEndpointSettings(ctx)
	if _, leaked := active["ipv6_available"]; leaked {
		t.Error("staged ipv6_available leaked into active settings")
	}
	data, err := s.LoadReconcileData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := data.Settings["ipv6_available"]; leaked {
		t.Error("staged setting leaked into reconcile data")
	}
	if data.Settings["allowed_sni"] != "a.com,b.com" {
		t.Errorf("reconcile data allowed_sni = %q", data.Settings["allowed_sni"])
	}

	pending, _ := s.LoadPendingEndpointSettings(ctx)
	if pending["ipv6_available"] != "false" {
		t.Errorf("pending ipv6_available = %q", pending["ipv6_available"])
	}

	// Promote makes it active and clears the pending set.
	if err := s.PromotePendingEndpointSettings(ctx); err != nil {
		t.Fatal(err)
	}
	active, _ = s.LoadEndpointSettings(ctx)
	if active["ipv6_available"] != "false" {
		t.Errorf("after promote, active ipv6_available = %q, want false", active["ipv6_available"])
	}
	pending, _ = s.LoadPendingEndpointSettings(ctx)
	if len(pending) != 0 {
		t.Errorf("pending not cleared after promote: %v", pending)
	}
}

func TestEndpointSettingsDiscardAndClear(t *testing.T) {
	s := testStore(t, nil)
	ctx := context.Background()

	if err := s.StageEndpointSetting(ctx, "enable_quic", "false"); err != nil {
		t.Fatal(err)
	}
	if err := s.StageEndpointSetting(ctx, "ping_enable", "true"); err != nil {
		t.Fatal(err)
	}
	// Clear one.
	if err := s.ClearEndpointSettingPending(ctx, "enable_quic"); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.LoadPendingEndpointSettings(ctx)
	if _, ok := pending["enable_quic"]; ok {
		t.Error("enable_quic pending not cleared")
	}
	if pending["ping_enable"] != "true" {
		t.Error("ping_enable pending should remain")
	}
	// Discard the rest.
	if err := s.DiscardPendingEndpointSettings(ctx); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.LoadPendingEndpointSettings(ctx)
	if len(pending) != 0 {
		t.Errorf("discard left pending: %v", pending)
	}
	// Nothing was promoted to active.
	active, _ := s.LoadEndpointSettings(ctx)
	if len(active) != 0 {
		t.Errorf("discard changed active settings: %v", active)
	}
}
