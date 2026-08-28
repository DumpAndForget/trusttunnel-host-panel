package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"tt-panel/internal/store"
)

// settingsForm builds a POST body that submits every setting at its current
// effective value, then applies the given overrides — so only the overridden
// fields count as changes.
func settingsForm(overrides map[string]string) url.Values {
	// Defaults with an empty cfg: bools resolve false, paths/enums to compiled.
	base := map[string]string{
		"allowed_sni": "", "deeplink_protocol": "auto",
		"enable_quic": "false", "speedtest_enable": "false",
		"speedtest_path": "/letsgo", "ping_enable": "false", "ping_path": "/ping",
		"ipv6_available": "true", "allow_private_network_connections": "false",
		"auth_failure_status_code": "407", "tls_handshake_timeout_secs": "10",
		"client_listener_timeout_secs": "600", "connection_establishment_timeout_secs": "30",
		"tcp_connections_timeout_secs": "604800", "udp_connections_timeout_secs": "300",
	}
	v := url.Values{}
	for k, val := range base {
		v.Set(k, val)
	}
	for k, val := range overrides {
		v.Set(k, val)
	}
	return v
}

func TestSettingsPageRenders(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)
	body := do(s, http.MethodGet, "/admin/settings", nil, c).Body.String()
	if !strings.Contains(body, "Endpoint settings") {
		t.Error("settings page did not render")
	}
	for _, want := range []string{"allowed_sni", "auth_failure_status_code", "allow_private_network_connections"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing field %q", want)
		}
	}
	// The security-sensitive setting shows its warning.
	if !strings.Contains(strings.ToLower(body), "security-sensitive") {
		t.Error("allow_private_network warning not shown")
	}
}

// A non-critical change (allowed_sni) is written active and applied via SIGHUP
// (Trigger), never staged.
func TestSettingsNonCriticalAppliesLive(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/settings",
		settingsFormWithCSRF(s, c, map[string]string{"allowed_sni": "x.example,y.example"}), c)
	if rec.Code != http.StatusFound {
		t.Fatalf("save = %d, want 302", rec.Code)
	}
	if fs.settingsActive["allowed_sni"] != "x.example,y.example" {
		t.Errorf("allowed_sni not active: %v", fs.settingsActive)
	}
	if len(fs.settingsPending) != 0 {
		t.Error("allowed_sni should not be staged")
	}
	if recOf(s).triggers != 1 {
		t.Errorf("SIGHUP trigger = %d, want 1", recOf(s).triggers)
	}
	if recOf(s).reconcileNows != 0 {
		t.Error("a live setting should not force an immediate restart")
	}
}

// A critical change is staged (pending), not applied — no reconcile of any kind.
func TestSettingsCriticalStages(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/settings",
		settingsFormWithCSRF(s, c, map[string]string{"auth_failure_status_code": "405"}), c)
	if rec.Code != http.StatusFound {
		t.Fatalf("save = %d, want 302", rec.Code)
	}
	if fs.settingsPending["auth_failure_status_code"] != "405" {
		t.Errorf("critical change not staged: %v", fs.settingsPending)
	}
	if _, live := fs.settingsActive["auth_failure_status_code"]; live {
		t.Error("critical change applied immediately (should stage)")
	}
	if recOf(s).triggers != 0 || recOf(s).reconcileNows != 0 {
		t.Error("staging must not reconcile")
	}
}

func TestSettingsApplyPromotesAndRestarts(t *testing.T) {
	s, fs := newTestServer(t)
	fs.settingsPending = map[string]string{"auth_failure_status_code": "405"}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/settings/apply",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}}, c)
	if rec.Code != http.StatusFound {
		t.Fatalf("apply = %d, want 302", rec.Code)
	}
	if fs.settingsActive["auth_failure_status_code"] != "405" {
		t.Error("apply did not promote the staged value")
	}
	if len(fs.settingsPending) != 0 {
		t.Error("apply did not clear pending")
	}
	if recOf(s).reconcileNows != 1 {
		t.Errorf("apply ReconcileNow = %d, want 1 (restart)", recOf(s).reconcileNows)
	}
}

func TestSettingsDiscardDropsPending(t *testing.T) {
	s, fs := newTestServer(t)
	fs.settingsPending = map[string]string{"ipv6_available": "false"}
	c := loginAs(t, s, fs, store.RoleAdmin)

	do(s, http.MethodPost, "/admin/settings/discard",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}}, c)
	if len(fs.settingsPending) != 0 {
		t.Error("discard left pending values")
	}
	if len(fs.settingsActive) != 0 || recOf(s).reconcileNows != 0 {
		t.Error("discard must not touch active config or reconcile")
	}
}

func TestSettingsRejectBadCSRFAndRole(t *testing.T) {
	// Bad CSRF → 500, nothing changed.
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)
	form := settingsForm(map[string]string{"allowed_sni": "z.example"})
	form.Set("csrf_token", "forged")
	if rec := do(s, http.MethodPost, "/admin/settings", form, c); rec.Code != http.StatusInternalServerError {
		t.Errorf("bad-CSRF save = %d, want 500", rec.Code)
	}
	if len(fs.settingsActive) != 0 {
		t.Error("bad-CSRF save still changed settings")
	}

	// A non-admin cannot reach any settings route.
	s2, fs2 := newTestServer(t)
	cu := loginAs(t, s2, fs2, store.RoleUser)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin/settings"},
		{http.MethodPost, "/admin/settings"},
		{http.MethodPost, "/admin/settings/apply"},
		{http.MethodPost, "/admin/settings/discard"},
	} {
		if rec := do(s2, tc.method, tc.path, url.Values{}, cu); rec.Code != http.StatusInternalServerError {
			t.Errorf("user %s %s = %d, want 500", tc.method, tc.path, rec.Code)
		}
	}
}

func settingsFormWithCSRF(s *Server, c *http.Cookie, overrides map[string]string) url.Values {
	v := settingsForm(overrides)
	v.Set("csrf_token", s.csrfToken(c.Value))
	return v
}
