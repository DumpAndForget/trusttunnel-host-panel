package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"tt-panel/internal/config"
	"tt-panel/internal/store"
)

// loginAs logs in and returns the session cookie, with the fake reporting the
// given role for the resulting session.
func loginAs(t *testing.T, s *Server, fs *fakeStore, role string) *http.Cookie {
	t.Helper()
	fs.role = role
	return loginAndGetCookie(t, s, fs)
}

// 🔒 The core authorization guarantee: a non-admin session cannot
// reach any admin route — each returns the stock 500, indistinguishable from an
// unknown path, so the admin surface is not discoverable to a user.
func TestRoleEnforcementUserCannotReachAdmin(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleUser)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin/users"},
		{http.MethodPost, "/admin/users"},
		{http.MethodPost, "/admin/users/revoke"},
		{http.MethodGet, "/admin"},
		{http.MethodGet, "/admin/anything"},
	} {
		rec := do(s, tc.method, tc.path, url.Values{}, c)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("user session %s %s = %d, want 500", tc.method, tc.path, rec.Code)
		}
	}
	// And the fake never mutated anything.
	if len(fs.users) != 0 || len(fs.audits) != 0 {
		t.Errorf("a user-role request mutated state: users=%d audits=%d", len(fs.users), len(fs.audits))
	}
}

func TestAdminUsersListRendersNoSecrets(t *testing.T) {
	s, fs := newTestServer(t)
	// Seed a user whose tunnel credentials must never appear in the list.
	fs.users = []*store.User{{
		ID: uuid.New(), Role: store.RoleUser, Label: "Alice",
		TTUsername: "ttuser-SECRET", TTPassword: "ttpass-SECRET",
		CreatedAt: time.Now(),
	}}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodGet, "/admin/users", nil, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/users = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Alice") {
		t.Error("users list does not show the label")
	}
	if strings.Contains(body, "SECRET") {
		t.Error("users list leaked tunnel credentials — they must never be rendered")
	}
}

func TestCreateUserShowsSecretsOnceAndTriggersReconcile(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)
	token := s.csrfToken(c.Value)

	rec := do(s, http.MethodPost, "/admin/users", url.Values{
		"csrf_token": {token}, "label": {"Bob"},
	}, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("create user = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	// The one-time page shows the generated secrets.
	if !strings.Contains(body, "one two three four five six") {
		t.Error("created page does not show the passphrase")
	}
	if !strings.Contains(body, "ttuser-") || !strings.Contains(body, "ttpass-") {
		t.Error("created page does not show the tunnel credentials")
	}
	if len(fs.users) != 1 || fs.users[0].Label != "Bob" {
		t.Fatalf("user not provisioned: %+v", fs.users)
	}
	if got := recOf(s).triggers; got != 1 {
		t.Errorf("reconcile triggers = %d, want 1 (a new client changes credentials.toml)", got)
	}
	if len(fs.audits) != 1 || fs.audits[0] != "user.create" {
		t.Errorf("audit = %v, want [user.create]", fs.audits)
	}
}

func TestCreateUserRejectsBadCSRF(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/users", url.Values{
		"csrf_token": {"forged"}, "label": {"Mallory"},
	}, c)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("bad-CSRF create = %d, want 500", rec.Code)
	}
	if len(fs.users) != 0 {
		t.Error("a CSRF-less request created a user")
	}
	if recOf(s).triggers != 0 {
		t.Error("a rejected create still triggered a reconcile")
	}
}

func TestRevokeUserAppliesImmediately(t *testing.T) {
	s, fs := newTestServer(t)
	id := uuid.New()
	fs.users = []*store.User{{ID: id, Role: store.RoleUser, Label: "Carol", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)
	token := s.csrfToken(c.Value)

	rec := do(s, http.MethodPost, "/admin/users/revoke", url.Values{
		"csrf_token": {token}, "id": {id.String()},
	}, c)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/users" {
		t.Fatalf("revoke = %d loc=%q, want 302 /admin/users", rec.Code, rec.Header().Get("Location"))
	}
	if !fs.users[0].Revoked {
		t.Error("user not marked revoked")
	}
	// Revocation must apply now, bypassing the debounce.
	if got := recOf(s).reconcileNows; got != 1 {
		t.Errorf("ReconcileNow calls = %d, want 1 (immediate apply)", got)
	}
	if recOf(s).triggers != 0 {
		t.Error("revoke used the debounced path instead of an immediate apply")
	}
	if len(fs.audits) != 1 || fs.audits[0] != "user.revoke" {
		t.Errorf("audit = %v, want [user.revoke]", fs.audits)
	}
}

// 🔒 The last admin that can still sign in is not revocable: doing so would lock
// the operator out of the panel they are standing in. The detail page hides the
// control, and a POST that gets there anyway (stale page, forged request) is
// bounced back rather than obeyed.
func TestRevokeRefusesLastAdmin(t *testing.T) {
	s, fs := newTestServer(t)
	fs.users = []*store.User{{ID: fs.userID, Role: store.RoleAdmin, Label: "bootstrap admin", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)

	body := do(s, http.MethodGet, "/admin/users/detail?id="+fs.userID.String(), nil, c).Body.String()
	if strings.Contains(body, "/admin/users/revoke") {
		t.Error("detail page offers a revoke form for the last admin")
	}
	if !strings.Contains(body, "cannot be revoked") {
		t.Error("detail page does not explain why revoke is unavailable")
	}

	rec := do(s, http.MethodPost, "/admin/users/revoke", url.Values{
		"csrf_token": {s.csrfToken(c.Value)}, "id": {fs.userID.String()},
	}, c)
	if rec.Code != http.StatusFound {
		t.Fatalf("refused revoke = %d, want a 302 back to the detail page", rec.Code)
	}
	if fs.users[0].Revoked {
		t.Fatal("the last admin was revoked")
	}
	if recOf(s).reconcileNows != 0 || len(fs.audits) != 0 {
		t.Error("a refused revoke still applied or audited")
	}

	// A second admin lifts the block on the first.
	fs.users = append(fs.users, &store.User{ID: uuid.New(), Role: store.RoleAdmin, CreatedAt: time.Now()})
	rec = do(s, http.MethodPost, "/admin/users/revoke", url.Values{
		"csrf_token": {s.csrfToken(c.Value)}, "id": {fs.userID.String()},
	}, c)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/users" {
		t.Fatalf("revoke with a spare admin = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if !fs.users[0].Revoked {
		t.Error("revoke refused even with another admin present")
	}
}

func TestRevokeRejectsBadCSRF(t *testing.T) {
	s, fs := newTestServer(t)
	id := uuid.New()
	fs.users = []*store.User{{ID: id, Role: store.RoleUser, Label: "Dave", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/users/revoke", url.Values{
		"csrf_token": {"forged"}, "id": {id.String()},
	}, c)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("bad-CSRF revoke = %d, want 500", rec.Code)
	}
	if fs.users[0].Revoked {
		t.Error("a CSRF-less request revoked a user")
	}
	if recOf(s).reconcileNows != 0 {
		t.Error("a rejected revoke still applied")
	}
}

// An admin GET /dashboard lands on the users list.
func TestAdminDashboardRedirectsToUsers(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)
	rec := do(s, http.MethodGet, "/dashboard", nil, c)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/users" {
		t.Errorf("admin /dashboard = %d loc=%q, want 302 /admin/users", rec.Code, rec.Header().Get("Location"))
	}
}

func TestRegenPassphrase(t *testing.T) {
	s, fs := newTestServer(t)
	id := uuid.New()
	fs.users = []*store.User{{ID: id, Role: store.RoleUser, Label: "Eve", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/users/regen-passphrase",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}, "id": {id.String()}}, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("regen passphrase = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "fresh phrase words here now") {
		t.Error("new passphrase not shown")
	}
	// The passphrase never touches config, so no reconcile.
	if recOf(s).triggers != 0 || recOf(s).reconcileNows != 0 {
		t.Error("passphrase regen should not reconcile")
	}
	if len(fs.audits) != 1 || fs.audits[0] != "user.regen-passphrase" {
		t.Errorf("audit = %v", fs.audits)
	}
}

func TestRegenCredentialsTriggersReconcileAndWarns(t *testing.T) {
	s, fs := newTestServer(t)
	id := uuid.New()
	fs.users = []*store.User{{ID: id, Role: store.RoleUser, Label: "Frank", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/users/regen-credentials",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}, "id": {id.String()}}, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("regen credentials = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "newuser-XYZ") || !strings.Contains(body, "newpass-XYZ") {
		t.Error("new tunnel credentials not shown")
	}
	if !strings.Contains(strings.ToLower(body), "invalidates") {
		t.Error("credentials regen did not warn about the stale QR code")
	}
	if recOf(s).triggers != 1 {
		t.Errorf("reconcile triggers = %d, want 1 (credentials.toml changed)", recOf(s).triggers)
	}
}

func TestRulesCRUD(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)
	tok := s.csrfToken(c.Value)

	// Create two rules.
	for _, cidr := range []string{"203.0.113.0/24", "198.51.100.0/24"} {
		rec := do(s, http.MethodPost, "/admin/rules",
			url.Values{"csrf_token": {tok}, "cidr": {cidr}, "action": {"deny"}}, c)
		if rec.Code != http.StatusFound {
			t.Fatalf("create rule = %d, want 302", rec.Code)
		}
	}
	if len(fs.rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(fs.rules))
	}
	if recOf(s).triggers != 2 {
		t.Errorf("reconcile triggers = %d, want 2", recOf(s).triggers)
	}

	// List renders both.
	body := do(s, http.MethodGet, "/admin/rules", nil, c).Body.String()
	if !strings.Contains(body, "203.0.113.0/24") || !strings.Contains(body, "198.51.100.0/24") {
		t.Error("rules list missing a CIDR")
	}

	// Move the second rule up → it becomes first.
	second := fs.rules[1].ID
	do(s, http.MethodPost, "/admin/rules/move",
		url.Values{"csrf_token": {tok}, "id": {second.String()}, "dir": {"up"}}, c)
	if fs.rules[0].ID != second {
		t.Error("move up did not reorder")
	}

	// Delete the first rule.
	do(s, http.MethodPost, "/admin/rules/delete",
		url.Values{"csrf_token": {tok}, "id": {second.String()}}, c)
	if len(fs.rules) != 1 {
		t.Errorf("rules after delete = %d, want 1", len(fs.rules))
	}
}

func TestRulesCSRFAndBadInput(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)

	// Bad CSRF → 500, nothing created.
	if rec := do(s, http.MethodPost, "/admin/rules",
		url.Values{"csrf_token": {"x"}, "cidr": {"10.0.0.0/8"}, "action": {"deny"}}, c); rec.Code != http.StatusInternalServerError {
		t.Errorf("bad-CSRF rule = %d, want 500", rec.Code)
	}
	if len(fs.rules) != 0 {
		t.Error("bad-CSRF request created a rule")
	}
	// Invalid action → redirect, nothing created (handler swallows the error).
	rec := do(s, http.MethodPost, "/admin/rules",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}, "cidr": {"10.0.0.0/8"}, "action": {"nope"}}, c)
	if rec.Code != http.StatusFound {
		t.Errorf("invalid action = %d, want 302", rec.Code)
	}
	if len(fs.rules) != 0 {
		t.Error("invalid action created a rule")
	}
}

func TestAuditView(t *testing.T) {
	s, fs := newTestServer(t)
	fs.auditEntries = []store.AuditEntry{
		{At: time.Now(), Action: "user.create", Detail: "created user abc"},
	}
	c := loginAs(t, s, fs, store.RoleAdmin)
	body := do(s, http.MethodGet, "/admin/audit", nil, c).Body.String()
	if !strings.Contains(body, "user.create") || !strings.Contains(body, "created user abc") {
		t.Error("audit view missing the entry")
	}
	if !strings.Contains(body, "system") {
		t.Error("nil actor should render as 'system'")
	}
}

func TestStatusPage(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAs(t, s, fs, store.RoleAdmin)
	rec := do(s, http.MethodGet, "/admin/status", nil, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Panel hostname") {
		t.Error("status page missing address rows")
	}
}

func TestPendingBannerAndApply(t *testing.T) {
	s, fs := newTestServer(t)
	recOf(s).pending = true
	c := loginAs(t, s, fs, store.RoleAdmin)

	body := do(s, http.MethodGet, "/admin/users", nil, c).Body.String()
	if !strings.Contains(body, "Apply now") {
		t.Error("pending banner not shown when a reconcile is owed")
	}
	// Apply now → ReconcileNow.
	rec := do(s, http.MethodPost, "/admin/apply",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}}, c)
	if rec.Code != http.StatusFound {
		t.Fatalf("apply = %d, want 302", rec.Code)
	}
	if recOf(s).reconcileNows != 1 {
		t.Errorf("apply ReconcileNow calls = %d, want 1", recOf(s).reconcileNows)
	}
}

// 🔍 Reported from a live shared-ip deployment: Apply (creating a user, revoking
// one) answered with a 302 the browser could not follow — the restart it just
// triggered took the panel's front door down, so the redirected GET died and
// Firefox showed "Hmm. We're having trouble finding that site" instead of any
// confirmation. Under shared-ip the apply paths must answer with the interim wait
// page, which outlives the outage because nothing in it needs a server.
func TestApplyUnderSharedIPServesWaitPage(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		next string
		form func(token string) url.Values
	}{
		{"apply now", "/admin/apply", "/admin/users",
			func(tok string) url.Values { return url.Values{"csrf_token": {tok}} }},
		{"apply settings", "/admin/settings/apply", "/admin/settings",
			func(tok string) url.Values { return url.Values{"csrf_token": {tok}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, fs := newTestServer(t)
			s.cfg = &config.Config{Topology: config.SharedIP}
			c := loginAs(t, s, fs, store.RoleAdmin)

			rec := do(s, http.MethodPost, tc.path, tc.form(s.csrfToken(c.Value)), c)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s = %d, want 200 (the wait page, not a redirect)", tc.path, rec.Code)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("wait page also sent Location %q — a redirect is what breaks here", loc)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Applying settings") {
				t.Error("response is not the wait page")
			}
			// The whole point: it navigates back on its own, with no request in
			// between, and offers a manual way back if the endpoint is slow.
			want := "content=\"" + strconv.Itoa(applyWaitSeconds) + ";url=" + tc.next + "\""
			if !strings.Contains(body, want) {
				t.Errorf("wait page missing the self-navigation %s", want)
			}
			if !strings.Contains(body, `href="`+tc.next+`"`) {
				t.Errorf("wait page has no manual link back to %s", tc.next)
			}
			// And it still applies, after the response is on the wire.
			if got := recOf(s).reconcileNows; got != 1 {
				t.Errorf("ReconcileNow calls = %d, want 1", got)
			}
		})
	}
}

// The wait page is the one page served on a connection that is about to be cut,
// so how it is written matters as much as what it says: a Content-Length makes it
// a complete HTTP message the instant it is flushed (flushing otherwise means
// chunked, and the restart eats the terminating chunk), and it must survive the
// no-script CSP that every other page lives under — the countdown is CSS, not a
// timer that would need a script-src.
func TestWaitPageIsSelfContainedAndComplete(t *testing.T) {
	s, fs := newTestServer(t)
	s.cfg = &config.Config{Topology: config.SharedIP}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/apply",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}}, c)
	body := rec.Body.String()

	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(body)) {
		t.Errorf("Content-Length = %q, want %d — a flushed response without one is chunked, "+
			"and the restart truncates it", got, len(body))
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Error("wait page contains a script — the CSP has no script-src, so the countdown must be CSS")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	m := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no style nonce in the wait page")
	}
	if !strings.Contains(csp, "'nonce-"+m[1]+"'") {
		t.Errorf("style nonce %q is not the CSP nonce (%q)", m[1], csp)
	}

	// The countdown is only reassuring if it agrees with the navigation it is
	// counting down to: same duration, same number of steps, ending at zero.
	secs := strconv.Itoa(applyWaitSeconds)
	for _, want := range []string{
		"animation:tick " + secs + "s steps(" + secs + ")",
		"animation:fill " + secs + "s linear",
		"<li>" + secs + "</li>",
		"<li>0</li>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("wait page countdown does not match applyWaitSeconds=%d: missing %q", applyWaitSeconds, want)
		}
	}
	if got := strings.Count(body, "<li>"); got != applyWaitSeconds+1 {
		t.Errorf("countdown has %d numbers, want %d (%d..0)", got, applyWaitSeconds+1, applyWaitSeconds)
	}
}

// Revocation applies immediately in both topologies, so it hits the same wall:
// under shared-ip its redirect lands in the restart it just caused.
func TestRevokeUnderSharedIPServesWaitPage(t *testing.T) {
	s, fs := newTestServer(t)
	s.cfg = &config.Config{Topology: config.SharedIP}
	id := uuid.New()
	fs.users = []*store.User{{ID: id, Role: store.RoleUser, Label: "Carol", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/users/revoke", url.Values{
		"csrf_token": {s.csrfToken(c.Value)}, "id": {id.String()},
	}, c)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Applying settings") {
		t.Fatalf("revoke = %d, want the 200 wait page", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `url=/admin/users"`) {
		t.Error("wait page does not return to the users list")
	}
	if !fs.users[0].Revoked {
		t.Error("user not marked revoked")
	}
	if got := recOf(s).reconcileNows; got != 1 {
		t.Errorf("ReconcileNow calls = %d, want 1 (revocation still applies at once)", got)
	}
}

// Apply returns to the page whose banner was pressed. It cannot use Referer —
// Referrer-Policy: no-referrer means the browser never sends one — so the banner
// names the page in a hidden field, and the handler maps it through a fixed table
// rather than trusting it as a path.
func TestApplyReturnsToThePageItCameFrom(t *testing.T) {
	for _, tc := range []struct{ from, want string }{
		{"rules", "/admin/rules"},
		{"users", "/admin/users"},
		{"", "/admin/users"},
		{"//evil.example.com/", "/admin/users"}, // not a path we would ever emit
	} {
		s, fs := newTestServer(t)
		c := loginAs(t, s, fs, store.RoleAdmin)
		rec := do(s, http.MethodPost, "/admin/apply", url.Values{
			"csrf_token": {s.csrfToken(c.Value)}, "from": {tc.from},
		}, c)
		if got := rec.Header().Get("Location"); got != tc.want {
			t.Errorf("apply from %q → %q, want %q", tc.from, got, tc.want)
		}
	}

	// And the banner supplies the field, so the round trip actually works.
	s, fs := newTestServer(t)
	recOf(s).pending = true
	c := loginAs(t, s, fs, store.RoleAdmin)
	if body := do(s, http.MethodGet, "/admin/rules", nil, c).Body.String(); !strings.Contains(body, `name="from" value="rules"`) {
		t.Error("the rules banner does not say which page it is on, so Apply cannot return to it")
	}
}

// Under dual-ip the panel keeps its own address: the restart never touches it, so
// the browser can follow a redirect and there is nothing to wait for. Making both
// topologies wait would be a plain regression in the default deployment.
func TestApplyUnderDualIPStillRedirects(t *testing.T) {
	s, fs := newTestServer(t)
	s.cfg = &config.Config{Topology: config.DualIP}
	c := loginAs(t, s, fs, store.RoleAdmin)

	rec := do(s, http.MethodPost, "/admin/apply",
		url.Values{"csrf_token": {s.csrfToken(c.Value)}}, c)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/users" {
		t.Fatalf("apply = %d loc=%q, want 302 /admin/users", rec.Code, rec.Header().Get("Location"))
	}
	if strings.Contains(rec.Body.String(), "Applying settings") {
		t.Error("dual-ip served the wait page; nothing goes offline there")
	}
}

// Under shared-ip nothing but the Apply button publishes a restart-class change
// (reconcile.Config.HoldRestarts), so the banner must not promise that it happens
// by itself — and the created-user page, which IS a restart-class change, has to
// carry the banner at all. An admin who is not told here finds out by discovering
// the new client cannot connect.
func TestPendingBannerTextFollowsTopology(t *testing.T) {
	for _, tc := range []struct {
		name       string
		topology   config.Topology
		wantAuto   bool
		wantManual bool
	}{
		{"dual-ip applies by itself", config.DualIP, true, false},
		{"shared-ip waits for Apply", config.SharedIP, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, fs := newTestServer(t)
			s.cfg = &config.Config{Topology: tc.topology}
			recOf(s).pending = true
			c := loginAs(t, s, fs, store.RoleAdmin)

			body := do(s, http.MethodGet, "/admin/users", nil, c).Body.String()
			if got := strings.Contains(body, "apply automatically"); got != tc.wantAuto {
				t.Errorf("automatic-apply wording present = %t, want %t", got, tc.wantAuto)
			}
			if got := strings.Contains(body, "will <strong>not</strong> apply"); got != tc.wantManual {
				t.Errorf("held wording present = %t, want %t", got, tc.wantManual)
			}

			// The page an admin lands on after the most common restart-class change.
			created := do(s, http.MethodPost, "/admin/users", url.Values{
				"csrf_token": {s.csrfToken(c.Value)}, "label": {"Bob"},
			}, c).Body.String()
			if !strings.Contains(created, "Apply now") {
				t.Error("created-user page does not carry the pending banner")
			}
		})
	}
}

func TestUserDetailShowsActions(t *testing.T) {
	s, fs := newTestServer(t)
	id := uuid.New()
	fs.users = []*store.User{{ID: id, Role: store.RoleUser, Label: "Grace", CreatedAt: time.Now()}}
	c := loginAs(t, s, fs, store.RoleAdmin)
	body := do(s, http.MethodGet, "/admin/users/detail?id="+id.String(), nil, c).Body.String()
	if !strings.Contains(body, "Grace") {
		t.Error("detail page missing label")
	}
	for _, want := range []string{"regen-passphrase", "regen-credentials", "revoke"} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page missing the %s action", want)
		}
	}
}
