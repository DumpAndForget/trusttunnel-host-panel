package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"tt-panel/internal/config"
	"tt-panel/internal/crypto"
	"tt-panel/internal/store"
)

// fakeStore implements web.Store in memory. Hits run a real Argon2 verify and
// misses run a real dummy verify, so the timing test exercises the same CPU cost
// the production paths do.
type fakeStore struct {
	keys     *crypto.Keys
	correct  string
	verifier string
	userID   uuid.UUID
	role     string

	sessions   map[string]sessRow // key: hex(tokenMAC)
	dummyCalls int
	lastMAC    []byte

	users        []*store.User
	rules        []store.IPRule
	auditEntries []store.AuditEntry
	audits       []string
	provisionErr error

	settingsActive  map[string]string
	settingsPending map[string]string
}

var errBadRule = errors.New("invalid rule")

type sessRow struct {
	userID  uuid.UUID
	expires time.Time
}

// fakeReconciler records the mutation-trigger calls the admin handlers make.
type fakeReconciler struct {
	triggers      int
	reconcileNows int
	pending       bool
}

func (f *fakeReconciler) Trigger()                              { f.triggers++ }
func (f *fakeReconciler) ReconcileNow(context.Context) error    { f.reconcileNows++; return nil }
func (f *fakeReconciler) Pending(context.Context) (bool, error) { return f.pending, nil }
func recOf(s *Server) *fakeReconciler                           { return s.rec.(*fakeReconciler) }

func newFakeStore(t *testing.T) *fakeStore {
	t.Helper()
	keys, err := crypto.DeriveKeys(bytes.Repeat([]byte("k"), 48))
	if err != nil {
		t.Fatal(err)
	}
	const correct = "correct horse battery staple mountain river"
	verifier, err := crypto.HashPassphrase(correct, crypto.DefaultArgon2)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeStore{
		keys:            keys,
		correct:         correct,
		verifier:        verifier,
		userID:          uuid.New(),
		role:            store.RoleAdmin,
		sessions:        make(map[string]sessRow),
		settingsActive:  map[string]string{},
		settingsPending: map[string]string{},
	}
}

func (f *fakeStore) Authenticate(_ context.Context, passphrase string) (store.AuthResult, error) {
	if crypto.Normalize(passphrase) != crypto.Normalize(f.correct) {
		return store.AuthResult{Matched: false}, nil // fast miss, like a blind-index miss
	}
	if ok, _, err := crypto.VerifyPassphrase(passphrase, f.verifier); err != nil || !ok {
		return store.AuthResult{Matched: false}, err
	}
	return store.AuthResult{Matched: true, User: &store.User{ID: f.userID, Role: f.role}}, nil
}

func (f *fakeStore) DummyVerify(passphrase string) {
	f.dummyCalls++
	f.keys.DummyVerify(passphrase)
}

func (f *fakeStore) CreateSession(_ context.Context, userID uuid.UUID, tokenMAC []byte, expiresAt time.Time, _ string) error {
	f.lastMAC = append([]byte(nil), tokenMAC...)
	f.sessions[hex.EncodeToString(tokenMAC)] = sessRow{userID: userID, expires: expiresAt}
	return nil
}

func (f *fakeStore) SessionUser(_ context.Context, tokenMAC []byte) (*store.User, error) {
	row, ok := f.sessions[hex.EncodeToString(tokenMAC)]
	if !ok || row.expires.Before(time.Now()) {
		return nil, store.ErrNotFound
	}
	return &store.User{ID: row.userID, Role: f.role}, nil
}

func (f *fakeStore) DeleteSession(_ context.Context, tokenMAC []byte) error {
	delete(f.sessions, hex.EncodeToString(tokenMAC))
	return nil
}

func (f *fakeStore) SweepExpiredSessions(_ context.Context) (int64, error) {
	var n int64
	for k, row := range f.sessions {
		if row.expires.Before(time.Now()) {
			delete(f.sessions, k)
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) ListUsers(context.Context) ([]*store.User, error) { return f.users, nil }

func (f *fakeStore) ProvisionUser(_ context.Context, role, label string) (store.Provisioned, error) {
	if f.provisionErr != nil {
		return store.Provisioned{}, f.provisionErr
	}
	id := uuid.New()
	short := id.String()[:8]
	u := &store.User{ID: id, Role: role, Label: label,
		TTUsername: "ttuser-" + short, TTPassword: "ttpass-" + short, CreatedAt: time.Now()}
	f.users = append(f.users, u)
	return store.Provisioned{
		UserID: id, Passphrase: "one two three four five six",
		TTUsername: u.TTUsername, TTPassword: u.TTPassword,
	}, nil
}

func (f *fakeStore) Revoke(ctx context.Context, id uuid.UUID) error {
	for _, u := range f.users {
		if u.ID == id {
			// Mirror the real store: the last admin that can still log in is not
			// revocable, so handler tests exercise the same refusal path.
			last, err := f.IsLastActiveAdmin(ctx, id)
			if err != nil {
				return err
			}
			if last {
				return store.ErrLastAdmin
			}
			u.Revoked = true
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) IsLastActiveAdmin(_ context.Context, id uuid.UUID) (bool, error) {
	var target *store.User
	for _, u := range f.users {
		if u.ID == id {
			target = u
		}
	}
	if target == nil {
		return false, store.ErrNotFound
	}
	if target.Role != store.RoleAdmin || target.Revoked {
		return false, nil
	}
	for _, u := range f.users {
		if u.ID != id && u.Role == store.RoleAdmin && !u.Revoked {
			return false, nil
		}
	}
	return true, nil
}

func (f *fakeStore) Audit(_ context.Context, _ *uuid.UUID, action, _ string) error {
	f.audits = append(f.audits, action)
	return nil
}

func (f *fakeStore) GetUser(_ context.Context, id uuid.UUID) (*store.User, error) {
	for _, u := range f.users {
		if u.ID == id {
			return u, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) RegeneratePassphrase(_ context.Context, id uuid.UUID) (string, error) {
	for _, u := range f.users {
		if u.ID == id {
			return "fresh phrase words here now", nil
		}
	}
	return "", store.ErrNotFound
}

func (f *fakeStore) RegenerateTunnelCredentials(_ context.Context, id uuid.UUID) (string, string, error) {
	for _, u := range f.users {
		if u.ID == id {
			u.TTUsername, u.TTPassword = "newuser-XYZ", "newpass-XYZ"
			return u.TTUsername, u.TTPassword, nil
		}
	}
	return "", "", store.ErrNotFound
}

func (f *fakeStore) ListIPRules(context.Context) ([]store.IPRule, error) { return f.rules, nil }

func (f *fakeStore) CreateIPRule(_ context.Context, cidr, action string) error {
	if action != "allow" && action != "deny" {
		return errBadRule
	}
	f.rules = append(f.rules, store.IPRule{ID: uuid.New(), CIDR: cidr, Action: action, Position: len(f.rules)})
	return nil
}

func (f *fakeStore) DeleteIPRule(_ context.Context, id uuid.UUID) error {
	for i, r := range f.rules {
		if r.ID == id {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) MoveIPRule(_ context.Context, id uuid.UUID, up bool) error {
	for i, r := range f.rules {
		if r.ID != id {
			continue
		}
		j := i + 1
		if up {
			j = i - 1
		}
		if j < 0 || j >= len(f.rules) {
			return nil // edge
		}
		f.rules[i], f.rules[j] = f.rules[j], f.rules[i]
		return nil
	}
	return store.ErrNotFound
}

func (f *fakeStore) ListAudit(_ context.Context, _ int) ([]store.AuditEntry, error) {
	return f.auditEntries, nil
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (f *fakeStore) LoadEndpointSettings(context.Context) (map[string]string, error) {
	return cloneMap(f.settingsActive), nil
}
func (f *fakeStore) LoadPendingEndpointSettings(context.Context) (map[string]string, error) {
	return cloneMap(f.settingsPending), nil
}
func (f *fakeStore) SetEndpointSettingActive(_ context.Context, name, value string) error {
	f.settingsActive[name] = value
	return nil
}
func (f *fakeStore) StageEndpointSetting(_ context.Context, name, value string) error {
	f.settingsPending[name] = value
	return nil
}
func (f *fakeStore) ClearEndpointSettingPending(_ context.Context, name string) error {
	delete(f.settingsPending, name)
	return nil
}
func (f *fakeStore) PromotePendingEndpointSettings(context.Context) error {
	for k, v := range f.settingsPending {
		f.settingsActive[k] = v
	}
	f.settingsPending = map[string]string{}
	return nil
}
func (f *fakeStore) DiscardPendingEndpointSettings(context.Context) error {
	f.settingsPending = map[string]string{}
	return nil
}

// newTestServer builds a Server bypassing New (no cert files / TLS needed). The
// limiter is permissive and the auth floor short unless a test overrides them.
func newTestServer(t *testing.T) (*Server, *fakeStore) {
	t.Helper()
	fs := newFakeStore(t)
	s := &Server{
		cfg:        &config.Config{},
		store:      fs,
		sessionKey: fs.keys.SessionKey(),
		rec:        &fakeReconciler{},
		limiters: map[listenerKind]*ipLimiter{
			listenerPublic:     newIPLimiter(rate.Inf, 1), // effectively unlimited
			listenerBreakGlass: newIPLimiter(rate.Inf, 1),
		},
		authFloor: 20 * time.Millisecond,
	}
	return s, fs
}

func do(s *Server, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var body *strings.Reader
	req := (*http.Request)(nil)
	if form != nil {
		body = strings.NewReader(form.Encode())
		req = httptest.NewRequest(method, path, body)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.route(rec, req)
	return rec
}

func TestCoverPageServed(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(s, http.MethodGet, "/", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `name="q"`) {
		t.Error("cover page has no search field")
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Error("cover page contains a script — CSP forbids it and the page must be self-contained")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "nonce-") {
		t.Errorf("weak or missing CSP: %q", csp)
	}
	// The style nonce in the body must match the one advertised in the CSP, or the
	// browser rejects the inline styles.
	m := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no style nonce in the cover page")
	}
	if !strings.Contains(csp, "'nonce-"+m[1]+"'") {
		t.Errorf("style nonce %q is not the CSP nonce (%q)", m[1], csp)
	}
	if got := rec.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Errorf("X-Robots-Tag = %q", got)
	}
	for h, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"X-Frame-Options":           "DENY",
		"Strict-Transport-Security": "max-age=63072000",
	} {
		if got := rec.Header().Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
}

var nonceAttr = regexp.MustCompile(`nonce="[^"]*"`)

// maskNonce removes the per-response CSP nonce so two stock pages can be compared
// for structural identity. The nonce must differ every response (it is what makes
// the strict CSP work) and is random, so it leaks nothing — only the rest of the
// body must be identical across paths.
func maskNonce(s string) string { return nonceAttr.ReplaceAllString(s, `nonce=""`) }

// Everything that is not the cover page or a valid login is the identical stock
// 500 — the indistinguishability rule.
func TestUnknownAndInteriorPathsReturn500(t *testing.T) {
	s, _ := newTestServer(t)
	stock := maskNonce(do(s, http.MethodGet, "/definitely-not-a-page", nil).Body.String())

	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/admin"},
		{http.MethodGet, "/login"},
		{http.MethodGet, "/dashboard"}, // unauthenticated
		{http.MethodGet, "/api/users"},
		{http.MethodPost, "/logout"}, // unauthenticated
		{http.MethodDelete, "/"},
		{http.MethodGet, "/robots.txt"},
	} {
		rec := do(s, tc.method, tc.path, nil)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s %s = %d, want 500", tc.method, tc.path, rec.Code)
		}
		if maskNonce(rec.Body.String()) != stock {
			t.Errorf("%s %s body differs from the stock error page — leaks that the path is special", tc.method, tc.path)
		}
	}
}

func TestWrongPassphraseIs500WithNoCookie(t *testing.T) {
	s, fs := newTestServer(t)
	rec := do(s, http.MethodPost, "/", url.Values{"q": {"not the phrase"}})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("wrong phrase = %d, want 500", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a failed login set a cookie")
	}
	if fs.dummyCalls == 0 {
		t.Error("miss did not run a dummy Argon2 — timing oracle")
	}
}

func loginAndGetCookie(t *testing.T, s *Server, fs *fakeStore) *http.Cookie {
	t.Helper()
	rec := do(s, http.MethodPost, "/", url.Values{"q": {fs.correct}})
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/dashboard" {
		t.Fatalf("login redirect = %q, want /dashboard", loc)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatal("login set no session cookie")
	return nil
}

func TestLoginSetsHardenedCookieAndStoresOnlyMAC(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAndGetCookie(t, s, fs)

	if !strings.HasPrefix(c.Name, "__Host-") {
		t.Errorf("cookie name %q lacks __Host- prefix", c.Name)
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("cookie attrs: Secure=%v HttpOnly=%v SameSite=%v Path=%q",
			c.Secure, c.HttpOnly, c.SameSite, c.Path)
	}
	// Only the HMAC of the cookie is persisted, never the cookie value itself.
	if bytes.Equal(fs.lastMAC, []byte(c.Value)) {
		t.Error("stored token equals the raw cookie value")
	}
	if want := s.sessionMAC(c.Value); !bytes.Equal(fs.lastMAC, want) {
		t.Error("stored token is not HMAC(K_sess, cookie)")
	}
}

func TestDashboardRequiresSession(t *testing.T) {
	s, fs := newTestServer(t)

	if rec := do(s, http.MethodGet, "/dashboard", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("no cookie: /dashboard = %d, want 500", rec.Code)
	}
	// A non-admin session lands on their own connection view (admins redirect to
	// the users list — see TestAdminDashboardRedirectsToUsers).
	fs.users = []*store.User{{ID: fs.userID, Role: store.RoleUser, TTUsername: "u", TTPassword: "p"}}
	c := loginAs(t, s, fs, store.RoleUser)
	rec := do(s, http.MethodGet, "/dashboard", nil, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("with session: /dashboard = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "tt://") {
		t.Error("user view does not show the deep link")
	}
	if !strings.Contains(rec.Body.String(), s.csrfToken(c.Value)) {
		t.Error("user view logout form is missing the session's CSRF token")
	}
}

func TestLogoutCSRF(t *testing.T) {
	s, fs := newTestServer(t)
	c := loginAndGetCookie(t, s, fs)
	token := s.csrfToken(c.Value)

	// Wrong token: refused, session survives.
	if rec := do(s, http.MethodPost, "/logout", url.Values{"csrf_token": {"forged"}}, c); rec.Code != http.StatusInternalServerError {
		t.Errorf("bad CSRF logout = %d, want 500", rec.Code)
	}
	if _, err := fs.SessionUser(context.Background(), s.sessionMAC(c.Value)); err != nil {
		t.Error("session was destroyed despite a bad CSRF token")
	}

	// Correct token: 302 home, cookie cleared, session gone.
	rec := do(s, http.MethodPost, "/logout", url.Values{"csrf_token": {token}}, c)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Errorf("good CSRF logout = %d loc=%q, want 302 /", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := fs.SessionUser(context.Background(), s.sessionMAC(c.Value)); err == nil {
		t.Error("session survived logout")
	}
	var cleared bool
	for _, sc := range rec.Result().Cookies() {
		if sc.Name == sessionCookie && sc.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout did not clear the session cookie")
	}
}

func TestRateLimitTripsToStock500(t *testing.T) {
	s, _ := newTestServer(t)
	s.limiters[listenerPublic] = newIPLimiter(rate.Every(time.Hour), 3) // burst 3, no meaningful refill

	var codes []int
	for i := 0; i < 6; i++ {
		codes = append(codes, do(s, http.MethodGet, "/", nil).Code)
	}
	// First 3 pass, the rest are throttled to the stock 500.
	for i := 0; i < 3; i++ {
		if codes[i] != http.StatusOK {
			t.Errorf("request %d = %d, want 200 (within burst)", i, codes[i])
		}
	}
	for i := 3; i < 6; i++ {
		if codes[i] != http.StatusInternalServerError {
			t.Errorf("request %d = %d, want 500 (rate limited)", i, codes[i])
		}
	}
}

// The whole point of the floor: a hit and a miss take statistically the same
// time, so response latency is not an oracle for "real passphrase".
func TestTimingFloorHitMissIndistinguishable(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test sleeps on the auth floor")
	}
	s, fs := newTestServer(t)
	s.authFloor = 150 * time.Millisecond

	median := func(phrase string) time.Duration {
		const n = 5
		ds := make([]time.Duration, n)
		for i := range ds {
			start := time.Now()
			do(s, http.MethodPost, "/", url.Values{"q": {phrase}})
			ds[i] = time.Since(start)
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[n/2]
	}
	hit := median(fs.correct)
	miss := median("some other phrase entirely")

	if hit < s.authFloor || miss < s.authFloor {
		t.Errorf("a response finished under the floor: hit=%v miss=%v floor=%v", hit, miss, s.authFloor)
	}
	delta := hit - miss
	if delta < 0 {
		delta = -delta
	}
	if delta > 40*time.Millisecond {
		t.Errorf("hit vs miss distinguishable: hit=%v miss=%v delta=%v", hit, miss, delta)
	}
}
