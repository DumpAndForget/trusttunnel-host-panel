package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"tt-panel/internal/deeplink"
	"tt-panel/internal/store"
)

// 🔒 The user view is built from the SESSION user's id, never a request
// parameter, so a user can only ever see their own configuration.
// Seed two users and confirm the logged-in one sees only their own credentials —
// and that an ?id= pointing at the other user is ignored.
func TestUserViewIsOwnConfigOnly(t *testing.T) {
	s, fs := newTestServer(t)
	other := uuid.New()
	fs.users = []*store.User{
		{ID: fs.userID, Role: store.RoleUser, TTUsername: "mine-user", TTPassword: "mine-pass"},
		{ID: other, Role: store.RoleUser, TTUsername: "theirs-user", TTPassword: "theirs-pass"},
	}
	c := loginAs(t, s, fs, store.RoleUser)

	for _, path := range []string{"/dashboard", "/dashboard?id=" + other.String()} {
		body := do(s, http.MethodGet, path, nil, c).Body.String()
		if !strings.Contains(body, "mine-user") {
			t.Errorf("%s: own username not shown", path)
		}
		if strings.Contains(body, "theirs-user") || strings.Contains(body, "theirs-pass") {
			t.Errorf("%s: leaked another user's credentials (IDOR)", path)
		}
	}
}

// A user view renders a scannable QR (inline data: image) and the tt:// link.
func TestUserViewHasQRAndDeepLink(t *testing.T) {
	s, fs := newTestServer(t)
	fs.users = []*store.User{{ID: fs.userID, Role: store.RoleUser, TTUsername: "u", TTPassword: "p"}}
	s.cfg.TTHostname = "tt.example.com"
	s.cfg.TTPublicAddrs = []string{"tt.example.com:8443"}
	c := loginAs(t, s, fs, store.RoleUser)

	body := do(s, http.MethodGet, "/dashboard", nil, c).Body.String()
	if !strings.Contains(body, "data:image/png;base64,") {
		t.Error("no inline QR image")
	}
	if !strings.Contains(body, "tt://?") {
		t.Error("no tt:// deep link")
	}
	if !strings.Contains(body, "tt.example.com:8443") {
		t.Error("manual details missing the server address")
	}
}

// The deep link's upstream_protocol comes from the LIVE settings, not the ENV
// value the panel booted with: an admin who switches deeplink_protocol to http2
// (say, because clients sit behind a network that drops UDP/443) must see it in
// the very next QR code, while the endpoint keeps serving HTTP/3.
func TestUserViewDeeplinkProtocol(t *testing.T) {
	cases := []struct {
		name      string
		envQUIC   bool
		active    map[string]string
		wantHTTP3 bool
	}{
		{name: "auto follows the ENV default", envQUIC: true, wantHTTP3: true},
		{name: "auto follows a live enable_quic override", envQUIC: true,
			active: map[string]string{"enable_quic": "false"}, wantHTTP3: false},
		{name: "explicit http2 while QUIC is served", envQUIC: true,
			active: map[string]string{"deeplink_protocol": "http2"}, wantHTTP3: false},
		{name: "explicit http3 while QUIC is off", envQUIC: false,
			active:    map[string]string{"deeplink_protocol": "http3", "enable_quic": "false"},
			wantHTTP3: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, fs := newTestServer(t)
			fs.users = []*store.User{{ID: fs.userID, Role: store.RoleUser, TTUsername: "u", TTPassword: "p"}}
			s.cfg.TTHostname = "tt.example.com"
			s.cfg.TTPublicAddrs = []string{"tt.example.com:8443"}
			s.cfg.EnableQUIC = tc.envQUIC
			s.cfg.DeeplinkProtocol = "auto"
			for k, v := range tc.active {
				fs.settingsActive[k] = v
			}
			c := loginAs(t, s, fs, store.RoleUser)

			uri := extractDeepLink(t, do(s, http.MethodGet, "/dashboard", nil, c).Body.String())
			entries, err := deeplink.DecodeURI(uri)
			if err != nil {
				t.Fatalf("decode %q: %v", uri, err)
			}
			var proto []byte
			for _, e := range entries {
				if e.Tag == deeplink.TagUpstreamProtocol {
					proto = e.Value
				}
			}
			if len(proto) != 1 {
				t.Fatalf("upstream_protocol = %v, want one byte", proto)
			}
			want := deeplink.ProtocolHTTP2
			if tc.wantHTTP3 {
				want = deeplink.ProtocolHTTP3
			}
			if proto[0] != want {
				t.Errorf("upstream_protocol = 0x%02x, want 0x%02x", proto[0], want)
			}
		})
	}
}

// extractDeepLink pulls the tt:// URI out of the rendered page. The payload is
// unpadded base64url, so nothing in it survives HTML escaping differently.
func extractDeepLink(t *testing.T, body string) string {
	t.Helper()
	m := deepLinkRE.FindString(body)
	if m == "" {
		t.Fatal("no tt:// deep link in the page")
	}
	return m
}

var deepLinkRE = regexp.MustCompile(`tt://\?[A-Za-z0-9_-]+`)
