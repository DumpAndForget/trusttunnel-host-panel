package acme

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func newResponder(t *testing.T, token, content string) *Responder {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ChallengeDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if token != "" {
		if err := os.WriteFile(filepath.Join(dir, token), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &Responder{Webroot: root}
}

func TestServesChallenge(t *testing.T) {
	const token, keyAuth = "abc123XYZ-_", "abc123XYZ-_.thumbprint"
	r := newResponder(t, token, keyAuth)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/"+ChallengeDir+"/"+token, nil)
	r.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != keyAuth {
		t.Errorf("body = %q, want %q", got, keyAuth)
	}
}

// With no panel host configured, everything that is not a live challenge gets
// nothing — the baseline silent-:80 behaviour. The panel-host
// HTTP→HTTPS redirect is opt-in and tested separately below.
func TestNonChallengeRequestsGetNoContent(t *testing.T) {
	r := newResponder(t, "tok", "v")

	for _, path := range []string{
		"/",
		"/index.html",
		"/admin",
		"/.well-known/",
		"/.well-known/acme-challenge/",
		"/.well-known/acme-challenge/unknown-token",
		"/robots.txt",
	} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			// httptest's recorder cannot be hijacked, so the fallback path runs.
			if rec.Code == http.StatusOK {
				t.Errorf("path %s answered 200; it must not", path)
			}
			if rec.Body.Len() != 0 {
				t.Errorf("path %s leaked a body: %q", path, rec.Body.String())
			}
		})
	}
}

// The token is attacker-controlled input used to build a filesystem path.
func TestChallengePathTraversal(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, ChallengeDir)
	_ = os.MkdirAll(dir, 0o755)
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Responder{Webroot: root}

	for _, path := range []string{
		"/" + ChallengeDir + "/../../secret.txt",
		"/" + ChallengeDir + "/..%2f..%2fsecret.txt",
		"/" + ChallengeDir + "/../secret.txt",
		"/" + ChallengeDir + "/..",
		"/" + ChallengeDir + "/sub/dir/token",
	} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if body := rec.Body.String(); body != "" {
				t.Errorf("traversal returned content: %q", body)
			}
			if rec.Code == http.StatusOK {
				t.Errorf("traversal answered 200")
			}
		})
	}
}

// A plain-HTTP GET addressed to the panel host is 301'd to HTTPS, preserving the
// path and query. Only that host is redirected; everything else stays silent.
func TestPanelHostRedirectsToHTTPS(t *testing.T) {
	r := &Responder{Webroot: t.TempDir(), PanelHost: "panel.example.com", PanelPort: 443}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://panel.example.com/dashboard?x=1", nil)
	r.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "https://panel.example.com/dashboard?x=1" {
		t.Errorf("Location = %q", got)
	}
}

// A non-443 public port is carried into the redirect.
func TestPanelHostRedirectKeepsPort(t *testing.T) {
	r := &Responder{Webroot: t.TempDir(), PanelHost: "panel.example.com", PanelPort: 8443}
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://panel.example.com/", nil))
	if got := rec.Header().Get("Location"); got != "https://panel.example.com:8443/" {
		t.Errorf("Location = %q, want the :8443 authority", got)
	}
}

// The redirect is narrow: the endpoint host, a bogus Host, and non-GET/HEAD
// methods to the panel host all still get nothing (no Location, connection closed).
func TestRedirectIsNarrow(t *testing.T) {
	r := &Responder{Webroot: t.TempDir(), PanelHost: "panel.example.com", PanelPort: 443}

	cases := []struct {
		name, method, host string
	}{
		{"endpoint host", http.MethodGet, "tt.example.com"},
		{"bogus host", http.MethodGet, "evil.example"},
		{"panel host POST", http.MethodPost, "panel.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, "http://"+tc.host+"/", nil)
			r.Handler().ServeHTTP(rec, req)
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("unexpected redirect to %q", loc)
			}
			if rec.Code == http.StatusMovedPermanently {
				t.Error("must not 301")
			}
		})
	}
}

// The ACME challenge is still served over plain HTTP even with a panel host set —
// Let's Encrypt fetches it over http, so it must never be redirected.
func TestChallengeNotRedirected(t *testing.T) {
	const token, keyAuth = "abc123XYZ-_", "abc123XYZ-_.thumb"
	r := newResponder(t, token, keyAuth)
	r.PanelHost, r.PanelPort = "panel.example.com", 443

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://panel.example.com/"+ChallengeDir+"/"+token, nil)
	r.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != keyAuth {
		t.Errorf("challenge over http = %d %q, want 200 %q", rec.Code, rec.Body.String(), keyAuth)
	}
}
