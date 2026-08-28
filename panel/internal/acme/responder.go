// Package acme obtains and renews the two certificates.
package acme

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tt-panel/internal/config"
)

// ChallengeDir is the path segment certbot's --webroot plugin writes under.
const ChallengeDir = ".well-known/acme-challenge"

func logf(format string, a ...any) { log.Printf("[acme] "+format, a...) }

// Responder answers HTTP-01 challenges on :80, redirects plain-HTTP visits to the
// panel over to HTTPS, and answers nothing else.
//
// :80 must be published on BOTH listen IPs, because each hostname's challenge is
// answered on the IP that hostname resolves to.
//
// Only the panel hostname is redirected (PanelHost). Everything else — the
// endpoint hostname, a bare IP, a probe with a bogus Host — still has its
// connection closed, so :80 stays silent except for the two things a legitimate
// caller sends it: an ACME challenge and a browser that typed the panel's name
// without `https://`. The panel already serves its search-engine cover over HTTPS
// and its hostname is public in CT logs, so a stock HTTP→HTTPS redirect for that
// exact name reveals nothing new — and behaving like every ordinary web server
// blends in better than dropping the connection.
type Responder struct {
	Webroot string

	// PanelHost, when set, is the one hostname whose plain-HTTP GET/HEAD requests
	// are 301'd to HTTPS. PanelPort is the public HTTPS port; 443 is elided.
	PanelHost string
	PanelPort int
}

// Handler deliberately does NOT use http.ServeMux.
//
// ServeMux cleans paths and answers `..` with a 307 redirect before any handler
// runs — so `/.well-known/acme-challenge/../../secret.txt` produced a redirect
// body naming `/secret.txt`. No file was served, but it broke the rule that this
// port answers nothing except live challenges and the panel redirect, and the
// redirect fingerprints the server. A plain handler sees the path verbatim.
func (r *Responder) Handler() http.Handler {
	prefix := "/" + ChallengeDir + "/"
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, prefix) {
			r.serveChallenge(w, req)
			return
		}
		if r.redirectToHTTPS(w, req) {
			return
		}
		closeConnection(w, req)
	})
}

// redirectToHTTPS 301s a plain-HTTP navigation addressed to the panel host over
// to HTTPS, preserving the path and query, and reports whether it did. It is
// intentionally narrow: only the panel host (cover), and only GET/HEAD — a
// passphrase must never ride a cleartext POST that we then bounce to HTTPS.
func (r *Responder) redirectToHTTPS(w http.ResponseWriter, req *http.Request) bool {
	if r.PanelHost == "" {
		return false
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.EqualFold(host, r.PanelHost) {
		return false
	}

	authority := r.PanelHost
	if r.PanelPort != 0 && r.PanelPort != 443 {
		authority = net.JoinHostPort(r.PanelHost, itoa(r.PanelPort))
	}
	w.Header().Set("Location", "https://"+authority+req.URL.RequestURI())
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusMovedPermanently)
	return true
}

func (r *Responder) serveChallenge(w http.ResponseWriter, req *http.Request) {
	token := strings.TrimPrefix(req.URL.Path, "/"+ChallengeDir+"/")

	// Tokens are base64url; anything with a separator or dot-dot is an attempt
	// to read outside the webroot, not a challenge.
	if token == "" || token != filepath.Base(token) || strings.ContainsAny(token, `/\`) || token == ".." {
		closeConnection(w, req)
		return
	}

	path := filepath.Join(r.Webroot, ChallengeDir, token)
	body, err := os.ReadFile(path)
	if err != nil {
		// An unknown token is a probe, not a challenge: same treatment.
		closeConnection(w, req)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	_, _ = w.Write(body)
}

// closeConnection drops the connection without a response, the nearest analogue
// to nginx's `return 444`.
func closeConnection(w http.ResponseWriter, _ *http.Request) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// ListenAndServe runs the responder until ctx is cancelled.
func (r *Responder) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           r.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		ErrorLog:          log.New(discard{}, "", 0),
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logf("HTTP-01 responder listening on %s (webroot %s)", addr, r.Webroot)
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// DefaultAddr is the container-side bind for the challenge responder.
func DefaultAddr() string { return ":" + itoa(config.ACMEPort) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
