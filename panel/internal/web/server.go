// Package web serves the panel with a search-engine cover page.
// Every non-matching request returns the identical 500, so no requests reveal the panel exists.
package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"tt-panel/internal/config"
	"tt-panel/internal/netcheck"
	"tt-panel/internal/store"
)

func logf(format string, a ...any) { log.Printf("[panel] "+format, a...) }

// Store is the data layer (interface for testability).
type Store interface {
	Authenticate(ctx context.Context, passphrase string) (store.AuthResult, error)
	DummyVerify(passphrase string)
	CreateSession(ctx context.Context, userID uuid.UUID, tokenMAC []byte, expiresAt time.Time, ip string) error
	SessionUser(ctx context.Context, tokenMAC []byte) (*store.User, error)
	DeleteSession(ctx context.Context, tokenMAC []byte) error
	SweepExpiredSessions(ctx context.Context) (int64, error)

	// Admin.
	ListUsers(ctx context.Context) ([]*store.User, error)
	GetUser(ctx context.Context, id uuid.UUID) (*store.User, error)
	ProvisionUser(ctx context.Context, role, label string) (store.Provisioned, error)
	Revoke(ctx context.Context, id uuid.UUID) error
	IsLastActiveAdmin(ctx context.Context, id uuid.UUID) (bool, error)
	RegeneratePassphrase(ctx context.Context, id uuid.UUID) (string, error)
	RegenerateTunnelCredentials(ctx context.Context, id uuid.UUID) (username, password string, err error)
	ListIPRules(ctx context.Context) ([]store.IPRule, error)
	CreateIPRule(ctx context.Context, cidr, action string) error
	DeleteIPRule(ctx context.Context, id uuid.UUID) error
	MoveIPRule(ctx context.Context, id uuid.UUID, up bool) error
	ListAudit(ctx context.Context, limit int) ([]store.AuditEntry, error)
	Audit(ctx context.Context, actor *uuid.UUID, action, detail string) error

	// Endpoint settings.
	LoadEndpointSettings(ctx context.Context) (map[string]string, error)
	LoadPendingEndpointSettings(ctx context.Context) (map[string]string, error)
	SetEndpointSettingActive(ctx context.Context, name, value string) error
	StageEndpointSetting(ctx context.Context, name, value string) error
	ClearEndpointSettingPending(ctx context.Context, name string) error
	PromotePendingEndpointSettings(ctx context.Context) error
	DiscardPendingEndpointSettings(ctx context.Context) error
}

// Reconciler applies database changes; Trigger coalesces, ReconcileNow applies now.
type Reconciler interface {
	Trigger()
	ReconcileNow(ctx context.Context) error
	Pending(ctx context.Context) (bool, error)
}

// StatusSource contributes live rows to the Status page (optional).
type StatusSource interface {
	StatusRows(ctx context.Context) [][2]string
}

type Server struct {
	cfg        *config.Config
	certs      *CertReloader
	store      Store
	sessionKey []byte
	rec        Reconciler
	status     StatusSource
	authFloor  time.Duration

	// Separate limiter per listener (public and break-glass).
	limiters map[listenerKind]*ipLimiter

	gateway netip.Addr

	warnOnce sync.Once
	xffOnce  sync.Once
}

func New(cfg *config.Config, certPath, keyPath string, st Store, sessionKey []byte, rec Reconciler, status StatusSource) (*Server, error) {
	certs, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	gw, ok := netcheck.DefaultGatewayV4("")
	if !ok {
		logf("could not determine the default gateway; source-address checking is degraded")
	}
	return &Server{
		cfg:        cfg,
		certs:      certs,
		store:      st,
		sessionKey: sessionKey,
		rec:        rec,
		status:     status,
		gateway:    gw,
		authFloor:  defaultAuthFloor,
		// ~5 req/s, burst 15 per IP. Separate limiters so break-glass stays responsive.
		limiters: map[listenerKind]*ipLimiter{
			listenerPublic:     newIPLimiter(rate.Every(200*time.Millisecond), 15),
			listenerBreakGlass: newIPLimiter(rate.Every(200*time.Millisecond), 15),
		},
	}, nil
}

// limiterFor returns the bucket set for the listener that served r.
func (s *Server) limiterFor(r *http.Request) *ipLimiter {
	if l := s.limiters[listenerOf(r)]; l != nil {
		return l
	}
	return s.limiters[listenerPublic]
}

// ListenAndServe binds the panel's listeners and blocks until ctx is cancelled or
// one of them fails.
//
// dual-ip: one TLS listener on the container-side panel port, published at
// PANEL_LISTEN_IP:PANEL_LISTEN_PORT by Docker.
//
// shared-ip: the same TLS listener — now published on 127.0.0.1 as the
// break-glass door — plus a cleartext HTTP/1.1 origin on loopback for the
// endpoint's reverse proxy to forward to. Same mux, same sessions, same CSRF;
// the only difference is who terminated the TLS.
func (s *Server) ListenAndServe(ctx context.Context) error {
	go s.janitor(ctx)

	tlsKind := listenerPublic
	if s.cfg.Topology.Shared() {
		tlsKind = listenerBreakGlass
	}

	tlsSrv := s.newHTTPServer(config.PanelTLSPort, tlsKind)
	tlsSrv.TLSConfig = &tls.Config{
		GetCertificate: s.certs.GetCertificate,
		MinVersion:     tls.VersionTLS12,
	}

	servers := []*http.Server{tlsSrv}
	var originSrv *http.Server
	if s.cfg.Topology.Shared() {
		originSrv = s.newHTTPServer(config.PanelOriginPort, listenerPublic)
		// Loopback explicitly, never :port. The origin speaks cleartext, so a bind
		// on the container's routable address would expose the panel — session
		// cookies included — to anything else on the Docker network, and would
		// survive a careless future edit to the compose port list.
		originSrv.Addr = fmt.Sprintf("127.0.0.1:%d", config.PanelOriginPort)
		servers = append(servers, originSrv)
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, srv := range servers {
			_ = srv.Shutdown(shutdownCtx)
		}
	}()

	// Buffered by the number of listeners: a failing listener must be able to
	// report and exit even if nobody is reading yet, or shutdown blocks on it.
	errc := make(chan error, len(servers))

	if originSrv != nil {
		logf("origin listening on %s (cleartext, for the endpoint's reverse proxy), serving %s",
			originSrv.Addr, s.cfg.PanelHostname)
		go func() { errc <- originSrv.ListenAndServe() }()
	}

	if s.cfg.Topology.Shared() {
		logf("break-glass listening on :%d (publish on 127.0.0.1 only; reach it with "+
			"ssh -L %d:127.0.0.1:%d)", config.PanelTLSPort, config.PanelTLSPort, config.PanelTLSPort)
	} else {
		logf("listening on :%d (public %s), serving %s",
			config.PanelTLSPort, s.cfg.PanelListen, s.cfg.PanelHostname)
	}
	go func() { errc <- tlsSrv.ListenAndServeTLS("", "") }()

	// The first listener to fail decides the outcome. A dead origin listener means
	// the panel is unreachable publicly, and a dead break-glass listener means it
	// is unrecoverable — neither is a state to keep running in silently.
	err := <-errc
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// newHTTPServer builds a listener with the shared timeout policy, tagging every
// request with the listener that accepted it.
func (s *Server) newHTTPServer(port int, kind listenerKind) *http.Server {
	return &http.Server{
		Addr: fmt.Sprintf(":%d", port),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.route(w, withListener(r, kind))
		}),
		// Slowloris protection. nginx would have absorbed this for us; running
		// net/http directly means setting it ourselves.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(discard{}, "", 0), // handshake noise from probes
	}
}

// janitor periodically evicts stale rate-limit buckets and expired session rows.
// Session expiry is already enforced at read time, so the sweep is hygiene, not a
// boundary.
func (s *Server) janitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, l := range s.limiters {
				l.sweep()
			}
			if n, err := s.store.SweepExpiredSessions(ctx); err != nil {
				logf("session sweep: %v", err)
			} else if n > 0 {
				logf("swept %d expired session(s)", n)
			}
		}
	}
}

// route is the single entry point. It applies security headers and the rate
// limit to every request, then dispatches. Only GET / and the login POST are
// public; every interior route requires a session, and anything unmatched is the
// stock 500.
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	nonce := newNonce()
	s.setSecurityHeaders(w, nonce)
	r = r.WithContext(context.WithValue(r.Context(), nonceKey, nonce))

	if lim := s.limiterFor(r); !lim.allow(s.clientAddr(r)) {
		if lim.shouldLogDeny() {
			logf("rate limit tripped on the %s listener for %s (throttled to one line per %s)",
				listenerOf(r), s.clientAddr(r), denyLogInterval)
		}
		s.stockError(w, r)
		return
	}

	if r.URL.Path == "/" {
		switch r.Method {
		case http.MethodGet:
			s.observeClient(r)
			s.renderTemplate(w, coverTmpl, http.StatusOK, coverData{Nonce: nonce})
		case http.MethodPost:
			s.handleLogin(w, r)
		default:
			s.stockError(w, r)
		}
		return
	}

	// Interior routes: a valid session is required, and the DB is only touched
	// when a session cookie is actually present (see sessionUser).
	user := s.sessionUser(r)
	if user == nil {
		s.stockError(w, r)
		return
	}
	s.routeAuthed(w, r, user)
}

// routeAuthed dispatches requests that carry a valid session. The /admin/*
// subtree additionally requires the admin role; a plain user session there gets
// the same stock 500 as any unknown path, so the admin surface is not even
// discoverable to a non-admin.
func (s *Server) routeAuthed(w http.ResponseWriter, r *http.Request, user *authUser) {
	if r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/") {
		if user.Role != store.RoleAdmin {
			s.stockError(w, r)
			return
		}
		s.routeAdmin(w, r, user)
		return
	}

	switch {
	case r.URL.Path == "/dashboard" && r.Method == http.MethodGet:
		if user.Role == store.RoleAdmin {
			http.Redirect(w, r, "/admin/users", http.StatusFound)
			return
		}
		// A non-admin lands on their own connection profile (QR + deep link).
		s.handleUserView(w, r, user)
	case r.URL.Path == "/logout" && r.Method == http.MethodPost:
		s.handleLogout(w, r, user.cookie)
	default:
		s.stockError(w, r)
	}
}

type ctxKey int

const nonceKey ctxKey = iota

func nonceFrom(r *http.Request) string {
	n, _ := r.Context().Value(nonceKey).(string)
	return n
}

// setSecurityHeaders applies a strict, self-contained-page CSP plus the hardening
// headers. default-src 'none' means nothing loads unless explicitly
// allowed; only same-origin form posts, data: images (the blank favicon), and the
// nonce'd inline <style> are. There is no script-src because there is no script.
func (s *Server) setSecurityHeaders(w http.ResponseWriter, nonce string) {
	h := w.Header()
	h.Set("Content-Security-Policy",
		"default-src 'none'; style-src 'nonce-"+nonce+"'; img-src data:; "+
			"form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	// HSTS: the panel is HTTPS-only. Two years, but deliberately WITHOUT
	// includeSubDomains or preload — the panel lives on its own subdomain and must
	// not pin HSTS onto the base domain (which also carries the tt host and
	// whatever else the operator runs there).
	h.Set("Strict-Transport-Security", "max-age=63072000")
}

// renderTemplate writes a template with the given status and the fixed HTML
// content type. A template execution failure can only be logged — by then the
// status is committed — and cannot happen with our static templates and escaped
// data, but it is not silently swallowed.
func (s *Server) renderTemplate(w http.ResponseWriter, t *template.Template, status int, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.Execute(w, data); err != nil {
		logf("render %s: %v", t.Name(), err)
	}
}

// stockError is the one failure response: an identical 500 for a wrong passphrase,
// an unknown path, an unauthenticated interior request, or a tripped limiter.
func (s *Server) stockError(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, errorTmpl, http.StatusInternalServerError, errorData{Nonce: nonceFrom(r)})
}

func (s *Server) observeClient(r *http.Request) {
	// Under shared-ip a loopback peer on the public listener is the endpoint's
	// reverse-proxy hop, which is correct and expected — the userland-proxy advice
	// would be actively misleading there. The forwarded-header warning in
	// clientAddr covers the case that actually matters. The check stays live for
	// the tunnel path, which is still supposed to see real addresses, and for the
	// break-glass listener.
	if s.cfg.Topology.Shared() && listenerOf(r) == listenerPublic {
		return
	}
	addr := s.clientAddr(r)
	if !netcheck.LooksProxied(addr, s.gateway) {
		return
	}
	s.warnOnce.Do(func() {
		logf("WARNING: client address is %s — %s", addr, netcheck.Advice)
	})
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
