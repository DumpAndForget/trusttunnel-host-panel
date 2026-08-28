package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"tt-panel/internal/store"
)

const (
	// sessionCookie uses the __Host- prefix, which a browser only honours when the
	// cookie is Secure, has Path=/, and carries no Domain — so it cannot be set or
	// overwritten by a sibling host or over plain HTTP.
	sessionCookie = "__Host-session"

	sessionTTL = 12 * time.Hour

	// defaultAuthFloor is the fixed wall-clock time every authentication response
	// takes. A blind-index miss returns without running Argon2, a hit does not — a
	// clean oracle for "this input is a real passphrase". Padding both to a floor
	// well above the Argon2 cost, plus a dummy Argon2 on the miss path, closes it.
	// 250 ms comfortably exceeds DefaultArgon2 (64 MiB, 3 passes).
	// Overridable per-Server only so tests can shorten it.
	defaultAuthFloor = 250 * time.Millisecond
)

// handleLogin authenticates the passphrase from the search box. Valid → mint a
// session and 302 to the dashboard; anything else → the stock 500, identical to
// every other failure so a wrong phrase is indistinguishable from an unknown
// path. The whole response is padded to authFloor.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx := r.Context()

	// A passphrase can legitimately contain spaces; take the field verbatim and
	// let Normalize (inside Authenticate) canonicalise it.
	phrase := r.PostFormValue("q")

	res, err := s.store.Authenticate(ctx, phrase)
	switch {
	case err != nil:
		// A real error (DB down, decrypt failure). Spend the Argon2 time anyway so
		// the failure is not a faster path than a miss, then fail closed.
		logf("auth error: %v", err)
		s.store.DummyVerify(phrase)
		s.finishAuth(w, start, func() { s.stockError(w, r) })
	case !res.Matched:
		// Miss: no Argon2 ran inside Authenticate, so run the dummy to match a hit.
		s.store.DummyVerify(phrase)
		s.finishAuth(w, start, func() { s.stockError(w, r) })
	default:
		s.grantSession(w, r, res.User.ID, func(setCookie func()) {
			s.finishAuth(w, start, func() {
				setCookie()
				http.Redirect(w, r, "/dashboard", http.StatusFound)
			})
		})
	}
}

// grantSession mints a cookie, records the session (only its HMAC), and hands the
// caller a closure that writes the Set-Cookie header. The closure lets the caller
// place the header inside the timing floor, just before the redirect. On a
// storage failure it falls back to the stock error rather than a cookie with no
// backing row.
func (s *Server) grantSession(w http.ResponseWriter, r *http.Request, userID uuid.UUID, emit func(setCookie func())) {
	value, err := randToken()
	if err != nil {
		logf("session token: %v", err)
		s.stockError(w, r)
		return
	}
	expires := time.Now().Add(sessionTTL)
	if err := s.store.CreateSession(r.Context(), userID, s.sessionMAC(value), expires, s.clientAddr(r).String()); err != nil {
		logf("create session: %v", err)
		s.stockError(w, r)
		return
	}
	emit(func() {
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookie,
			Value:    value,
			Path:     "/",
			Expires:  expires,
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
	})
}

// handleLogout ends the session. It is a mutating form, so it is where CSRF
// protection is enforced: the submitted token must match the one derived from
// the caller's own session cookie. SameSite=Strict already blocks the
// cross-site cookie ride; the token is defence in depth.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, cookieValue string) {
	if !s.csrfOK(r, cookieValue) {
		s.stockError(w, r)
		return
	}
	if err := s.store.DeleteSession(r.Context(), s.sessionMAC(cookieValue)); err != nil {
		logf("delete session: %v", err)
	}
	// Expire the cookie client-side too.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

// sessionUser resolves the request's session cookie to its user, or nil. It hits
// the database only when a cookie is actually present, so an unauthenticated
// flood of interior paths cannot turn into a query flood.
func (s *Server) sessionUser(r *http.Request) *authUser {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	u, err := s.store.SessionUser(r.Context(), s.sessionMAC(c.Value))
	if err != nil || u == nil {
		// A miss is ordinary — an expired, revoked, or forged cookie — and stays
		// silent so an unauthenticated flood cannot write the log. Anything else
		// means the lookup itself failed (database unreachable, pool exhausted),
		// which produces the same stock 500 as a wrong cookie and would otherwise
		// be invisible.
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			logf("session lookup: %v", err)
		}
		return nil
	}
	return &authUser{ID: u.ID, Role: u.Role, cookie: c.Value}
}

// finishAuth pads the response to authFloor, then runs write. Sleeping before the
// write (rather than after) keeps the total server-visible time constant
// regardless of which branch produced the response.
func (s *Server) finishAuth(w http.ResponseWriter, start time.Time, write func()) {
	if d := s.authFloor - time.Since(start); d > 0 {
		time.Sleep(d)
	}
	write()
}

// sessionMAC is HMAC(K_sess, cookie) — the only representation of a session that
// touches the database, so a dump cannot be replayed as a live cookie.
func (s *Server) sessionMAC(cookieValue string) []byte {
	m := hmac.New(sha256.New, s.sessionKey)
	m.Write([]byte(cookieValue))
	return m.Sum(nil)
}

// csrfToken derives a per-session token from the session cookie. It is a signed
// value, not stored: a forger would need K_sess, and it is bound to one session
// so it cannot be lifted from another user.
func (s *Server) csrfToken(cookieValue string) string {
	m := hmac.New(sha256.New, s.sessionKey)
	m.Write([]byte("csrf\x00"))
	m.Write([]byte(cookieValue))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) checkCSRF(cookieValue, submitted string) bool {
	want := s.csrfToken(cookieValue)
	return hmac.Equal([]byte(want), []byte(submitted))
}

// csrfOK is what every mutating handler calls: it parses the form itself rather
// than through PostFormValue, so a request whose BODY never arrived is not
// silently reported as a bad token.
//
// The distinction is not academic. Under shared-ip the panel is reached through
// the endpoint's reverse proxy, and a restart-class reconcile tears that hop down
// mid-request — the body then stops short, ParseForm fails on
// the ReadTimeout, PostFormValue returns "", and the admin gets the stock 500
// with nothing in the log to say the request was never fully received. The
// response stays identical either way (that is the point of the stock error);
// only the log distinguishes them.
func (s *Server) csrfOK(r *http.Request, cookieValue string) bool {
	if err := r.ParseForm(); err != nil {
		logf("%s %s: form body could not be read (%v) — the request did not arrive intact; "+
			"treating as a failed CSRF check", r.Method, r.URL.Path, err)
		return false
	}
	if !s.checkCSRF(cookieValue, r.PostFormValue("csrf_token")) {
		// The token itself is never logged: it is a session-bound secret.
		logf("%s %s: CSRF token mismatch (field present: %t)",
			r.Method, r.URL.Path, r.PostFormValue("csrf_token") != "")
		return false
	}
	return true
}

// authUser is the minimal decrypted identity the handlers need — never the
// passphrase or tunnel credentials.
type authUser struct {
	ID     uuid.UUID
	Role   string
	cookie string
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// newNonce returns a per-response CSP nonce. URL-safe base64 (no '+' or '/') is
// deliberate: those characters are valid in a CSP nonce but html/template escapes
// '+' to &#43; inside an attribute, which would make the rendered style nonce and
// the CSP header nonce differ. The '-'/'_' alphabet renders verbatim in both.
func newNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
