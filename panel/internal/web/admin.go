package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"tt-panel/internal/store"
)

// routeAdmin dispatches the admin subtree. The caller (routeAuthed) has already
// confirmed the session belongs to an admin, so every handler here can assume it.
func (s *Server) routeAdmin(w http.ResponseWriter, r *http.Request, user *authUser) {
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	switch p := r.URL.Path; {
	case p == "/admin/users" && get:
		s.handleUsersList(w, r, user)
	case p == "/admin/users" && post:
		s.handleCreateUser(w, r, user)
	case p == "/admin/users/detail" && get:
		s.handleUserDetail(w, r, user)
	case p == "/admin/users/revoke" && post:
		s.handleRevokeUser(w, r, user)
	case p == "/admin/users/regen-passphrase" && post:
		s.handleRegenPassphrase(w, r, user)
	case p == "/admin/users/regen-credentials" && post:
		s.handleRegenCredentials(w, r, user)

	case p == "/admin/rules" && get:
		s.handleRulesList(w, r, user)
	case p == "/admin/rules" && post:
		s.handleCreateRule(w, r, user)
	case p == "/admin/rules/delete" && post:
		s.handleDeleteRule(w, r, user)
	case p == "/admin/rules/move" && post:
		s.handleMoveRule(w, r, user)

	case p == "/admin/settings" && get:
		s.handleSettings(w, r, user)
	case p == "/admin/settings" && post:
		s.handleSaveSettings(w, r, user)
	case p == "/admin/settings/apply" && post:
		s.handleApplySettings(w, r, user)
	case p == "/admin/settings/discard" && post:
		s.handleDiscardSettings(w, r, user)

	case p == "/admin/audit" && get:
		s.handleAudit(w, r, user)
	case p == "/admin/status" && get:
		s.handleStatus(w, r, user)
	case p == "/admin/apply" && post:
		s.handleApply(w, r, user)

	default:
		s.stockError(w, r)
	}
}

// pendingChanges reports whether a reconcile is owed, for the "apply now" banner.
// Errors are swallowed to false: the banner is advisory, and a transient read
// failure must not turn an admin page into a 500.
func (s *Server) pendingChanges(r *http.Request) bool {
	if s.rec == nil {
		return false
	}
	pending, err := s.rec.Pending(r.Context())
	if err != nil {
		logf("pending check: %v", err)
		return false
	}
	return pending
}

// applyHeld reports whether a pending restart-class change waits for an explicit
// Apply rather than for the reconciler's debounce. It is the web tier's read of
// the same topology rule the reconciler enforces (reconcile.Config.HoldRestarts):
// under shared-ip a restart takes the panel down with the tunnel, so it is the
// operator's to schedule. The banner must say which regime it is in, or it
// describes an apply that is never coming.
func (s *Server) applyHeld() bool { return s.cfg.Topology.Shared() }

// userRow is the display projection of a user for the list. It deliberately omits
// the tunnel credentials and carries no passphrase material — those are never
// rendered after creation.
type userRow struct {
	ID       string
	Label    string
	Role     string
	Created  string
	LastSeen string
	Revoked  bool
}

func (s *Server) handleUsersList(w http.ResponseWriter, r *http.Request, user *authUser) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		logf("list users: %v", err)
		s.stockError(w, r)
		return
	}
	rows := make([]userRow, len(users))
	for i, u := range users {
		label := u.Label
		if label == "" {
			label = "(unnamed)"
		}
		rows[i] = userRow{
			ID:       u.ID.String(),
			Label:    label,
			Role:     u.Role,
			Created:  u.CreatedAt.UTC().Format("2006-01-02"),
			LastSeen: humanLastSeen(u.LastSeenAt),
			Revoked:  u.Revoked,
		}
	}
	s.renderTemplate(w, usersTmpl, http.StatusOK, usersData{
		Nonce:   nonceFrom(r),
		CSRF:    s.csrfToken(user.cookie),
		Nav:     "users",
		Pending: s.pendingChanges(r),
		Held:    s.applyHeld(),
		Users:   rows,
	})
}

// handleUserDetail shows one user and its per-user actions (regenerate, revoke).
func (s *Server) handleUserDetail(w http.ResponseWriter, r *http.Request, user *authUser) {
	id, err := uuid.Parse(r.URL.Query().Get("id"))
	if err != nil {
		s.stockError(w, r)
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		s.stockError(w, r)
		return
	}
	label := u.Label
	if label == "" {
		label = "(unnamed)"
	}
	status := "active"
	if u.Revoked {
		status = "revoked"
	}
	// The last active admin cannot be revoked (store.ErrLastAdmin); hide the
	// control and say why rather than offer a button that always fails.
	lastAdmin, err := s.store.IsLastActiveAdmin(r.Context(), id)
	if err != nil {
		logf("last-admin check %s: %v", id, err)
		s.stockError(w, r)
		return
	}
	s.renderTemplate(w, userDetailTmpl, http.StatusOK, userDetailData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "users",
		ID: u.ID.String(), Label: label, Role: u.Role, Status: status,
		LastAdmin: lastAdmin,
	})
}

// handleCreateUser mints a user and shows its one-time secrets. The passphrase
// and tunnel password appear on exactly this response and are never recoverable
// afterwards, so it renders them inline rather than redirecting.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	label := strings.TrimSpace(r.PostFormValue("label"))

	p, err := s.store.ProvisionUser(r.Context(), store.RoleUser, label)
	if err != nil {
		logf("provision user: %v", err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	if err := s.store.Audit(r.Context(), &actor, "user.create", "created user "+p.UserID.String()); err != nil {
		logf("audit user.create: %v", err)
	}
	// A new client changes credentials.toml, which is restart-class. Under dual-ip
	// the reconciler applies it one debounce later. Under shared-ip that restart
	// would land on this admin's next click, so it is held for an explicit Apply
	// and the banner below says so.
	s.triggerReconcile()

	if label == "" {
		label = "(unnamed)"
	}
	s.renderTemplate(w, userCreatedTmpl, http.StatusOK, userCreatedData{
		Nonce:      nonceFrom(r),
		CSRF:       s.csrfToken(user.cookie),
		Nav:        "users",
		Pending:    s.pendingChanges(r),
		Held:       s.applyHeld(),
		Label:      label,
		Passphrase: p.Passphrase,
		TTUsername: p.TTUsername,
		TTPassword: p.TTPassword,
	})
}

// handleRegenPassphrase issues a new panel passphrase and shows it once.
func (s *Server) handleRegenPassphrase(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	id, err := uuid.Parse(r.PostFormValue("id"))
	if err != nil {
		s.stockError(w, r)
		return
	}
	passphrase, err := s.store.RegeneratePassphrase(r.Context(), id)
	if err != nil {
		logf("regen passphrase %s: %v", id, err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	if err := s.store.Audit(r.Context(), &actor, "user.regen-passphrase", "user "+id.String()); err != nil {
		logf("audit user.regen-passphrase: %v", err)
	}
	// The passphrase never touches config, so no reconcile is needed. Pending is
	// still reported: an unrelated change may be waiting, and this page is as good
	// a place as any to keep saying so.
	s.renderTemplate(w, secretTmpl, http.StatusOK, secretData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "users",
		Pending: s.pendingChanges(r), Held: s.applyHeld(),
		Title:   "New passphrase",
		Warning: "Shown once and not recoverable. The old passphrase and any open session are now invalid.",
		Items:   []secretItem{{Label: "Panel passphrase", Value: passphrase, Big: true}},
	})
}

// handleRegenCredentials issues new tunnel credentials, warns about the now-stale
// QR code, and applies (a credentials change needs a restart).
func (s *Server) handleRegenCredentials(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	id, err := uuid.Parse(r.PostFormValue("id"))
	if err != nil {
		s.stockError(w, r)
		return
	}
	ttUser, ttPass, err := s.store.RegenerateTunnelCredentials(r.Context(), id)
	if err != nil {
		logf("regen credentials %s: %v", id, err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	if err := s.store.Audit(r.Context(), &actor, "user.regen-credentials", "user "+id.String()); err != nil {
		logf("audit user.regen-credentials: %v", err)
	}
	// credentials.toml changed → restart-class: debounced under dual-ip, held for
	// an explicit Apply under shared-ip.
	s.triggerReconcile()

	s.renderTemplate(w, secretTmpl, http.StatusOK, secretData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "users",
		Pending: s.pendingChanges(r), Held: s.applyHeld(),
		Title:   "New tunnel credentials",
		Warning: "Shown once. This invalidates the user's previous QR code and deep link — re-share the new configuration.",
		Items: []secretItem{
			{Label: "Tunnel username", Value: ttUser},
			{Label: "Tunnel password", Value: ttPass},
		},
	})
}

// handleRevokeUser revokes a user and applies immediately. Revocation must drop
// the live tunnel now, not after a debounce window, so it bypasses the coalescing
// path.
func (s *Server) handleRevokeUser(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	id, err := uuid.Parse(r.PostFormValue("id"))
	if err != nil {
		s.stockError(w, r)
		return
	}

	if err := s.store.Revoke(r.Context(), id); err != nil {
		// Refusing the last admin is a normal outcome, not a fault: the UI already
		// hides the control, so reaching here means a stale page or a forged POST.
		// Bounce back to the detail page, which explains why it is not offered.
		if errors.Is(err, store.ErrLastAdmin) {
			logf("revoke %s refused: last active admin", id)
			http.Redirect(w, r, "/admin/users/detail?id="+url.QueryEscape(id.String()), http.StatusFound)
			return
		}
		logf("revoke %s: %v", id, err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	if err := s.store.Audit(r.Context(), &actor, "user.revoke", "revoked user "+id.String()); err != nil {
		logf("audit user.revoke: %v", err)
	}
	// Immediate: remove from credentials.toml and restart now, but only after the
	// response is on the wire (see reconcileNowThenRespond).
	s.reconcileNowThenRespond(w, r, "/admin/users")
}

// triggerReconcile asks the reconciler to apply pending changes after its
// debounce. No-op when no reconciler is wired (handler tests).
//
// Whether the trigger actually restarts anything is the reconciler's decision,
// not the handler's: under shared-ip it applies a SIGHUP-class change and holds a
// restart-class one for Apply (reconcile.Config.HoldRestarts). Handlers call this
// unconditionally so there is exactly one place that knows the rule.
func (s *Server) triggerReconcile() {
	if s.rec != nil {
		s.rec.Trigger()
	}
}

// reconcileApplyTimeout bounds a synchronous apply. Generous: it covers rendering,
// the validation probe, and an endpoint restart.
const reconcileApplyTimeout = 60 * time.Second

// applyWaitSeconds is how long the interim page counts down before it navigates
// itself back to the panel. It must match the three 15s in applyWaitHTML, which
// is where the waiting actually happens — this constant exists for the tests and
// for anyone reading the handler rather than the template.
const applyWaitSeconds = 15

// reconcileNowThenRespond responds FIRST and applies afterwards, bypassing the
// debounce. Used by revocation and by the explicit apply actions.
//
// The order is the point. A restart-class apply terminates every connection the
// endpoint is carrying — and under shared-ip the panel is one of them, so the
// restart tears down the very connection this response is travelling on. Writing
// and flushing first means the admin sees the page that confirms what they did,
// instead of a connection reset that leaves them guessing whether it took effect.
//
// What that page is depends on the topology, because a redirect only rescues the
// response — not the request it asks the browser to make next:
//
//	dual-ip    the panel keeps its own address and never goes down, so the
//	           browser follows the 302 immediately and lands on the page it
//	           expects. Nothing to wait for.
//	shared-ip  the endpoint is the panel's front door. A 302 sends the browser
//	           straight into the restart it just triggered, and the confirmation
//	           page is replaced by a connection error ("Hmm. We're having trouble
//	           finding that site") that says nothing about whether the change
//	           took. The wait page holds the browser for applyWaitSeconds and
//	           navigates to `to` afterwards, with no server involved in between.
//
// A failure is logged but not surfaced: the database is already updated (a
// revoked user is revoked, their sessions gone), and the drift tick re-applies
// the config shortly.
func (s *Server) reconcileNowThenRespond(w http.ResponseWriter, r *http.Request, to string) {
	if s.cfg.Topology.Shared() {
		s.writeApplyWait(w, r, to)
	} else {
		http.Redirect(w, r, to, http.StatusFound)
	}
	if s.rec == nil {
		return
	}
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	// Detach from the request context. The teardown described above cancels
	// r.Context(), which would abort the reconcile partway through — quite
	// possibly after the files are written and before the endpoint is signalled,
	// which is the one intermediate state worth avoiding.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), reconcileApplyTimeout)
	defer cancel()
	if err := s.rec.ReconcileNow(ctx); err != nil {
		logf("apply: %v", err)
	}
}

// writeApplyWait sends the interim "applying" page (applyWaitHTML) as a complete
// HTTP message before the caller signals the restart.
//
// It renders into a buffer to set an explicit Content-Length, which the rest of
// the panel leaves to net/http. That matters only here: flushing before the
// handler returns puts the response in chunked encoding, and the restart kills
// the connection before the terminating chunk — a truncated message the browser
// is entitled to treat as a failed load rather than a page. With a Content-Length
// the document is provably whole the moment it is flushed, and the reset that
// follows lands on a connection with nothing outstanding on it.
//
// A render failure falls back to the redirect: worse UX, same correctness, and it
// cannot happen with a static template and a caller-chosen path.
//
// This is the response to the apply POST, so the wait page sits at that URL until
// the refresh navigates away. Reloading during those seconds re-posts (behind the
// browser's confirmation) — acceptable for a window this short, and every apply
// action is idempotent enough to survive it: a second apply of the same state
// renders the same files and skips the restart.
func (s *Server) writeApplyWait(w http.ResponseWriter, r *http.Request, next string) {
	var buf bytes.Buffer
	if err := applyWaitTmpl.Execute(&buf, applyWaitData{Nonce: nonceFrom(r), Next: next}); err != nil {
		logf("render applywait: %v", err)
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(buf.Bytes()); err != nil {
		logf("write applywait: %v", err)
	}
}

func humanLastSeen(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04")
}
