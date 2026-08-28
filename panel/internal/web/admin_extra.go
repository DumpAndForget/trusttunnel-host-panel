package web

import (
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"tt-panel/internal/config"
)

// --- IP rules ---

func (s *Server) handleRulesList(w http.ResponseWriter, r *http.Request, user *authUser) {
	rules, err := s.store.ListIPRules(r.Context())
	if err != nil {
		logf("list rules: %v", err)
		s.stockError(w, r)
		return
	}
	rows := make([]ruleRow, len(rules))
	for i, rule := range rules {
		rows[i] = ruleRow{
			ID: rule.ID.String(), CIDR: rule.CIDR, Action: rule.Action,
			First: i == 0, Last: i == len(rules)-1,
		}
	}
	s.renderTemplate(w, rulesTmpl, http.StatusOK, rulesData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "rules",
		Pending: s.pendingChanges(r), Held: s.applyHeld(), Rules: rows,
		// These rules run before the endpoint separates tunnel traffic from panel
		// traffic, so under shared-ip a deny reaches this page too.
		SharedIP: s.cfg.Topology.Shared(),
	})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	cidr := r.PostFormValue("cidr")
	action := r.PostFormValue("action")
	if err := s.store.CreateIPRule(r.Context(), cidr, action); err != nil {
		// A bad CIDR or action is operator error, not a server fault, but the cover
		// design has only the one error surface — re-render the list, which is the
		// least surprising outcome. The invalid rule simply is not added.
		logf("create rule (%q %q): %v", action, cidr, err)
		http.Redirect(w, r, "/admin/rules", http.StatusFound)
		return
	}
	actor := user.ID
	_ = s.store.Audit(r.Context(), &actor, "rule.create", fmt.Sprintf("%s %s", action, cidr))
	// rules.toml changed → restart-class: debounced under dual-ip, held for an
	// explicit Apply under shared-ip. The rules page's banner is where that
	// shows up.
	s.triggerReconcile()
	http.Redirect(w, r, "/admin/rules", http.StatusFound)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	id, err := uuid.Parse(r.PostFormValue("id"))
	if err != nil {
		s.stockError(w, r)
		return
	}
	if err := s.store.DeleteIPRule(r.Context(), id); err != nil {
		logf("delete rule %s: %v", id, err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	_ = s.store.Audit(r.Context(), &actor, "rule.delete", "rule "+id.String())
	s.triggerReconcile()
	http.Redirect(w, r, "/admin/rules", http.StatusFound)
}

func (s *Server) handleMoveRule(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	id, err := uuid.Parse(r.PostFormValue("id"))
	if err != nil {
		s.stockError(w, r)
		return
	}
	up := r.PostFormValue("dir") == "up"
	if err := s.store.MoveIPRule(r.Context(), id, up); err != nil {
		logf("move rule %s: %v", id, err)
		s.stockError(w, r)
		return
	}
	// Order affects rules.toml, which is a restart-class file.
	s.triggerReconcile()
	http.Redirect(w, r, "/admin/rules", http.StatusFound)
}

// --- audit log ---

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, user *authUser) {
	entries, err := s.store.ListAudit(r.Context(), 200)
	if err != nil {
		logf("list audit: %v", err)
		s.stockError(w, r)
		return
	}
	rows := make([]auditRow, len(entries))
	for i, e := range entries {
		actor := "system"
		if e.Actor != nil {
			actor = e.Actor.String()[:8]
		}
		rows[i] = auditRow{
			At: e.At.UTC().Format("2006-01-02 15:04:05"), Actor: actor,
			Action: e.Action, Detail: e.Detail,
		}
	}
	s.renderTemplate(w, auditTmpl, http.StatusOK, auditData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "audit", Entries: rows,
	})
}

// --- status ---

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, user *authUser) {
	rows := []statusRow{
		{Label: "Panel hostname", Value: s.cfg.PanelHostname},
		{Label: "Panel address", Value: fmt.Sprintf("%s (container :%d)", s.cfg.PanelListen, config.PanelTLSPort)},
		{Label: "Endpoint hostname", Value: s.cfg.TTHostname},
		{Label: "Endpoint address", Value: fmt.Sprintf("%s (container :%d)", s.cfg.TTListen, config.EndpointPort)},
	}
	if s.status != nil {
		for _, kv := range s.status.StatusRows(r.Context()) {
			rows = append(rows, statusRow{Label: kv[0], Value: kv[1]})
		}
	}
	s.renderTemplate(w, statusTmpl, http.StatusOK, statusData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "status", Rows: rows,
	})
}

// --- apply now ---

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	// Return to whichever admin page showed the banner. It says which one in a
	// hidden field, mapped here through a fixed table — the value reaches a
	// Location header (or the wait page's meta refresh), so nothing from the
	// request may become a redirect target unchecked, and an unknown value simply
	// falls back to the users list.
	//
	// The field is necessary because Referer is not available: the panel sets
	// Referrer-Policy: no-referrer, so a Referer-based guess is always the
	// fallback — which is how Apply from the rules page used to land on Users.
	back := "/admin/users"
	if r.PostFormValue("from") == "rules" {
		back = "/admin/rules"
	}
	s.reconcileNowThenRespond(w, r, back)
}
