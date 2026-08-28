package web

import (
	"net/http"

	"tt-panel/internal/settings"
)

// effectiveSetting returns the setting's active-effective value: the active
// database override if present, otherwise the resolved default.
func (s *Server) effectiveSetting(active, defaults map[string]string, name string) string {
	if v, ok := active[name]; ok {
		return v
	}
	return defaults[name]
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, user *authUser) {
	active, err := s.store.LoadEndpointSettings(r.Context())
	if err != nil {
		logf("load settings: %v", err)
		s.stockError(w, r)
		return
	}
	pending, err := s.store.LoadPendingEndpointSettings(r.Context())
	if err != nil {
		logf("load pending settings: %v", err)
		s.stockError(w, r)
		return
	}
	defaults := settings.DefaultsWith(s.cfg.EndpointSettingDefaults())

	rows := make([]settingRow, 0, len(settings.Defs))
	for _, d := range settings.Defs {
		cur := s.effectiveSetting(active, defaults, d.Name)
		row := settingRow{
			Name: d.Name, Label: d.Label, Help: d.Help, Warn: d.Warn,
			Critical: d.Critical(), Value: cur,
		}
		switch d.Kind {
		case settings.KindBool:
			row.Control, row.Checked = "bool", settings.BoolValue(cur)
		case settings.KindInt:
			row.Control, row.Min, row.Max = "int", d.Min, d.Max
		case settings.KindEnum:
			row.Control, row.Options = "enum", d.Options
		case settings.KindPath:
			row.Control = "path"
		case settings.KindList:
			row.Control = "list"
		}
		if pv, ok := pending[d.Name]; ok {
			row.HasPending, row.Pending = true, pv
		}
		rows = append(rows, row)
	}

	topologyNote := "The panel has its own address; an endpoint restart does not interrupt it."
	if s.cfg.Topology.Shared() {
		topologyNote = "The panel is served by the endpoint on the shared address, " +
			"so applying a 🔴 setting briefly takes this page offline with it."
	}

	s.renderTemplate(w, settingsTmpl, http.StatusOK, settingsData{
		Nonce: nonceFrom(r), CSRF: s.csrfToken(user.cookie), Nav: "settings",
		HasPending: len(pending) > 0, Rows: rows,
		Topology: string(s.cfg.Topology), TopologyNote: topologyNote,
	})
}

// handleSaveSettings validates each field and routes it: a non-critical change
// (allowed_sni) is written active and applied via SIGHUP; a critical change is
// staged as a pending value that the reconciler cannot see until it is applied.
// If any field fails validation, nothing is saved.
func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	ctx := r.Context()
	active, err := s.store.LoadEndpointSettings(ctx)
	if err != nil {
		logf("load settings: %v", err)
		s.stockError(w, r)
		return
	}
	pending, err := s.store.LoadPendingEndpointSettings(ctx)
	if err != nil {
		logf("load pending settings: %v", err)
		s.stockError(w, r)
		return
	}
	defaults := settings.DefaultsWith(s.cfg.EndpointSettingDefaults())

	// Validate everything first so a bad field aborts the whole save (no partial).
	type change struct {
		def   settings.Def
		value string
	}
	var changes []change
	for _, d := range settings.Defs {
		clean, err := d.Validate(r.PostFormValue(d.Name))
		if err != nil {
			// Invalid input (only reachable for free-text path/list — number/enum
			// are constrained by the control). Abort without saving anything.
			logf("settings save rejected: %v", err)
			http.Redirect(w, r, "/admin/settings", http.StatusFound)
			return
		}
		if clean != s.effectiveSetting(active, defaults, d.Name) {
			changes = append(changes, change{d, clean})
		} else if _, staged := pending[d.Name]; staged {
			// Reverted to the active value while a pending edit existed — drop it.
			if err := s.store.ClearEndpointSettingPending(ctx, d.Name); err != nil {
				logf("clear pending %s: %v", d.Name, err)
			}
		}
	}

	sighup := false
	for _, c := range changes {
		if c.def.Critical() {
			if err := s.store.StageEndpointSetting(ctx, c.def.Name, c.value); err != nil {
				logf("stage %s: %v", c.def.Name, err)
				s.stockError(w, r)
				return
			}
		} else {
			if err := s.store.SetEndpointSettingActive(ctx, c.def.Name, c.value); err != nil {
				logf("set %s: %v", c.def.Name, err)
				s.stockError(w, r)
				return
			}
			sighup = true
		}
		actor := user.ID
		_ = s.store.Audit(ctx, &actor, "endpoint.setting", c.def.Name+" ("+classLabel(c.def)+")")
	}
	if sighup {
		// allowed_sni → hosts.toml → SIGHUP, live tunnels survive. Applies at once
		// in BOTH topologies: the hold is about restarts, and a SIGHUP costs no
		// connection — not the tunnels, not this panel session.
		s.triggerReconcile()
	}
	http.Redirect(w, r, "/admin/settings", http.StatusFound)
}

// handleApplySettings promotes the staged settings and restarts the endpoint.
func (s *Server) handleApplySettings(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	if err := s.store.PromotePendingEndpointSettings(r.Context()); err != nil {
		logf("promote settings: %v", err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	_ = s.store.Audit(r.Context(), &actor, "endpoint.setting.apply", "applied staged endpoint settings")
	// Restart — terminates live connections, this admin's included under
	// shared-ip, so the response goes out before the signal (and under shared-ip
	// that response is the wait page, since the redirect's next request would
	// arrive while the endpoint is down).
	s.reconcileNowThenRespond(w, r, "/admin/settings")
}

func (s *Server) handleDiscardSettings(w http.ResponseWriter, r *http.Request, user *authUser) {
	if !s.csrfOK(r, user.cookie) {
		s.stockError(w, r)
		return
	}
	if err := s.store.DiscardPendingEndpointSettings(r.Context()); err != nil {
		logf("discard settings: %v", err)
		s.stockError(w, r)
		return
	}
	actor := user.ID
	_ = s.store.Audit(r.Context(), &actor, "endpoint.setting.discard", "discarded staged endpoint settings")
	http.Redirect(w, r, "/admin/settings", http.StatusFound)
}

func classLabel(d settings.Def) string {
	if d.Critical() {
		return "restart"
	}
	return "sighup"
}
