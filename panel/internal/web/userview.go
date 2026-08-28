package web

import (
	"encoding/base64"
	"html/template"
	"net/http"

	"github.com/skip2/go-qrcode"

	"tt-panel/internal/deeplink"
	"tt-panel/internal/settings"
)

// handleUserView renders a non-admin user's own connection profile: a QR code,
// the tt:// deep link, and manual details.
//
// IDOR is structurally impossible here: the profile is built from the SESSION
// user's id (user.ID), never an id from the request, so a user can only ever see
// their own configuration. There is no per-user path or query parameter to tamper
// with.
func (s *Server) handleUserView(w http.ResponseWriter, r *http.Request, user *authUser) {
	u, err := s.store.GetUser(r.Context(), user.ID)
	if err != nil {
		logf("user view load %s: %v", user.ID, err)
		s.stockError(w, r)
		return
	}

	dl := deeplink.Config{
		Hostname:           s.cfg.TTHostname,
		Addresses:          s.cfg.TTPublicAddrs,
		Username:           u.TTUsername,
		Password:           u.TTPassword,
		QUIC:               s.deeplinkQUIC(r),
		ClientRandomPrefix: u.RandomPrefix,
		Name:               s.cfg.TTHostname,
	}
	if len(s.cfg.TTAllowedSNI) > 0 {
		dl.CustomSNI = s.cfg.TTAllowedSNI[0]
	}
	uri := dl.URI()

	qr, err := qrDataURI(uri)
	if err != nil {
		logf("qr encode: %v", err)
		s.stockError(w, r)
		return
	}

	address := s.cfg.TTHostname
	if len(s.cfg.TTPublicAddrs) > 0 {
		address = s.cfg.TTPublicAddrs[0]
	}

	s.renderTemplate(w, userViewTmpl, http.StatusOK, userViewData{
		Nonce:      nonceFrom(r),
		CSRF:       s.csrfToken(user.cookie),
		DeepLink:   uri,
		DeepLinkTo: template.URL(uri), // trusted: we built it
		QR:         template.URL(qr),  // trusted data: URI we just generated
		Address:    address,
		Username:   u.TTUsername,
		Password:   u.TTPassword,
	})
}

// deeplinkQUIC decides the upstream_protocol a freshly issued deep link carries:
// true → HTTP/3, false → HTTP/2.
//
// It reads the live settings rather than the ENV-seeded config, so an admin who
// changes deeplink_protocol (or enable_quic) in the panel sees it in the next QR
// code. "auto" follows whatever the endpoint actually serves; an explicit http2
// hands out HTTP/2 profiles even while HTTP/3 is up, which is what a client
// behind a network that drops UDP/443 needs.
//
// On a read failure it falls back to the ENV default — a stale protocol byte is a
// far better outcome than refusing to show the user their own configuration.
func (s *Server) deeplinkQUIC(r *http.Request) bool {
	choice := s.cfg.DeeplinkProtocol
	active, err := s.store.LoadEndpointSettings(r.Context())
	if err != nil {
		logf("deep-link protocol: load settings: %v", err)
		active = nil
	}
	defaults := settings.DefaultsWith(s.cfg.EndpointSettingDefaults())
	if active != nil {
		choice = s.effectiveSetting(active, defaults, settings.DeeplinkProtocol)
	}

	switch choice {
	case "http2":
		return false
	case "http3":
		return true
	default: // "auto" — follow the endpoint's own QUIC setting
		if active == nil {
			return s.cfg.EnableQUIC
		}
		return settings.BoolValue(s.effectiveSetting(active, defaults, "enable_quic"))
	}
}

// qrDataURI renders text to a QR PNG and returns it as an inline data: URI, so the
// image never leaves the response and needs no external request (CSP img-src
// data:). Medium recovery balances density against scan reliability.
func qrDataURI(text string) (string, error) {
	png, err := qrcode.Encode(text, qrcode.Medium, 320)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}
