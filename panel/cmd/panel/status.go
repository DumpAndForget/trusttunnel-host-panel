package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"tt-panel/internal/acme"
	"tt-panel/internal/endpoint"
)

// statusProvider feeds the admin Status page live rows the web tier cannot gather
// itself: the endpoint's supervision state and each certificate's expiry. It
// lives here because it needs the endpoint control and the on-disk cert paths.
type statusProvider struct {
	ctl   *endpoint.Control
	certs []hostCert
}

type hostCert struct{ label, path string }

func newStatusProvider(probeClient string) *statusProvider {
	return &statusProvider{
		ctl: endpoint.New(probeClient),
		certs: []hostCert{
			{"Certificate (panel)", panelCertPath},
			{"Certificate (endpoint)", acme.CertRoot + "/tt/fullchain.pem"},
		},
	}
}

func (p *statusProvider) StatusRows(ctx context.Context) [][2]string {
	rows := make([][2]string, 0, 1+len(p.certs))
	if st, err := p.ctl.Status(ctx); err == nil {
		rows = append(rows, [2]string{"Endpoint service", st})
	} else {
		rows = append(rows, [2]string{"Endpoint service", "unknown (" + err.Error() + ")"})
	}
	for _, c := range p.certs {
		rows = append(rows, [2]string{c.label, certExpiry(c.path)})
	}
	return rows
}

// certExpiry reports a certificate's NotAfter and days remaining, or why it could
// not be read. Best-effort: the status page must render even when a cert is
// missing (e.g. before first issuance, when the self-signed placeholder is live).
func certExpiry(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unreadable"
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "unparseable"
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "unparseable"
	}
	days := int(time.Until(crt.NotAfter).Hours() / 24)
	return fmt.Sprintf("expires %s (%d days)", crt.NotAfter.UTC().Format("2006-01-02"), days)
}
