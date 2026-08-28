package web

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"
)

// CertReloader serves the panel's certificate through tls.Config.GetCertificate,
// re-reading the PEM files whenever they change on disk.
//
// This is what makes panel certificate renewal zero-downtime: unlike
// the endpoint — which needs a SIGHUP to swap its TlsDemux — the panel just picks
// up the new file on the next handshake. certbot's deploy hook does not have to
// signal us at all.
type CertReloader struct {
	certPath string
	keyPath  string

	mu       sync.RWMutex
	cert     *tls.Certificate
	loadedAt time.Time
	stamp    string // size+mtime of both files, cheap change detection
}

func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	r := &CertReloader{certPath: certPath, keyPath: keyPath}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate satisfies tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if stamp, err := r.stampOf(); err == nil {
		r.mu.RLock()
		changed := stamp != r.stamp
		r.mu.RUnlock()
		if changed {
			// A failed reload must not break serving: keep the old certificate
			// and let the caller keep answering. An expired-but-working cert
			// beats a hard failure on every request.
			if err := r.reload(); err != nil {
				logf("cert reload failed, continuing with the previous certificate: %v", err)
			} else {
				logf("certificate reloaded from %s", r.certPath)
			}
		}
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, fmt.Errorf("no certificate loaded")
	}
	return r.cert, nil
}

func (r *CertReloader) reload() error {
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("loading %s / %s: %w", r.certPath, r.keyPath, err)
	}
	stamp, err := r.stampOf()
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.cert = &cert
	r.stamp = stamp
	r.loadedAt = time.Now()
	return nil
}

func (r *CertReloader) stampOf() (string, error) {
	var s string
	for _, p := range []string{r.certPath, r.keyPath} {
		fi, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		s += fmt.Sprintf("%s:%d:%d;", p, fi.Size(), fi.ModTime().UnixNano())
	}
	return s, nil
}

// LoadedAt reports when the current certificate was read, for the status page.
func (r *CertReloader) LoadedAt() time.Time {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loadedAt
}
