package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

// certReloader serves the certificate from IAM_TLS_CERT/IAM_TLS_KEY and
// picks up new files by polling (PRD §8): cert-manager writes a renewed
// certificate to the mounted Secret, and Kubernetes swaps the `..data`
// symlink, which file watches miss.
type certReloader struct {
	certFile, keyFile string
	logger            *slog.Logger
	cert              atomic.Pointer[tls.Certificate]

	// Contents of the last pair that loaded; only poll touches them.
	certPEM, keyPEM []byte
}

// loadCerts loads the initial pair. A missing or invalid pair at startup is
// an error; later reload failures keep the previous certificate.
func loadCerts(certFile, keyFile string, logger *slog.Logger) (*certReloader, error) {
	c := &certReloader{certFile: certFile, keyFile: keyFile, logger: logger}
	if _, err := c.reload(); err != nil {
		return nil, err
	}
	return c, nil
}

// get is tls.Config.GetCertificate.
func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.cert.Load(), nil
}

// reload re-reads both files and swaps in the pair if it changed and is
// valid. Error messages name the files, never their contents.
func (c *certReloader) reload() (changed bool, err error) {
	certPEM, err := os.ReadFile(c.certFile)
	if err != nil {
		return false, fmt.Errorf("server: read TLS certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(c.keyFile)
	if err != nil {
		return false, fmt.Errorf("server: read TLS key: %w", err)
	}
	if bytes.Equal(certPEM, c.certPEM) && bytes.Equal(keyPEM, c.keyPEM) {
		return false, nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, fmt.Errorf("server: TLS certificate %s and key %s don't load as a pair", c.certFile, c.keyFile)
	}
	c.cert.Store(&cert)
	c.certPEM, c.keyPEM = certPEM, keyPEM
	return true, nil
}

// poll reloads every interval until ctx is done. A failed reload (for
// example a read between the certificate's and the key's update) is logged
// and retried on the next tick; the previous certificate stays in use.
func (c *certReloader) poll(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed, err := c.reload()
		switch {
		case err != nil:
			c.logger.Error("TLS certificate reload failed; keeping the current one", "err", err)
		case changed:
			c.logger.Info("TLS certificate reloaded", "not_after", c.cert.Load().Leaf.NotAfter.UTC())
		}
	}
}
