package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
)

// writeTestCert writes a self-signed certificate for 127.0.0.1 and returns
// a pool that trusts it.
func writeTestCert(t *testing.T, certFile, keyFile string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "iam test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// freePort returns a loopback address that was free a moment ago.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// syncBuffer is a bytes.Buffer safe for the server's log writes while the
// test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// `iam serve` with all six variables serves HTTPS, answers the probes with
// the security headers, accepts CLI writes to the same database while
// running, and exits 0 after a graceful shutdown (PRD §8).
func TestServe(t *testing.T) {
	e := newCLIEnv(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	pool := writeTestCert(t, certFile, keyFile)
	addr := freePort(t)
	e.vars[envListen] = addr
	e.vars[envTLSCert] = certFile
	e.vars[envTLSKey] = keyFile

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stderr := &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve"}, func(k string) string { return e.vars[k] }, time.Now, io.Discard, stderr)
	}()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	get := func(path string) (*http.Response, error) {
		resp, err := client.Get("https://" + addr + path)
		if err == nil {
			resp.Body.Close()
		}
		return resp, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := get("/readyz")
		if err == nil && resp.StatusCode == 200 {
			break
		}
		select {
		case code := <-done:
			t.Fatalf("serve exited %d early: %s", code, stderr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz not 200 within 5 s: %v; log %s", err, stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp, err := get("/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/healthz: %v %v", resp, err)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %v", resp.Header)
	}

	// The CLI writes to the live database while the server runs (PRD §7),
	// and the server's log witnesses the CLI's audit entries (PRD §5.8).
	e.token(e.run("admin", "create", "alice"))
	deadline = time.Now().Add(audit.WitnessPoll + 3*time.Second)
	for !strings.Contains(stderr.String(), `"actor":"cli","action":"user.created"`) {
		if time.Now().After(deadline) {
			t.Fatalf("CLI audit entry not in the server log within one poll: %s", stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// The first signing key was created at start (PRD §5.5), and a CLI
	// rotation is witnessed like any CLI write.
	if !strings.Contains(stderr.String(), `"actor":"system","action":"key.created"`) {
		t.Fatalf("no first-run key.created in the server log: %s", stderr)
	}
	if r := e.run("keys", "rotate"); r.code != exitOK {
		t.Fatalf("keys rotate while serving: exit %d, %s", r.code, r.stderr)
	}
	deadline = time.Now().Add(audit.WitnessPoll + 3*time.Second)
	for !strings.Contains(stderr.String(), `"actor":"cli","action":"key.created"`) {
		if time.Now().After(deadline) {
			t.Fatalf("CLI key rotation not in the server log within one poll: %s", stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("serve exit code %d: %s", code, stderr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop after cancel")
	}
	log := stderr.String()
	if !strings.Contains(log, `"msg":"stopped"`) {
		t.Errorf("no clean-stop log line: %s", log)
	}
	if strings.Contains(log, base64.StdEncoding.EncodeToString(e.key)) {
		t.Error("master key appears in the log")
	}
}

func TestServeStartupErrors(t *testing.T) {
	e := newCLIEnv(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	e.vars[envListen] = freePort(t)
	e.vars[envTLSCert] = certFile
	e.vars[envTLSKey] = keyFile

	// Certificate files missing: refuse to start.
	r := e.run("serve")
	if r.code != exitError || !strings.Contains(r.stderr, "TLS certificate") {
		t.Fatalf("missing cert: exit %d, stderr %q", r.code, r.stderr)
	}

	// Listen address in use: refuse to start.
	writeTestCert(t, certFile, keyFile)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	e.vars[envListen] = ln.Addr().String()
	r = e.run("serve")
	if r.code != exitError || !strings.Contains(r.stderr, "address already in use") {
		t.Fatalf("port in use: exit %d, stderr %q", r.code, r.stderr)
	}
}
