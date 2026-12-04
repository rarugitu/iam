// Command pkceproxy sits between the OpenID conformance suite (and the
// browser that answers its logins) and iam, and adds PKCE to requests that
// lack it (PRD §9, oidc-conformance skill decision 2).
//
// The suite's OIDC test modules send PKCE only in
// oidcc-ensure-request-with-valid-pkce-succeeds, while iam requires S256 on
// every authorization request (PRD §5.4, RFC 9700 §2.1.1). The proxy
//   - adds code_challenge=S256(verifier) and code_challenge_method=S256 to
//     /authorize requests (GET query or POST form) without code_challenge;
//   - adds code_verifier=verifier to POST /token forms without code_verifier;
//   - passes everything else through untouched, keeping the incoming Host,
//     so iam sees its own issuer origin.
//
// iam still verifies PKCE on every request. This is a test tool: it is never
// part of the iam binary or image.
//
//	pkceproxy -listen :9443 -upstream https://iam:9443 -cert cert.pem -key key.pem
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"time"
)

// verifier is the fixed RFC 7636 code verifier the proxy uses for every
// request it completes (43 characters from the unreserved set).
const verifier = "iam-conformance-pkce-proxy-fixed-verifier-0123456789"

// challenge is S256(verifier).
var challenge = s256(verifier)

// s256 is the RFC 7636 §4.2 S256 code challenge for v.
func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// maxForm caps the form bodies the proxy reads; iam's own limit is lower.
const maxForm = 1 << 20

func main() {
	listen := flag.String("listen", ":9443", "listen address")
	upstream := flag.String("upstream", "https://iam:9443", "iam base URL")
	cert := flag.String("cert", "", "TLS certificate (PEM); also trusted for the upstream")
	key := flag.String("key", "", "TLS private key (PEM)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*listen, *upstream, *cert, *key, logger); err != nil {
		logger.Error("pkceproxy", "err", err)
		os.Exit(1)
	}
}

func run(listen, upstream, certFile, keyFile string, logger *slog.Logger) error {
	if certFile == "" || keyFile == "" {
		return errors.New("-cert and -key are required")
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Scheme != "https" || target.Host == "" {
		return fmt.Errorf("-upstream must be an https URL: %q", upstream)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	// iam serves the same self-signed certificate, so trust exactly it.
	pem, err := os.ReadFile(certFile)
	if err != nil {
		return fmt.Errorf("read certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("no certificate in -cert")
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           newHandler(target, roots, logger),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
	}
	logger.Info("listening", "addr", listen, "upstream", upstream)
	return srv.ListenAndServeTLS("", "")
}

// newHandler returns the proxy: addPKCE, then a reverse proxy to target that
// keeps the incoming Host header.
func newHandler(target *url.URL, roots *x509.CertPool, logger *slog.Logger) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			// ReverseProxy drops query parameters it can't parse; iam
			// must see and judge the suite's request as sent.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
		},
		Transport: transport,
		ErrorLog:  slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		added, err := addPKCE(r)
		if err != nil {
			http.Error(w, "pkceproxy: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Never log query strings or bodies: they carry codes and tokens.
		logger.Info("request", "method", r.Method, "path", r.URL.Path, "added", added)
		proxy.ServeHTTP(w, r)
	})
}

// addPKCE adds the missing PKCE parameter to an /authorize or /token
// request in place and names what it added ("" for nothing). Parameters are
// appended to the original encoding, so everything the client sent reaches
// iam byte for byte. Requests that don't parse are passed on unchanged for
// iam to reject.
func addPKCE(r *http.Request) (string, error) {
	switch {
	case r.URL.Path == "/authorize" && r.Method == http.MethodGet:
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || q.Has("code_challenge") {
			return "", nil
		}
		r.URL.RawQuery = appendParams(r.URL.RawQuery, challengeParams(q))
		return "code_challenge", nil
	case r.URL.Path == "/authorize" && r.Method == http.MethodPost:
		return addToForm(r, "code_challenge", challengeParams)
	case r.URL.Path == "/token" && r.Method == http.MethodPost:
		return addToForm(r, "code_verifier", func(url.Values) url.Values {
			return url.Values{"code_verifier": {verifier}}
		})
	}
	return "", nil
}

// challengeParams is what an authorization request without code_challenge
// gets: the challenge, and the method unless the client already sent one.
func challengeParams(q url.Values) url.Values {
	add := url.Values{"code_challenge": {challenge}}
	if !q.Has("code_challenge_method") {
		add.Set("code_challenge_method", "S256")
	}
	return add
}

// addToForm adds params(form) to a urlencoded POST body unless the form
// already has the field name.
func addToForm(r *http.Request, name string, params func(url.Values) url.Values) (string, error) {
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/x-www-form-urlencoded" || r.Body == nil {
		return "", nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxForm+1))
	r.Body.Close()
	if err != nil {
		return "", fmt.Errorf("read body: %w", err)
	}
	if len(body) > maxForm {
		return "", errors.New("body too large")
	}
	form, err := url.ParseQuery(string(body))
	if err == nil && !form.Has(name) {
		body = []byte(appendParams(string(body), params(form)))
	} else {
		name = ""
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return name, nil
}

// appendParams appends add to an encoded query or form.
func appendParams(encoded string, add url.Values) string {
	if encoded == "" {
		return add.Encode()
	}
	return encoded + "&" + add.Encode()
}
