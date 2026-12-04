package main

import (
	"crypto/x509"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// seen is what the upstream (standing in for iam) received.
type seen struct {
	method, path, rawQuery, body, host string
}

// newProxy starts a TLS upstream that records each request and the proxy in
// front of it, and returns the proxy's handler and the recorded requests.
func newProxy(t *testing.T) (http.Handler, *[]seen) {
	t.Helper()
	var got []seen
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, seen{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Host})
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(upstream.Close)
	target, _ := url.Parse(upstream.URL)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	logger := slog.New(slog.DiscardHandler)
	return newHandler(target, roots, logger), &got
}

func send(t *testing.T, h http.Handler, method, target, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "iam.test:9443"
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const form = "application/x-www-form-urlencoded"

var (
	addChallenge = "code_challenge=" + challenge + "&code_challenge_method=S256"
	addVerifier  = "code_verifier=" + verifier
)

func TestProxy(t *testing.T) {
	const authz = "client_id=conformance-1&redirect_uri=https%3A%2F%2Flocalhost.emobix.co.uk%3A8443%2Ftest%2Fa%2Fiam%2Fcallback&scope=openid&response_type=code&state=s%20t"
	const token = "grant_type=authorization_code&code=abc&redirect_uri=https%3A%2F%2Fx"
	cases := []struct {
		name, method, target, contentType, body string
		want                                    seen
	}{
		{"GET /authorize without PKCE gets a challenge", "GET", "/authorize?" + authz, "", "",
			seen{"GET", "/authorize", authz + "&" + addChallenge, "", ""}},
		{"GET /authorize without a query", "GET", "/authorize", "", "",
			seen{"GET", "/authorize", addChallenge, "", ""}},
		{"GET /authorize with PKCE is untouched", "GET", "/authorize?" + authz + "&code_challenge=theirs&code_challenge_method=S256", "", "",
			seen{"GET", "/authorize", authz + "&code_challenge=theirs&code_challenge_method=S256", "", ""}},
		{"GET /authorize with an empty challenge is untouched", "GET", "/authorize?code_challenge=", "", "",
			seen{"GET", "/authorize", "code_challenge=", "", ""}},
		{"a method without a challenge keeps the method", "GET", "/authorize?code_challenge_method=plain", "", "",
			seen{"GET", "/authorize", "code_challenge_method=plain&code_challenge=" + challenge, "", ""}},
		{"an unparsable query is untouched", "GET", "/authorize?a=%zz", "", "",
			seen{"GET", "/authorize", "a=%zz", "", ""}},
		{"POST /authorize without PKCE gets a challenge", "POST", "/authorize", form, authz,
			seen{"POST", "/authorize", "", authz + "&" + addChallenge, ""}},
		{"POST /authorize with a charset parameter", "POST", "/authorize", form + "; charset=UTF-8", authz,
			seen{"POST", "/authorize", "", authz + "&" + addChallenge, ""}},
		{"POST /authorize with PKCE is untouched", "POST", "/authorize", form, authz + "&code_challenge=theirs",
			seen{"POST", "/authorize", "", authz + "&code_challenge=theirs", ""}},
		{"POST /authorize challenge in the query only is the body's business", "POST", "/authorize?code_challenge=q", form, authz,
			seen{"POST", "/authorize", "code_challenge=q", authz + "&" + addChallenge, ""}},
		{"POST /token without a verifier gets one", "POST", "/token", form, token,
			seen{"POST", "/token", "", token + "&" + addVerifier, ""}},
		{"POST /token with an empty body", "POST", "/token", form, "",
			seen{"POST", "/token", "", addVerifier, ""}},
		{"POST /token with a verifier is untouched", "POST", "/token", form, token + "&code_verifier=theirs",
			seen{"POST", "/token", "", token + "&code_verifier=theirs", ""}},
		{"POST /token that is not a form is untouched", "POST", "/token", "application/json", `{"code":"abc"}`,
			seen{"POST", "/token", "", `{"code":"abc"}`, ""}},
		{"POST /token without a content type is untouched", "POST", "/token", "", token,
			seen{"POST", "/token", "", token, ""}},
		{"an unparsable form is untouched", "POST", "/token", form, "code=%zz",
			seen{"POST", "/token", "", "code=%zz", ""}},
		{"GET /token is untouched", "GET", "/token?" + token, "", "",
			seen{"GET", "/token", token, "", ""}},
		{"other paths are untouched", "POST", "/userinfo", form, "access_token=t",
			seen{"POST", "/userinfo", "", "access_token=t", ""}},
		{"near-miss paths are untouched", "GET", "/authorize/?" + authz, "", "",
			seen{"GET", "/authorize/", authz, "", ""}},
		{"the API is untouched", "POST", "/api/login/begin", "application/json", "{}",
			seen{"POST", "/api/login/begin", "", "{}", ""}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, got := newProxy(t)
			w := send(t, h, c.method, c.target, c.contentType, c.body)
			if w.Code != http.StatusTeapot {
				t.Fatalf("status %d, want the upstream's 418: %s", w.Code, w.Body)
			}
			if len(*got) != 1 {
				t.Fatalf("upstream saw %d requests, want 1", len(*got))
			}
			want := c.want
			want.host = "iam.test:9443"
			if (*got)[0] != want {
				t.Errorf("upstream saw\n  %+v\nwant\n  %+v", (*got)[0], want)
			}
		})
	}
}

func TestProxyRejectsHugeForms(t *testing.T) {
	h, got := newProxy(t)
	w := send(t, h, "POST", "/token", form, "code=x&pad="+strings.Repeat("a", maxForm))
	if w.Code != http.StatusBadRequest || len(*got) != 0 {
		t.Errorf("status %d, upstream saw %d requests; want 400 and none", w.Code, len(*got))
	}
}

func TestProxyRefusesUntrustedUpstream(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("an untrusted upstream got a request")
	}))
	upstream.Config.ErrorLog = log.New(io.Discard, "", 0) // the expected handshake failure
	upstream.StartTLS()
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	h := newHandler(target, x509.NewCertPool(), slog.New(slog.DiscardHandler))
	if w := send(t, h, "GET", "/authorize", "", ""); w.Code != http.StatusBadGateway {
		t.Errorf("status %d, want 502", w.Code)
	}
}

func TestVerifier(t *testing.T) {
	// RFC 7636 §4.1: 43–128 characters from the unreserved set.
	if !regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`).MatchString(verifier) {
		t.Errorf("verifier %q is not a valid RFC 7636 code verifier", verifier)
	}
	// RFC 7636 Appendix B.
	if got := s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("s256 = %q, want the RFC 7636 Appendix B value", got)
	}
	if challenge != s256(verifier) {
		t.Error("challenge is not S256(verifier)")
	}
}
