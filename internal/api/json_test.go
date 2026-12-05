package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type sample struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func TestDecodeJSON(t *testing.T) {
	big := `{"name":"` + strings.Repeat("a", maxJSONBytes) + `"}`
	cases := []struct {
		name        string
		contentType string
		body        string
		status      int // 0: decoded
	}{
		{"valid", "application/json", `{"name":"bob","n":2}`, 0},
		{"charset param", "application/json; charset=utf-8", `{"name":"bob"}`, 0},
		{"trailing whitespace", "application/json", "{\"name\":\"bob\"}\n", 0},
		{"unknown field", "application/json", `{"name":"bob","admin":true}`, 400},
		{"trailing value", "application/json", `{"name":"bob"}{"name":"eve"}`, 400},
		{"trailing garbage", "application/json", `{"name":"bob"} x`, 400},
		{"wrong type", "application/json", `{"n":"two"}`, 400},
		{"malformed", "application/json", `{"name":`, 400},
		{"empty", "application/json", ``, 400},
		{"too large", "application/json", big, 413},
		{"form content type", "application/x-www-form-urlencoded", `{"name":"bob"}`, 415},
		{"text/plain (no-preflight CORS type)", "text/plain", `{"name":"bob"}`, 415},
		{"missing content type", "", `{"name":"bob"}`, 415},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/x", strings.NewReader(c.body))
			if c.contentType != "" {
				r.Header.Set("Content-Type", c.contentType)
			}
			w := httptest.NewRecorder()
			var v sample
			ok := decodeJSON(w, r, &v)
			if c.status == 0 {
				if !ok || w.Code != 200 || w.Body.Len() != 0 {
					t.Fatalf("ok = %v, status %d, body %q; want decoded", ok, w.Code, w.Body)
				}
				return
			}
			if ok || w.Code != c.status {
				t.Fatalf("ok = %v, status %d; want false, %d", ok, w.Code, c.status)
			}
			// Each status has its own code (LANG §5.4).
			want := map[int]string{400: codeInvalidBody, 413: codeBodyTooLarge, 415: codeUnsupportedMediaType}[c.status]
			var e errorBody
			if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || e.Error != want {
				t.Fatalf("error body %q, want code %q: %v", w.Body, want, err)
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
		})
	}
}

func TestWriteJSON(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSON(w, http.StatusCreated, sample{Name: "bob"})
	if w.Code != 201 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != "{\"name\":\"bob\",\"n\":0}\n" {
		t.Fatalf("got %d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}
