// Package api is the UI's private JSON API under /api/ (PRD §5.7). It has
// no other consumer and no OpenAPI document. internal/server wraps it in
// CrossOriginProtection and no-store (PRD §6).
package api

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// maxJSONBytes caps a JSON request body. The largest is a WebAuthn
// registration response, a few KB.
const maxJSONBytes = 64 << 10

// errorBody is every error response: a code from codes.go, which the UI
// turns into text (LANG §5.4), never internal details.
type errorBody struct {
	Error string `json:"error"`
}

// writeJSON writes v as a JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// writeError writes {"error": code} with the given status (LANG §5.4).
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorBody{Error: code})
}

// decodeJSON reads exactly one JSON object from r's body into v: the body
// must be application/json, at most maxJSONBytes, with no unknown fields and
// nothing after the value. On failure it writes the error response and
// returns false, so handlers do `if !decodeJSON(w, r, &req) { return }`.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, codeUnsupportedMediaType)
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBytes))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.Decode(new(json.RawMessage)) != io.EOF {
		err = errors.New("trailing data")
	}
	var tooBig *http.MaxBytesError
	switch {
	case err == nil:
		return true
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, codeBodyTooLarge)
	default:
		writeError(w, http.StatusBadRequest, codeInvalidBody)
	}
	return false
}
