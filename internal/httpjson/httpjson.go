// Package httpjson holds the helpers shared by the gateway's own JSON
// endpoints (/nexus/...).
package httpjson

import (
	"encoding/json"
	"io"
	"net/http"
)

// Bodies of these endpoints are a few short fields.
const maxBodyBytes = 1 << 16

// RequireMethod answers 405 and returns false if r uses another method.
func RequireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		http.Error(w, "method not allowed, use "+method, http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// Decode reads the JSON body into v. On failure it answers 400 and returns
// false.
func Decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(v); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return false
	}
	return true
}

// Write sends v as JSON.
func Write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
