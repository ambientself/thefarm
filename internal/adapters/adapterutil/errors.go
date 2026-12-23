// Package adapterutil holds the error plumbing shared by the JSON-bodied
// protocol adapters (npm, pypi, crates, helm, generic). The OCI and gomod
// adapters keep their own shapes: the distribution spec mandates an error
// envelope, and the go client wants plain text.
package adapterutil

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

// ErrNotFound marks an upstream 404: the artifact does not exist there, as
// opposed to the upstream being unreachable.
var ErrNotFound = errors.New("not found upstream")

// WriteError emits the JSON error body every non-OCI adapter speaks.
func WriteError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// UpstreamError maps a failed upstream fetch to a response: 404 when the
// upstream said so, 502 otherwise.
func UpstreamError(log *slog.Logger, w http.ResponseWriter, adapter, hostkey, what string, err error) {
	if errors.Is(err, ErrNotFound) {
		WriteError(w, http.StatusNotFound, fmt.Sprintf("%s not found on %s", what, hostkey))
		return
	}
	log.Error(adapter+" upstream error", "host", hostkey, "what", what, "err", err)
	WriteError(w, http.StatusBadGateway, fmt.Sprintf("upstream %s unavailable", hostkey))
}

// InternalError logs the failure and answers an opaque 500.
func InternalError(log *slog.Logger, w http.ResponseWriter, adapter, what string, err error) {
	log.Error(adapter+" internal error", "what", what, "err", err)
	WriteError(w, http.StatusInternalServerError, "internal error")
}

// CachedAllowed applies core's content gate to a warm cache hit: the cached
// bytes must be referenced by a version of the (typ, hostkey, name) artifact
// that policy allows for this client. serve reports that ptr may be served.
// When policy denies, or the check fails, the response is written and done
// is true. When no version references the bytes (they were cached before
// links existed), both are false and the caller refetches, which links them.
func CachedAllowed(s *core.Services, w http.ResponseWriter, r *http.Request, typ, hostkey, name string, ptr *meta.Pointer) (serve, done bool) {
	_, dec, found, err := s.AllowContent(r.Context(), typ, hostkey, name, ptr.BlobDigest)
	switch {
	case err != nil:
		InternalError(s.Log, w, typ, "content gate", err)
		return false, true
	case !found:
		return false, false
	case !dec.Allow:
		WriteError(w, http.StatusForbidden, fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return false, true
	}
	return true, false
}
