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
