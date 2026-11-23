// Package server assembles thefarm's HTTP surface: protocol adapters, the
// JSON API, the embedded UI, and health.
package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/mcpserver"
	"github.com/ambientself/thefarm/internal/metrics"
	"github.com/ambientself/thefarm/internal/server/api"
	"github.com/ambientself/thefarm/internal/ui"
)

// New builds the root handler. A non-empty apiToken puts /api/v1 and /mcp
// behind bearer-token auth; the proxy endpoints always stay open.
func New(s *core.Services, adapters []core.ProtocolAdapter, resolver kubeid.Resolver, apiToken string) http.Handler {
	r := chi.NewRouter()
	r.Use(requestID, accessLog(s.Log), clientIdentity(resolver))

	for _, ad := range adapters {
		r.Mount(ad.MountPath(), ad.Routes(s))
	}
	mgmt := r.With()
	if apiToken != "" {
		mgmt = r.With(requireBearer(apiToken))
	}
	mgmt.Mount("/api/v1", api.Routes(s))
	mgmt.Mount("/mcp", mcpserver.Handler(s))
	r.Mount("/ui", ui.Handler())
	r.Method(http.MethodGet, "/metrics", metrics.Handler())
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	r.Get("/", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/ui/", http.StatusTemporaryRedirect)
	})
	return r
}
