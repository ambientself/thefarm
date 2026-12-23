// Package server assembles thefarm's HTTP surface: protocol adapters, the
// JSON API, the embedded UI, and health.
package server

import (
	"net/http"
	"net/netip"

	"github.com/go-chi/chi/v5"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/mcpserver"
	"github.com/ambientself/thefarm/internal/metrics"
	"github.com/ambientself/thefarm/internal/server/api"
	"github.com/ambientself/thefarm/internal/ui"
)

// New builds the root handler. A non-empty apiToken puts /api/v1 and /mcp
// behind token auth; with s.Config.Production it also guards the proxy
// endpoints and /metrics. /metrics and the UI are served only to clients in
// s.Config.Auth.AdminNetworks. /healthz is always open.
func New(s *core.Services, adapters []core.ProtocolAdapter, resolver kubeid.Resolver, apiToken string) http.Handler {
	r := chi.NewRouter()
	r.Use(requestID, accessLog(s.Log), clientIdentity(resolver))

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})

	proxy, mgmt := r.With(), r.With()
	if apiToken != "" {
		mgmt = r.With(requireToken(apiToken, `Bearer realm="thefarm"`))
	}
	if s.Config.Production {
		// Docker, pip, helm, and go answer a Basic challenge with the
		// configured credentials; npm and cargo send their token unasked.
		proxy = r.With(requireToken(apiToken, `Basic realm="thefarm"`))
	}
	for _, ad := range adapters {
		proxy.Mount(ad.MountPath(), ad.Routes(s))
	}
	mgmt.Mount("/api/v1", api.Routes(s))
	mgmt.Mount("/mcp", mcpserver.Handler(s))

	var nets []netip.Prefix
	for _, n := range s.Config.Auth.AdminNetworks {
		if p, err := netip.ParsePrefix(n); err == nil { // config.Load validated them
			nets = append(nets, p)
		}
	}
	admin := r.With(adminNetworks(nets))
	// The UI is static: it holds no data and its API calls carry the token,
	// so only the network gate applies to it.
	admin.Mount("/ui", ui.Handler())
	if s.Config.Production {
		admin = admin.With(requireToken(apiToken, `Bearer realm="thefarm"`))
	}
	admin.Method(http.MethodGet, "/metrics", metrics.Handler())
	r.Get("/", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/ui/", http.StatusTemporaryRedirect)
	})
	return r
}
