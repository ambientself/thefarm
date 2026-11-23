// Package api is thefarm's stable JSON surface (/api/v1): the inventory and
// policy-decision catalog. It is versioned and documented in docs/api.md;
// automation and AI agents may build on it.
package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/ambientself/thefarm/internal/core"
)

// Routes returns the /api/v1 router.
func Routes(s *core.Services) chi.Router {
	r := chi.NewRouter()
	r.Get("/artifacts", func(w http.ResponseWriter, req *http.Request) {
		typ := req.URL.Query().Get("type")
		q := req.URL.Query().Get("q")
		items, err := s.Meta.ListVersions(req.Context(), typ, q, limitParam(req, 200, 1000))
		writeJSON(w, items, err)
	})
	r.Get("/pulls", func(w http.ResponseWriter, req *http.Request) {
		items, err := s.Meta.ListPulls(req.Context(), limitParam(req, 100, 1000))
		writeJSON(w, items, err)
	})
	r.Get("/decisions", func(w http.ResponseWriter, req *http.Request) {
		items, err := s.Meta.ListDecisions(req.Context(), limitParam(req, 100, 1000))
		writeJSON(w, items, err)
	})
	r.Get("/vulns", func(w http.ResponseWriter, req *http.Request) {
		qp := req.URL.Query()
		items, err := s.Meta.ListVulnFindings(req.Context(),
			qp.Get("type"), qp.Get("severity"), qp.Get("q"), limitParam(req, 200, 1000))
		writeJSON(w, items, err)
	})
	// The extracted package inventory (SBOM) of one cached image.
	// version may be a tag, an index/manifest digest, or a linked digest.
	r.Get("/image-packages", func(w http.ResponseWriter, req *http.Request) {
		qp := req.URL.Query()
		upstream, name, version := qp.Get("upstream"), qp.Get("name"), qp.Get("version")
		ctx := req.Context()
		w.Header().Set("Content-Type", "application/json")
		id, found, err := s.Meta.ImageVersionID(ctx, upstream, name, version)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
			return
		}
		if !found {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "image not in inventory"})
			return
		}
		ext, extracted, err := s.Meta.ImageExtractState(ctx, id)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
			return
		}
		if !extracted {
			ext.Status = "pending" // known image, scanner has not reached it yet
		}
		pkgs, err := s.Meta.ImagePackages(ctx, id)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"extract": ext, "items": pkgs})
	})
	return r
}

func limitParam(r *http.Request, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func writeJSON(w http.ResponseWriter, items any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"items": items})
}
