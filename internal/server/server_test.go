package server_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sync/singleflight"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/inventory"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
	"github.com/ambientself/thefarm/internal/core/upstream"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/server"
)

func newHandler(t *testing.T, token string) http.Handler {
	t.Helper()
	dir := t.TempDir()
	db, err := meta.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	policyPath := filepath.Join(dir, "policy.yaml")
	os.WriteFile(policyPath, []byte("version: 1\ndefault: allow\n"), 0o644)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	engine, err := policy.New(policyPath, log)
	if err != nil {
		t.Fatal(err)
	}
	services := &core.Services{
		Store: cas.NewMem(), Meta: db, Policy: engine, Inventory: inventory.New(db, log),
		Upstreams: upstream.NewResolver(nil, log),
		Flight:    &singleflight.Group{}, Log: log, Config: config.Default(),
	}
	return server.New(services, nil, kubeid.Noop{}, token)
}

func get(t *testing.T, h http.Handler, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestBearerAuth(t *testing.T) {
	h := newHandler(t, "sekrit")

	for _, path := range []string{"/api/v1/artifacts", "/mcp"} {
		if w := get(t, h, path, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without token: got %d, want 401", path, w.Code)
		}
		if w := get(t, h, path, map[string]string{"Authorization": "Bearer wrong"}); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with bad token: got %d, want 401", path, w.Code)
		}
	}
	w := get(t, h, "/api/v1/artifacts", map[string]string{"Authorization": "Bearer sekrit"})
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/artifacts with token: got %d, want 200: %s", w.Code, w.Body)
	}

	// The non-management surface stays open.
	for _, path := range []string{"/healthz", "/metrics", "/ui/"} {
		if w := get(t, h, path, nil); w.Code != http.StatusOK {
			t.Errorf("GET %s: got %d, want 200 (must stay unauthenticated)", path, w.Code)
		}
	}
}

func TestNoAuthByDefault(t *testing.T) {
	h := newHandler(t, "")
	if w := get(t, h, "/api/v1/artifacts", nil); w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/artifacts with auth disabled: got %d, want 200", w.Code)
	}
}

func TestBareUIRedirects(t *testing.T) {
	h := newHandler(t, "")
	w := get(t, h, "/ui", nil)
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/ui/" {
		t.Fatalf("GET /ui: got %d loc %q, want 301 to /ui/", w.Code, w.Header().Get("Location"))
	}
	w = get(t, h, "/ui/", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /ui/: got %d, want 200", w.Code)
	}
	body, _ := io.ReadAll(w.Body)
	if !strings.Contains(string(body), "<title>") {
		t.Fatalf("GET /ui/ did not serve the UI page")
	}
}
