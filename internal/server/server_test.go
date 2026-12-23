package server_test

import (
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sync/singleflight"

	"github.com/ambientself/thefarm/internal/adapters/oci"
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
	return newHandlerCfg(t, token, config.Default())
}

func newHandlerCfg(t *testing.T, token string, cfg *config.Config) http.Handler {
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
		Flight:    &singleflight.Group{}, Log: log, Config: cfg,
	}
	return server.New(services, []core.ProtocolAdapter{oci.New()}, kubeid.Noop{}, token)
}

// get requests from a private address, as in-cluster clients are.
func get(t *testing.T, h http.Handler, path string, hdr map[string]string) *httptest.ResponseRecorder {
	return getFrom(t, h, "10.1.2.3:4567", path, hdr)
}

func getFrom(t *testing.T, h http.Handler, remote, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = remote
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

	// Outside production the proxies, /metrics, and the UI need no token.
	for _, path := range []string{"/healthz", "/metrics", "/ui/", "/v2/"} {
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

func TestAdminNetworks(t *testing.T) {
	h := newHandler(t, "")
	for _, path := range []string{"/metrics", "/ui/"} {
		if w := getFrom(t, h, "203.0.113.9:5000", path, nil); w.Code != http.StatusForbidden {
			t.Errorf("GET %s from a public address: got %d, want 403", path, w.Code)
		}
		if w := getFrom(t, h, "[::1]:5000", path, nil); w.Code != http.StatusOK {
			t.Errorf("GET %s from loopback: got %d, want 200", path, w.Code)
		}
	}
	// X-Forwarded-For must not open the gate.
	if w := getFrom(t, h, "203.0.113.9:5000", "/metrics", map[string]string{"X-Forwarded-For": "10.0.0.1"}); w.Code != http.StatusForbidden {
		t.Errorf("spoofed X-Forwarded-For: got %d, want 403", w.Code)
	}
	if w := getFrom(t, h, "203.0.113.9:5000", "/healthz", nil); w.Code != http.StatusOK {
		t.Errorf("/healthz from a public address: got %d, want 200", w.Code)
	}
}

func TestProductionRequiresTokenEverywhere(t *testing.T) {
	cfg := config.Default()
	cfg.Production = true
	h := newHandlerCfg(t, "sekrit", cfg)

	for _, path := range []string{"/v2/", "/v2/docker.io/library/alpine/manifests/3.20", "/metrics", "/api/v1/artifacts", "/mcp"} {
		if w := get(t, h, path, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without token: got %d, want 401", path, w.Code)
		}
	}
	// Docker only sends credentials after a Basic challenge.
	if w := get(t, h, "/v2/", nil); w.Header().Get("WWW-Authenticate") != `Basic realm="thefarm"` {
		t.Errorf("/v2/ challenge: %q", w.Header().Get("WWW-Authenticate"))
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:sekrit"))
	wrongBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("sekrit:wrong"))
	for _, c := range []struct {
		auth string
		want int
	}{
		{"Bearer sekrit", 200}, {basic, 200}, {"sekrit", 200}, // npm, docker/pip/helm/go, cargo
		{"Bearer wrong", 401}, {wrongBasic, 401}, {"Basic !!", 401},
	} {
		if w := get(t, h, "/v2/", map[string]string{"Authorization": c.auth}); w.Code != c.want {
			t.Errorf("/v2/ with %q: got %d, want %d", c.auth, w.Code, c.want)
		}
	}
	if w := get(t, h, "/metrics", map[string]string{"Authorization": "Bearer sekrit"}); w.Code != 200 {
		t.Errorf("/metrics with token: got %d", w.Code)
	}
	for _, path := range []string{"/healthz", "/ui/"} {
		if w := get(t, h, path, nil); w.Code != http.StatusOK {
			t.Errorf("GET %s in production: got %d, want 200", path, w.Code)
		}
	}
}

func TestProductionNeedsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "thefarm.yaml")
	os.WriteFile(path, []byte("production: true\n"), 0o644)
	if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), "auth.token") {
		t.Fatalf("production without a token loaded: %v", err)
	}
}
