package helmrepo

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sync/singleflight"
	"gopkg.in/yaml.v3"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
	"github.com/ambientself/thefarm/internal/core/upstream"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/server"
)

type fakeHelm struct {
	srv       *httptest.Server
	chart     []byte
	indexGets atomic.Int64
	chartGets atomic.Int64
}

func newFakeHelm(t *testing.T) *fakeHelm {
	t.Helper()
	f := &fakeHelm{chart: []byte("pretend this is a chart tgz")}
	mux := http.NewServeMux()
	mux.HandleFunc("/stable/index.yaml", func(w http.ResponseWriter, r *http.Request) {
		f.indexGets.Add(1)
		w.Header().Set("Content-Type", "application/x-yaml")
		// One absolute URL (same host), one relative, one absolute other-host.
		fmt.Fprintf(w, `apiVersion: v1
entries:
  redis:
    - name: redis
      version: 1.0.0
      urls:
        - %s/stable/redis-1.0.0.tgz
    - name: redis
      version: 0.9.0
      urls:
        - redis-0.9.0.tgz
  postgres:
    - name: postgres
      version: 2.0.0
      urls:
        - https://cdn.example.com/charts/postgres-2.0.0.tgz
`, f.srv.URL)
	})
	mux.HandleFunc("/stable/redis-1.0.0.tgz", func(w http.ResponseWriter, r *http.Request) {
		f.chartGets.Add(1)
		w.Write(f.chart)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

type syncRecorder struct{ db *meta.DB }

func (s syncRecorder) RecordPull(ev core.PullEvent) {
	s.db.InsertEvents(context.Background(), []meta.PullRow{{
		At: 1, VersionID: ev.VersionID, BlobDigest: ev.BlobDigest, CacheHit: ev.CacheHit,
	}}, nil)
}

func (s syncRecorder) RecordDecision(ev core.DecisionEvent) {
	s.db.InsertEvents(context.Background(), nil, []meta.DecisionRow{{
		At: 1, Allowed: ev.Result.Allow, RuleID: ev.Result.RuleID,
		ArtifactType: ev.Request.ArtifactType, Upstream: ev.Request.Upstream,
		Name: ev.Request.Name, Version: ev.Request.Version,
	}})
}

const testPolicy = `
version: 1
default: allow
rules:
  - id: no-old-redis
    action: deny
    match: { type: helm, name: redis, version: "semver:<1.0.0" }
`

type farm struct {
	srv  *httptest.Server
	db   *meta.DB
	fake *fakeHelm
}

func newFarm(t *testing.T) *farm {
	t.Helper()
	fake := newFakeHelm(t)
	dir := t.TempDir()
	db, err := meta.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	policyPath := filepath.Join(dir, "policy.yaml")
	os.WriteFile(policyPath, []byte(testPolicy), 0o644)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	engine, err := policy.New(policyPath, log)
	if err != nil {
		t.Fatal(err)
	}
	services := &core.Services{
		Store: cas.NewMem(), Meta: db, Policy: engine, Inventory: syncRecorder{db},
		Upstreams: upstream.NewResolver(upstream.Overrides(map[string]string{"fake.helm": fake.srv.URL}), log),
		Flight:    &singleflight.Group{}, Log: log, Config: config.Default(),
	}
	handler := server.New(services, []core.ProtocolAdapter{New()}, kubeid.Noop{}, "")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &farm{srv: srv, db: db, fake: fake}
}

func get(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, body
}

func TestIndexRewrite(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/helm/fake.helm/stable/index.yaml")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	var doc struct {
		Entries map[string][]struct {
			Version string   `yaml:"version"`
			URLs    []string `yaml:"urls"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	urls := map[string]string{}
	for name, vs := range doc.Entries {
		for _, v := range vs {
			urls[name+"-"+v.Version] = v.URLs[0]
		}
	}
	// Absolute same-host URL: rewritten through the upstream's real host key.
	fakeHost := f.fake.srv.Listener.Addr().String()
	if want := f.srv.URL + "/helm/" + fakeHost + "/stable/redis-1.0.0.tgz"; urls["redis-1.0.0"] != want {
		t.Fatalf("absolute url = %q, want %q", urls["redis-1.0.0"], want)
	}
	// Relative URL: resolved against the index directory under the host key.
	if want := f.srv.URL + "/helm/fake.helm/stable/redis-0.9.0.tgz"; urls["redis-0.9.0"] != want {
		t.Fatalf("relative url = %q, want %q", urls["redis-0.9.0"], want)
	}
	// Absolute other-host URL: rewritten to that host's key.
	if want := f.srv.URL + "/helm/cdn.example.com/charts/postgres-2.0.0.tgz"; urls["postgres-2.0.0"] != want {
		t.Fatalf("other-host url = %q, want %q", urls["postgres-2.0.0"], want)
	}

	// Warm: second fetch comes from cache.
	cold := f.fake.indexGets.Load()
	res, _ = get(t, f.srv.URL+"/helm/fake.helm/stable/index.yaml")
	if res.StatusCode != http.StatusOK || f.fake.indexGets.Load() != cold {
		t.Fatal("warm index hit upstream")
	}
}

func TestChartPullAndCache(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/helm/fake.helm/stable/redis-1.0.0.tgz")
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.chart) {
		t.Fatalf("chart status %d", res.StatusCode)
	}
	cold := f.fake.chartGets.Load()
	res, body = get(t, f.srv.URL+"/helm/fake.helm/stable/redis-1.0.0.tgz")
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.chart) || f.fake.chartGets.Load() != cold {
		t.Fatal("warm chart hit upstream or failed")
	}
	versions, _ := f.db.ListVersions(context.Background(), "helm", "", 10)
	found := false
	for _, v := range versions {
		if v.Name == "redis" && v.Version == "1.0.0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("redis-1.0.0 missing from inventory: %+v", versions)
	}
}

func TestChartPolicyDeny(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/helm/fake.helm/stable/redis-0.9.0.tgz")
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no-old-redis") {
		t.Fatalf("status %d body %s, want 403 naming rule", res.StatusCode, body)
	}
	if f.fake.chartGets.Load() != 0 {
		t.Fatal("denied chart must not reach upstream")
	}
}

func TestChartFromFile(t *testing.T) {
	cases := []struct{ file, name, version string }{
		{"redis-17.3.2.tgz", "redis", "17.3.2"},
		{"cert-manager-v1.14.0.tgz", "cert-manager", "v1.14.0"},
		{"ingress-nginx-4.10.0.tgz", "ingress-nginx", "4.10.0"},
		{"plain.tgz", "plain", ""},
	}
	for _, tc := range cases {
		name, version := chartFromFile(tc.file)
		if name != tc.name || version != tc.version {
			t.Errorf("chartFromFile(%q) = %q,%q want %q,%q", tc.file, name, version, tc.name, tc.version)
		}
	}
}
