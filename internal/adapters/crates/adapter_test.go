package crates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
	"github.com/ambientself/thefarm/internal/core/upstream"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/server"
)

type fakeRegistry struct {
	srv       *httptest.Server
	crate     []byte
	cksum     string
	indexGets atomic.Int64
	dlGets    atomic.Int64
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{crate: []byte("pretend this is serde-1.0.0.crate")}
	sum := sha256.Sum256(f.crate)
	f.cksum = hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/config.json", func(w http.ResponseWriter, r *http.Request) {
		// Marker-free template: cargo's default append rule applies.
		fmt.Fprintf(w, `{"dl":"%s/dl","api":"%s"}`, f.srv.URL, f.srv.URL)
	})
	mux.HandleFunc("/se/rd/serde", func(w http.ResponseWriter, r *http.Request) {
		f.indexGets.Add(1)
		w.Header().Set("ETag", `"idx-v1"`)
		fmt.Fprintf(w, `{"name":"serde","vers":"0.9.0","cksum":"%s","yanked":false}`+"\n", strings.Repeat("0", 64))
		fmt.Fprintf(w, `{"name":"serde","vers":"1.0.0","cksum":"%s","yanked":false}`+"\n", f.cksum)
	})
	mux.HandleFunc("/dl/serde/1.0.0/download", func(w http.ResponseWriter, r *http.Request) {
		f.dlGets.Add(1)
		w.Write(f.crate)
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
  - id: no-old-serde
    action: deny
    match: { type: crates, name: serde, version: "semver:<1.0.0" }
`

type farm struct {
	srv  *httptest.Server
	db   *meta.DB
	fake *fakeRegistry
}

func newFarm(t *testing.T) *farm {
	t.Helper()
	fake := newFakeRegistry(t)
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
	fakeHost := fake.srv.Listener.Addr().String()
	services := &core.Services{
		Store: cas.NewMem(), Meta: db, Policy: engine, Inventory: syncRecorder{db},
		Upstreams: upstream.NewResolver(upstream.Overrides(map[string]string{
			"fake.crates": fake.srv.URL,
			fakeHost:      fake.srv.URL, // the dl template points at the fake's own host
		}), log),
		Flight: &singleflight.Group{}, Log: log, Config: config.Default(),
	}
	handler := server.New(services, []core.ProtocolAdapter{New()}, kubeid.Noop{}, "")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &farm{srv: srv, db: db, fake: fake}
}

func get(t *testing.T, url string, header map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, body
}

func TestConfigRewrite(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/crates/fake.crates/config.json", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("config status %d: %s", res.StatusCode, body)
	}
	var cfg struct {
		DL  string `json:"dl"`
		API string `json:"api"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	want := f.srv.URL + "/crates/dl/fake.crates/{crate}/{version}"
	if cfg.DL != want {
		t.Fatalf("dl = %q, want %q", cfg.DL, want)
	}
	if cfg.API != f.fake.srv.URL {
		t.Fatalf("api should stay direct, got %q", cfg.API)
	}
}

func TestIndexAndDownload(t *testing.T) {
	f := newFarm(t)
	// Sparse index file.
	res, body := get(t, f.srv.URL+"/crates/fake.crates/se/rd/serde", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"vers":"1.0.0"`) {
		t.Fatalf("index: %d %s", res.StatusCode, body)
	}
	etag := res.Header.Get("ETag")
	if etag == "" {
		t.Fatal("index response missing ETag")
	}
	// Cargo-style client revalidation gets a 304 from the farm.
	res, _ = get(t, f.srv.URL+"/crates/fake.crates/se/rd/serde", map[string]string{"If-None-Match": etag})
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("client revalidation: %d, want 304", res.StatusCode)
	}

	// Download through the rewritten dl endpoint: checksum-verified.
	res, body = get(t, f.srv.URL+"/crates/dl/fake.crates/serde/1.0.0", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.crate) {
		t.Fatalf("download: %d (%d bytes)", res.StatusCode, len(body))
	}
	cold := f.fake.dlGets.Load()
	res, body = get(t, f.srv.URL+"/crates/dl/fake.crates/serde/1.0.0", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.crate) || f.fake.dlGets.Load() != cold {
		t.Fatal("warm download hit upstream or failed")
	}

	versions, _ := f.db.ListVersions(context.Background(), "crates", "", 10)
	found := false
	for _, v := range versions {
		if v.Name == "serde" && v.Version == "1.0.0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("serde 1.0.0 missing from inventory: %+v", versions)
	}
}

func TestChecksumMismatchNotCached(t *testing.T) {
	f := newFarm(t)
	// The 0.9.0 index line advertises an all-zero cksum that the crate bytes
	// will never match — but policy denies it first; use a doctored farm
	// instead: fetch 1.0.0 whose cksum we corrupt by serving different bytes.
	f.fake.crate = []byte("tampered bytes")
	get(t, f.srv.URL+"/crates/dl/fake.crates/serde/1.0.0", nil)
	first := f.fake.dlGets.Load()
	// Not cached: next request fetches upstream again.
	get(t, f.srv.URL+"/crates/dl/fake.crates/serde/1.0.0", nil)
	if f.fake.dlGets.Load() != first+1 {
		t.Fatal("mismatching crate appears to have been cached")
	}
}

func TestPolicySemverDeny(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/crates/dl/fake.crates/serde/0.9.0", nil)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no-old-serde") {
		t.Fatalf("status %d body %s", res.StatusCode, body)
	}
	if f.fake.dlGets.Load() != 0 {
		t.Fatal("denied download reached upstream")
	}
}

func TestPrefixAndTemplate(t *testing.T) {
	prefixes := []struct{ name, want string }{
		{"a", "1"}, {"ab", "2"}, {"abc", "3/a"}, {"serde", "se/rd"}, {"tokio-util", "to/ki"},
	}
	for _, tc := range prefixes {
		if got := prefixFor(tc.name); got != tc.want {
			t.Errorf("prefixFor(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
	// Marker-free template appends the default suffix.
	if got := substituteDL("https://dl.example.com/api", "serde", "1.0.0", "x"); got != "https://dl.example.com/api/serde/1.0.0/download" {
		t.Errorf("marker-free: %q", got)
	}
	// Markered template substitutes.
	got := substituteDL("https://cdn.example.com/{lowerprefix}/{crate}-{version}.crate", "Serde", "1.0.0", "x")
	if got != "https://cdn.example.com/se/rd/Serde-1.0.0.crate" {
		t.Errorf("markered: %q", got)
	}
}
