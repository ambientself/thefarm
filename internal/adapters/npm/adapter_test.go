package npm

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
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
	"time"

	"github.com/opencontainers/go-digest"
	"golang.org/x/sync/singleflight"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/bundle"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
	"github.com/ambientself/thefarm/internal/core/upstream"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/server"
)

type fakeNpm struct {
	srv           *httptest.Server
	tarball       []byte
	integrity     string
	packumentGets atomic.Int64
	tarballGets   atomic.Int64
	corrupt       atomic.Bool
}

func newFakeNpm(t *testing.T) *fakeNpm {
	t.Helper()
	f := &fakeNpm{tarball: []byte("left-pad tarball bytes, pretend gzip")}
	sum := sha512.Sum512(f.tarball)
	f.integrity = "sha512-" + base64.StdEncoding.EncodeToString(sum[:])

	mux := http.NewServeMux()
	packument := func(name string) map[string]any {
		return map[string]any{
			"name":      name,
			"dist-tags": map[string]string{"latest": "1.3.0"},
			"versions": map[string]any{
				"1.3.0": map[string]any{
					"name": name, "version": "1.3.0",
					"dist": map[string]any{
						"tarball":   f.srv.URL + "/" + name + "/-/" + tarName(name) + "-1.3.0.tgz",
						"integrity": f.integrity,
					},
				},
			},
		}
	}
	serve := func(w http.ResponseWriter, name string) {
		f.packumentGets.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"v1"`)
		json.NewEncoder(w).Encode(packument(name))
	}
	mux.HandleFunc("/left-pad", func(w http.ResponseWriter, r *http.Request) { serve(w, "left-pad") })
	mux.HandleFunc("/left-pad/-/left-pad-1.3.0.tgz", func(w http.ResponseWriter, r *http.Request) {
		f.tarballGets.Add(1)
		body := f.tarball
		if f.corrupt.Load() {
			body = []byte("corrupted bytes that do not match integrity")
		}
		w.Write(body)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Scoped packument arrives URL-encoded: /@acme%2Fpkg
		if r.URL.EscapedPath() == "/@acme%2Fpkg" || r.URL.Path == "/@acme/pkg" {
			serve(w, "@acme/pkg")
			return
		}
		if r.URL.Path == "/@acme/pkg/-/pkg-1.3.0.tgz" {
			f.tarballGets.Add(1)
			w.Write(f.tarball)
			return
		}
		http.NotFound(w, r)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func tarName(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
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
  - id: kill-bad-lodash
    action: deny
    reason: "CVE"
    match: { type: npm, name: lodash, version: "semver:<4.17.21" }
  - id: block-vulnerable
    action: deny
    reason: "Known vulnerability"
    match: { type: npm, vulns: critical }
`

type farm struct {
	srv   *httptest.Server
	db    *meta.DB
	store *cas.MemStore
	fake  *fakeNpm
}

func newFarm(t *testing.T) *farm {
	t.Helper()
	fake := newFakeNpm(t)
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
	engine.SetVulnLookup(db) // as main wires it
	store := cas.NewMem()
	host := fake.srv.Listener.Addr().String()
	services := &core.Services{
		Store: store, Meta: db, Policy: engine, Inventory: syncRecorder{db},
		Upstreams: upstream.NewResolver(upstream.Overrides(map[string]string{
			"fake.npm": fake.srv.URL,
			host:       fake.srv.URL, // tarball URLs carry the fake's own host
		}), log),
		Flight: &singleflight.Group{}, Log: log, Config: config.Default(),
	}
	handler := server.New(services, []core.ProtocolAdapter{New()}, kubeid.Noop{}, "")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &farm{srv: srv, db: db, store: store, fake: fake}
}

// TestAirGapOfflineServing is the air-gap round trip end to end: farm A
// pulls from the registry, a bundle crosses the gap, and offline farm B —
// which has no route to any upstream — serves the same content from the
// import, past every TTL, while true misses fail fast.
func TestAirGapOfflineServing(t *testing.T) {
	ctx := context.Background()
	a := newFarm(t)
	get(t, a.srv.URL+"/npm/fake.npm/left-pad", nil)
	res, body := get(t, a.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, a.fake.tarball) {
		t.Fatalf("farm A tarball pull: %d", res.StatusCode)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	var buf bytes.Buffer
	if _, err := bundle.Export(ctx, a.db, a.store, &buf, log); err != nil {
		t.Fatal(err)
	}

	// Farm B: offline, no upstream overrides at all — any dial would fail.
	dir := t.TempDir()
	dbB, err := meta.Open(filepath.Join(dir, "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbB.Close() })
	storeB := cas.NewMem()
	if _, err := bundle.Import(ctx, dbB, storeB, &buf, log); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.yaml")
	os.WriteFile(policyPath, []byte(testPolicy), 0o644)
	engine, err := policy.New(policyPath, log)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetVulnLookup(dbB)
	cfgB := config.Default()
	cfgB.Offline = true
	cfgB.TagTTL = -time.Second // every mutable pointer is stale by wall clock
	resolver := upstream.NewResolver(nil, log)
	resolver.SetOffline()
	servicesB := &core.Services{
		Store: storeB, Meta: dbB, Policy: engine, Inventory: syncRecorder{dbB},
		Upstreams: resolver, Flight: &singleflight.Group{}, Log: log, Config: cfgB,
	}
	srvB := httptest.NewServer(server.New(servicesB, []core.ProtocolAdapter{New()}, kubeid.Noop{}, ""))
	t.Cleanup(srvB.Close)

	before := a.fake.packumentGets.Load() + a.fake.tarballGets.Load()

	// The packument serves from the imported pointer despite being stale,
	// with tarball URLs rewritten to B's own base.
	res, body = get(t, srvB.URL+"/npm/fake.npm/left-pad", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("offline packument: %d %s", res.StatusCode, body)
	}
	if want := srvB.URL + "/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz"; !strings.Contains(string(body), want) {
		t.Fatalf("packument not rewritten to B: want %s in %s", want, body)
	}
	res, body = get(t, srvB.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, a.fake.tarball) {
		t.Fatalf("offline tarball: %d", res.StatusCode)
	}

	// A true miss fails fast and names offline mode.
	res, body = get(t, srvB.URL+"/npm/fake.npm/never-exported", nil)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("offline miss: %d %s", res.StatusCode, body)
	}

	if after := a.fake.packumentGets.Load() + a.fake.tarballGets.Load(); after != before {
		t.Fatalf("offline farm reached the registry: %d -> %d upstream gets", before, after)
	}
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

func TestPackumentRewrite(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/npm/fake.npm/left-pad", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	var doc struct {
		Versions map[string]struct {
			Dist struct{ Tarball string } `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	want := f.srv.URL + "/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz"
	if got := doc.Versions["1.3.0"].Dist.Tarball; got != want {
		t.Fatalf("tarball URL = %q, want %q", got, want)
	}
}

func TestTarballIntegrityAndCache(t *testing.T) {
	f := newFarm(t)
	// npm's order: packument first, then tarball.
	get(t, f.srv.URL+"/npm/fake.npm/left-pad", nil)
	res, body := get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.tarball) {
		t.Fatalf("tarball status %d, %d bytes", res.StatusCode, len(body))
	}
	cold := f.fake.tarballGets.Load()

	// Warm: served from cache.
	res, body = get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.tarball) {
		t.Fatalf("warm tarball status %d", res.StatusCode)
	}
	if f.fake.tarballGets.Load() != cold {
		t.Fatal("warm tarball hit upstream")
	}

	// Inventory has the version row.
	versions, _ := f.db.ListVersions(context.Background(), "npm", "", 10)
	found := false
	for _, v := range versions {
		if v.Name == "left-pad" && v.Version == "1.3.0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("left-pad@1.3.0 missing from inventory: %+v", versions)
	}
}

func TestCorruptTarballNotCached(t *testing.T) {
	f := newFarm(t)
	get(t, f.srv.URL+"/npm/fake.npm/left-pad", nil)
	f.fake.corrupt.Store(true)
	get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	first := f.fake.tarballGets.Load()

	// Mismatch must not be committed: the next request hits upstream again.
	f.fake.corrupt.Store(false)
	res, body := get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.tarball) {
		t.Fatalf("recovery fetch failed: %d", res.StatusCode)
	}
	if f.fake.tarballGets.Load() != first+1 {
		t.Fatal("corrupted tarball appears to have been cached")
	}
}

func TestScopedPackage(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/npm/fake.npm/@acme%2Fpkg", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scoped packument status %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "/npm/fake.npm/@acme/pkg/-/pkg-1.3.0.tgz") {
		t.Fatalf("scoped tarball URL not rewritten: %s", body)
	}
	res, body = get(t, f.srv.URL+"/npm/fake.npm/@acme/pkg/-/pkg-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.tarball) {
		t.Fatalf("scoped tarball status %d", res.StatusCode)
	}
}

func TestPolicySemverDeny(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/npm/fake.npm/lodash/-/lodash-4.17.20.tgz", nil)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403: %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "kill-bad-lodash") {
		t.Fatalf("deny should name the rule: %s", body)
	}
	// The fixed version's *tarball* passes policy (name-level packument fetch
	// decides availability; this exercises version matching only).
	res, _ = get(t, f.srv.URL+"/npm/fake.npm/lodash/-/lodash-4.17.21.tgz", nil)
	if res.StatusCode == http.StatusForbidden {
		t.Fatal("4.17.21 should not be denied")
	}
}

func TestMetaEndpointsAndPublish(t *testing.T) {
	f := newFarm(t)
	res, _ := get(t, f.srv.URL+"/npm/fake.npm/-/npm/v1/security/advisories/bulk", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("audit endpoint status %d, want 404", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPut, f.srv.URL+"/npm/fake.npm/left-pad", strings.NewReader("{}"))
	res2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("publish status %d, want 405", res2.StatusCode)
	}
}

func TestVersionFromFile(t *testing.T) {
	cases := []struct{ name, file, want string }{
		{"left-pad", "left-pad-1.3.0.tgz", "1.3.0"},
		{"@acme/pkg", "pkg-2.0.0-beta.1.tgz", "2.0.0-beta.1"},
		{"weird", "other-1.0.0.tgz", ""},
	}
	for _, tc := range cases {
		if got := versionFromFile(tc.name, tc.file); got != tc.want {
			t.Errorf("versionFromFile(%q,%q) = %q, want %q", tc.name, tc.file, got, tc.want)
		}
	}
}

func TestDigestFromIntegrity(t *testing.T) {
	content := []byte("hello")
	sum := sha512.Sum512(content)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	d := digestFromIntegrity(sri)
	if d == "" {
		t.Fatal("no digest from valid sri")
	}
	if d.Algorithm().String() != "sha512" {
		t.Fatalf("algorithm %s", d.Algorithm())
	}
	if digestFromIntegrity("sha1-AAAA") != "" {
		t.Fatal("sha1 must not produce a digest")
	}
	_ = fmt.Sprintf("%s", d)
}

// TestVulnGate: the first pull of a version passes (nothing known yet); once
// the scanner has recorded a critical finding for it, the next pull is denied
// with the advisory in npm's own error output.
func TestVulnGate(t *testing.T) {
	f := newFarm(t)
	ctx := context.Background()

	get(t, f.srv.URL+"/npm/fake.npm/left-pad", nil)
	res, _ := get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("first pull: status %d", res.StatusCode)
	}

	// What a scanner sweep would have recorded.
	artID, _ := f.db.UpsertArtifact(ctx, "npm", "fake.npm", "left-pad")
	verID, _ := f.db.UpsertVersion(ctx, artID, "1.3.0", "sha256:seed", 1)
	if err := f.db.UpsertVuln(ctx, meta.VulnRecord{
		ID: "GHSA-GATE", Severity: "critical", CVSSScore: 9.8, Modified: "m1"}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetVersionVulns(ctx, verID, []meta.VersionVuln{{VulnID: "GHSA-GATE", FixedVersion: "1.3.1"}}); err != nil {
		t.Fatal(err)
	}

	res, body := get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("gated pull: status %d (%s)", res.StatusCode, body)
	}
	for _, want := range []string{"block-vulnerable", "GHSA-GATE", "critical"} {
		if !bytes.Contains(body, []byte(want)) {
			t.Fatalf("deny body missing %q: %s", want, body)
		}
	}

	// The packument (no version) still serves: resolution works, the
	// vulnerable tarball itself is what's blocked.
	if res, _ := get(t, f.srv.URL+"/npm/fake.npm/left-pad", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("packument after gate: status %d", res.StatusCode)
	}
}

// cancelingStore cancels the request context the moment Put has consumed the
// stream — the deterministic version of a client (plain curl) closing its
// connection as the last byte arrives, while the S3 commit is still running.
type cancelingStore struct {
	core.Store
	cancel atomic.Pointer[context.CancelFunc]
}

func (s *cancelingStore) Put(ctx context.Context, r io.Reader, expected digest.Digest) (digest.Digest, int64, error) {
	body, err := io.ReadAll(r) // the tee has now written every byte to the client
	if err != nil {
		return "", 0, err
	}
	if c := s.cancel.Load(); c != nil {
		(*c)() // the client vanishes here
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err // what the real S3 client returns once canceled
	}
	return s.Store.Put(ctx, bytes.NewReader(body), expected)
}

// TestColdCacheSurvivesClientClose: a client disconnect right after the final
// body byte must not cancel the cache commit — the pull must still be cached
// and recorded in the inventory (the vuln scan gate depends on that record).
func TestColdCacheSurvivesClientClose(t *testing.T) {
	fake := newFakeNpm(t)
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
	host := fake.srv.Listener.Addr().String()
	store := &cancelingStore{Store: cas.NewMem()}
	services := &core.Services{
		Store: store, Meta: db, Policy: engine, Inventory: syncRecorder{db},
		Upstreams: upstream.NewResolver(upstream.Overrides(map[string]string{
			"fake.npm": fake.srv.URL, host: fake.srv.URL,
		}), log),
		Flight: &singleflight.Group{}, Log: log, Config: config.Default(),
	}
	farmHandler := server.New(services, []core.ProtocolAdapter{New()}, kubeid.Noop{}, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		store.cancel.Store(&cancel)
		defer cancel()
		farmHandler.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(srv.Close)

	get(t, srv.URL+"/npm/fake.npm/left-pad", nil)
	get(t, srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)

	ptr, err := db.GetPointer(context.Background(), "npm:fake.npm:tarball:left-pad:left-pad-1.3.0.tgz")
	if err != nil || ptr == nil {
		t.Fatalf("tarball not cached after client-close race (ptr=%v err=%v)", ptr, err)
	}
	if ptr.VersionID == 0 {
		t.Fatal("tarball cached without a version")
	}
}

// A cache pointer is not proof on its own: the bytes it names must be linked
// to an allowed version of the package requested. A pointer to anything else
// (a stale row, a tampered bundle) is refetched and verified instead.
func TestUnlinkedPointerRefetches(t *testing.T) {
	f := newFarm(t)
	ctx := context.Background()
	planted, _, err := f.store.Put(ctx, strings.NewReader("not left-pad"), "")
	if err != nil {
		t.Fatal(err)
	}
	f.db.PutPointer(ctx, meta.Pointer{
		CacheKey:   "npm:fake.npm:tarball:left-pad:left-pad-1.3.0.tgz",
		BlobDigest: planted.String(), FetchedAt: time.Now().Unix(), TTLSeconds: 1 << 30,
	})
	res, body := get(t, f.srv.URL+"/npm/fake.npm/left-pad/-/left-pad-1.3.0.tgz", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.tarball) {
		t.Fatalf("served %d %q, want the verified upstream tarball", res.StatusCode, body)
	}
}
