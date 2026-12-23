package oci

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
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

// fakeRegistry is an upstream OCI registry requiring the bearer-token dance.
type fakeRegistry struct {
	srv           *httptest.Server
	manifest      []byte
	manifestDgst  digest.Digest
	index         []byte // library/twin:multi, whose one platform is manifest
	config        []byte
	configDgst    digest.Digest
	layer         []byte
	layerDgst     digest.Digest
	manifestGets  atomic.Int64
	blobGets      atomic.Int64
	tokenRequests atomic.Int64
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{
		config: []byte(`{"architecture":"amd64","os":"linux"}`),
		layer:  []byte("pretend this is a gzipped layer tarball"),
	}
	f.configDgst = digest.FromBytes(f.config)
	f.layerDgst = digest.FromBytes(f.layer)
	manifest := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    f.configDgst.String(),
			"size":      len(f.config),
		},
		"layers": []map[string]any{{
			"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest":    f.layerDgst.String(),
			"size":      len(f.layer),
		}},
	}
	var err error
	f.manifest, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	f.manifestDgst = digest.FromBytes(f.manifest)
	f.index, _ = json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    f.manifestDgst.String(),
			"size":      len(f.manifest),
			"platform":  map[string]string{"os": "linux", "architecture": "amd64"},
		}},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.tokenRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token":"testtoken"}`)
	})
	authed := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer testtoken" {
				w.Header().Set("WWW-Authenticate",
					fmt.Sprintf(`Bearer realm=%q,service="fake"`, f.srv.URL+"/token"))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/v2/", authed(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.Write([]byte("{}"))
		case "/v2/library/thing/manifests/1.0", "/v2/library/thing/manifests/" + f.manifestDgst.String():
			f.manifestGets.Add(1)
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", f.manifestDgst.String())
			w.Write(f.manifest)
		case "/v2/library/twin/manifests/multi":
			f.manifestGets.Add(1)
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			w.Write(f.index)
		case "/v2/library/thing/blobs/" + f.configDgst.String():
			f.blobGets.Add(1)
			w.Write(f.config)
		case "/v2/library/thing/blobs/" + f.layerDgst.String():
			f.blobGets.Add(1)
			w.Write(f.layer)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// syncRecorder writes inventory events synchronously so tests can assert rows
// immediately.
type syncRecorder struct{ db *meta.DB }

func (s syncRecorder) RecordPull(ev core.PullEvent) {
	s.db.InsertEvents(context.Background(), []meta.PullRow{{
		At: 1, VersionID: ev.VersionID, BlobDigest: ev.BlobDigest, CacheHit: ev.CacheHit,
		ClientIP: ev.Client.IP, UserAgent: ev.UserAgent,
	}}, nil)
}

func (s syncRecorder) RecordDecision(ev core.DecisionEvent) {
	s.db.InsertEvents(context.Background(), nil, []meta.DecisionRow{{
		At: 1, Allowed: ev.Result.Allow, RuleID: ev.Result.RuleID, Reason: ev.Result.Reason,
		ArtifactType: ev.Request.ArtifactType, Upstream: ev.Request.Upstream,
		Name: ev.Request.Name, Version: ev.Request.Version,
	}})
}

const testPolicy = `
version: 1
default: allow
rules:
  - id: block-floating-latest
    action: deny
    reason: "pin your tags"
    match: { type: oci, version: latest }
`

type farm struct {
	srv        *httptest.Server
	db         *meta.DB
	fake       *fakeRegistry
	services   *core.Services
	engine     *policy.Engine
	policyPath string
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
	if err := os.WriteFile(policyPath, []byte(testPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	engine, err := policy.New(policyPath, log)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(fake.srv.URL)
	_ = u
	services := &core.Services{
		Store:     cas.NewMem(),
		Meta:      db,
		Policy:    engine,
		Inventory: syncRecorder{db},
		Upstreams: upstream.NewResolver(upstream.Overrides(map[string]string{"fake.test": fake.srv.URL}), log),
		Flight:    &singleflight.Group{},
		Log:       log,
		Config:    config.Default(),
	}
	handler := server.New(services, []core.ProtocolAdapter{New()}, kubeid.Noop{}, "")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &farm{srv: srv, db: db, fake: fake, services: services, engine: engine, policyPath: policyPath}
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

func TestPullThrough(t *testing.T) {
	f := newFarm(t)
	base := f.srv.URL + "/v2/fake.test/library/thing"

	// Ping.
	res, _ := get(t, f.srv.URL+"/v2/", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("ping status %d", res.StatusCode)
	}

	// Cold manifest by tag.
	res, body := get(t, base+"/manifests/1.0",
		map[string]string{"Accept": "application/vnd.oci.image.manifest.v1+json"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("manifest status %d: %s", res.StatusCode, body)
	}
	if !bytes.Equal(body, f.fake.manifest) {
		t.Fatal("manifest body mismatch")
	}
	if got := res.Header.Get("Docker-Content-Digest"); got != f.fake.manifestDgst.String() {
		t.Fatalf("Docker-Content-Digest = %q", got)
	}
	if f.fake.tokenRequests.Load() == 0 {
		t.Fatal("expected the upstream token dance to have happened")
	}

	// Cold blobs.
	for _, d := range []digest.Digest{f.fake.configDgst, f.fake.layerDgst} {
		res, body := get(t, base+"/blobs/"+d.String(), nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("blob %s status %d", d, res.StatusCode)
		}
		if digest.FromBytes(body) != d {
			t.Fatalf("blob %s content mismatch", d)
		}
	}
	coldManifestGets := f.fake.manifestGets.Load()
	coldBlobGets := f.fake.blobGets.Load()

	// Warm pulls: everything from cache, upstream counters frozen.
	res, body = get(t, base+"/manifests/1.0",
		map[string]string{"Accept": "application/vnd.oci.image.manifest.v1+json"})
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.manifest) {
		t.Fatalf("warm manifest: %d", res.StatusCode)
	}
	for _, d := range []digest.Digest{f.fake.configDgst, f.fake.layerDgst} {
		if res, _ := get(t, base+"/blobs/"+d.String(), nil); res.StatusCode != http.StatusOK {
			t.Fatalf("warm blob status %d", res.StatusCode)
		}
	}
	if f.fake.manifestGets.Load() != coldManifestGets || f.fake.blobGets.Load() != coldBlobGets {
		t.Fatalf("warm pulls hit upstream: manifests %d->%d blobs %d->%d",
			coldManifestGets, f.fake.manifestGets.Load(), coldBlobGets, f.fake.blobGets.Load())
	}

	// Manifest by digest comes from the CAS too.
	res, body = get(t, base+"/manifests/"+f.fake.manifestDgst.String(), nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.manifest) {
		t.Fatalf("manifest by digest: %d", res.StatusCode)
	}
	if f.fake.manifestGets.Load() != coldManifestGets {
		t.Fatal("manifest by digest should not refetch")
	}

	// Range request on a cached blob.
	res, body = get(t, base+"/blobs/"+f.fake.layerDgst.String(),
		map[string]string{"Range": "bytes=8-11"})
	if res.StatusCode != http.StatusPartialContent {
		t.Fatalf("range status %d", res.StatusCode)
	}
	if string(body) != string(f.fake.layer[8:12]) {
		t.Fatalf("range body %q", body)
	}

	// Inventory recorded the artifact.
	versions, err := f.db.ListVersions(context.Background(), "oci", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range versions {
		if v.Upstream == "fake.test" && v.Name == "library/thing" && v.Version == "1.0" {
			found = true
			if v.Digest != f.fake.manifestDgst.String() {
				t.Fatalf("inventory digest %s", v.Digest)
			}
			if v.PullCount == 0 {
				t.Fatal("pull_count not bumped")
			}
		}
	}
	if !found {
		t.Fatalf("artifact missing from inventory: %+v", versions)
	}
	pulls, err := f.db.ListPulls(context.Background(), 50)
	if err != nil || len(pulls) == 0 {
		t.Fatalf("no pulls recorded (%v)", err)
	}
}

func TestColdBlobReArmsScan(t *testing.T) {
	f := newFarm(t)
	ctx := context.Background()
	base := f.srv.URL + "/v2/fake.test/library/thing"

	// Manifest pull creates the version and links its children.
	if res, body := get(t, base+"/manifests/1.0",
		map[string]string{"Accept": "application/vnd.oci.image.manifest.v1+json"}); res.StatusCode != http.StatusOK {
		t.Fatalf("manifest status %d: %s", res.StatusCode, body)
	}
	verID, ok, err := f.db.VersionForBlob(ctx, f.fake.layerDgst.String())
	if err != nil || !ok {
		t.Fatalf("no version linked to the layer: ok=%v err=%v", ok, err)
	}
	// The scanner marks it scanned (no layers were cached yet).
	if err := f.db.SetVersionVulns(ctx, verID, nil); err != nil {
		t.Fatal(err)
	}
	if due, err := f.db.ImageVersionsToScan(ctx, 0, 10); err != nil || len(due) != 0 {
		t.Fatalf("version still due after scan: %v (%v)", due, err)
	}

	// A client pulls the layer: the cold blob landing re-arms the scan.
	if res, _ := get(t, base+"/blobs/"+f.fake.layerDgst.String(), nil); res.StatusCode != http.StatusOK {
		t.Fatalf("blob status %d", res.StatusCode)
	}
	due, err := f.db.ImageVersionsToScan(ctx, 0, 10)
	if err != nil || len(due) != 1 || due[0].VersionID != verID {
		t.Fatalf("blob arrival did not re-arm the scan: %v (%v)", due, err)
	}
}

func TestPolicyDeny(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/v2/fake.test/library/thing/manifests/latest", nil)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403: %s", res.StatusCode, body)
	}
	if !bytes.Contains(body, []byte("block-floating-latest")) {
		t.Fatalf("deny body should name the rule: %s", body)
	}
	if f.fake.manifestGets.Load() != 0 {
		t.Fatal("denied request must not reach upstream")
	}
	decisions, err := f.db.ListDecisions(context.Background(), 10)
	if err != nil || len(decisions) == 0 {
		t.Fatalf("no decisions recorded (%v)", err)
	}
	if decisions[0].Allowed || decisions[0].RuleID != "block-floating-latest" {
		t.Fatalf("decision row: %+v", decisions[0])
	}
}

func TestUnknownUpstreamRepo(t *testing.T) {
	f := newFarm(t)
	res, _ := get(t, f.srv.URL+"/v2/fake.test/library/nothere/manifests/1.0", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404", res.StatusCode)
	}
}

func TestSplitPath(t *testing.T) {
	cases := []struct {
		in                       string
		hostkey, name, kind, ref string
		ok                       bool
	}{
		{"docker.io/library/nginx/manifests/1.25", "docker.io", "library/nginx", "manifests", "1.25", true},
		{"ghcr.io/fluxcd/flux-cli/blobs/sha256:abc", "ghcr.io", "fluxcd/flux-cli", "blobs", "sha256:abc", true},
		{"docker.io/deep/nested/repo/path/manifests/v1", "docker.io", "deep/nested/repo/path", "manifests", "v1", true},
		{"nohost/manifests/1.0", "", "", "", "", false},
		{"docker.io/library/nginx/tags/list", "", "", "", "", false},
	}
	for _, tc := range cases {
		hostkey, name, kind, ref, ok := splitPath(tc.in)
		if ok != tc.ok || hostkey != tc.hostkey || name != tc.name || kind != tc.kind || ref != tc.ref {
			t.Errorf("splitPath(%q) = %q %q %q %q %v", tc.in, hostkey, name, kind, ref, ok)
		}
	}
}

// The CAS is shared by every repository and protocol. A cached digest must
// be served only through a repository with an allowed manifest that
// references it.
func TestCachedContentFollowsRepoPolicy(t *testing.T) {
	f := newFarm(t)
	ctx := context.Background()
	thing := f.srv.URL + "/v2/fake.test/library/thing"
	accept := map[string]string{"Accept": "application/vnd.oci.image.manifest.v1+json"}
	if res, body := get(t, thing+"/manifests/1.0", accept); res.StatusCode != http.StatusOK {
		t.Fatalf("manifest: %d %s", res.StatusCode, body)
	}
	if res, _ := get(t, thing+"/blobs/"+f.fake.layerDgst.String(), nil); res.StatusCode != http.StatusOK {
		t.Fatalf("layer via its own repo: %d", res.StatusCode)
	}
	// Something another protocol cached, such as an npm tarball.
	npmDgst, _, err := f.services.Store.Put(ctx, strings.NewReader("an npm tarball"), "")
	if err != nil {
		t.Fatal(err)
	}
	blobGets := f.fake.blobGets.Load()

	for _, c := range []struct{ url, why string }{
		{f.srv.URL + "/v2/fake.test/library/other/blobs/" + f.fake.layerDgst.String(), "cached layer via another repo"},
		{thing + "/blobs/" + npmDgst.String(), "npm content via /v2"},
		{f.srv.URL + "/v2/fake.test/library/other/manifests/" + f.fake.manifestDgst.String(), "cached manifest via another repo"},
	} {
		if res, body := get(t, c.url, nil); res.StatusCode == http.StatusOK {
			t.Errorf("%s: served (%s)", c.why, body)
		}
	}
	if f.fake.blobGets.Load() != blobGets {
		t.Error("refused blob requests reached the upstream")
	}

	// A platform manifest cached through library/thing, then referenced by
	// library/twin's index: twin may serve it and, through it, its layers.
	twin := f.srv.URL + "/v2/fake.test/library/twin"
	if res, _ := get(t, twin+"/blobs/"+f.fake.layerDgst.String(), nil); res.StatusCode == http.StatusOK {
		t.Fatal("layer served via twin before any twin manifest was pulled")
	}
	if res, body := get(t, twin+"/manifests/multi", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("twin index: %d %s", res.StatusCode, body)
	}
	if res, body := get(t, twin+"/manifests/"+f.fake.manifestDgst.String(), nil); res.StatusCode != http.StatusOK {
		t.Fatalf("twin platform manifest: %d %s", res.StatusCode, body)
	}
	if res, _ := get(t, twin+"/blobs/"+f.fake.layerDgst.String(), nil); res.StatusCode != http.StatusOK {
		t.Fatalf("layer via twin after its manifests: %d", res.StatusCode)
	}

	// Once policy denies library/thing:1.0, its cached layers and manifest
	// are not readable by digest through library/thing either.
	os.WriteFile(f.policyPath, []byte(testPolicy+`  - id: no-thing-1
    action: deny
    reason: "withdrawn"
    match: { type: oci, name: library/thing, version: "1.0" }
`), 0o644)
	if err := f.engine.Reload(); err != nil {
		t.Fatal(err)
	}
	f.services.Gate.Forget() // what SIGHUP does in main
	for _, u := range []string{thing + "/blobs/" + f.fake.layerDgst.String(), thing + "/manifests/" + f.fake.manifestDgst.String()} {
		if res, body := get(t, u, nil); res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no-thing-1") {
			t.Errorf("%s after deny: %d %s", u, res.StatusCode, body)
		}
	}
}
