package pypi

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

type fakePypi struct {
	srv       *httptest.Server
	wheel     []byte
	wheelSha  string
	metadata  []byte
	indexGets atomic.Int64
	fileGets  atomic.Int64
}

func newFakePypi(t *testing.T) *fakePypi {
	t.Helper()
	f := &fakePypi{
		wheel:    []byte("pretend this is a wheel"),
		metadata: []byte("Metadata-Version: 2.1\nName: left-pad\n"),
	}
	sum := sha256.Sum256(f.wheel)
	f.wheelSha = hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/simple/left-pad/", func(w http.ResponseWriter, r *http.Request) {
		f.indexGets.Add(1)
		filesHost := f.srv.Listener.Addr().String()
		if strings.Contains(r.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json") {
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			json.NewEncoder(w).Encode(map[string]any{
				"meta": map[string]any{"api-version": "1.1"},
				"name": "left-pad",
				"files": []map[string]any{{
					"filename":      "left_pad-1.3.0-py3-none-any.whl",
					"url":           "http://" + filesHost + "/packages/left_pad-1.3.0-py3-none-any.whl",
					"hashes":        map[string]string{"sha256": f.wheelSha},
					"core-metadata": map[string]string{"sha256": "irrelevant"},
				}},
			})
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!DOCTYPE html><html><body>
<a href="http://%s/packages/left_pad-1.3.0-py3-none-any.whl#sha256=%s" data-core-metadata="true">left_pad-1.3.0-py3-none-any.whl</a>
</body></html>`, filesHost, f.wheelSha)
	})
	mux.HandleFunc("/packages/left_pad-1.3.0-py3-none-any.whl", func(w http.ResponseWriter, r *http.Request) {
		f.fileGets.Add(1)
		w.Write(f.wheel)
	})
	mux.HandleFunc("/packages/left_pad-1.3.0-py3-none-any.whl.metadata", func(w http.ResponseWriter, r *http.Request) {
		f.fileGets.Add(1)
		w.Write(f.metadata)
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
  - id: no-requests2
    action: deny
    match: { type: pypi, name: requests2 }
`

type farm struct {
	srv  *httptest.Server
	db   *meta.DB
	fake *fakePypi
}

func newFarm(t *testing.T) *farm {
	t.Helper()
	fake := newFakePypi(t)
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
			"fake.pypi": fake.srv.URL,
			fakeHost:    fake.srv.URL,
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

func TestJSONIndexRewriteAndFile(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/pypi/fake.pypi/simple/left-pad/",
		map[string]string{"Accept": "application/vnd.pypi.simple.v1+json"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("index status %d: %s", res.StatusCode, body)
	}
	var doc struct {
		Files []struct {
			URL    string            `json:"url"`
			Hashes map[string]string `json:"hashes"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	fakeHost := f.fake.srv.Listener.Addr().String()
	wantURL := f.srv.URL + "/pypi/f/" + f.fake.wheelSha + "/" + fakeHost + "/packages/left_pad-1.3.0-py3-none-any.whl"
	if doc.Files[0].URL != wantURL {
		t.Fatalf("file url = %q, want %q", doc.Files[0].URL, wantURL)
	}
	if doc.Files[0].Hashes["sha256"] != f.fake.wheelSha {
		t.Fatal("hashes must be preserved")
	}

	// Fetch the file through the rewritten URL; verify content and caching.
	res, body = get(t, doc.Files[0].URL, nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.wheel) {
		t.Fatalf("file status %d", res.StatusCode)
	}
	cold := f.fake.fileGets.Load()
	res, body = get(t, doc.Files[0].URL, nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.wheel) || f.fake.fileGets.Load() != cold {
		t.Fatal("warm file hit upstream or failed")
	}

	// PEP 658: appending .metadata to the rewritten URL must work.
	res, body = get(t, doc.Files[0].URL+".metadata", nil)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.metadata) {
		t.Fatalf("metadata status %d: %s", res.StatusCode, body)
	}

	versions, _ := f.db.ListVersions(context.Background(), "pypi", "", 10)
	found := false
	for _, v := range versions {
		if v.Name == "left-pad" && v.Version == "1.3.0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("left-pad 1.3.0 missing from inventory: %+v", versions)
	}
}

func TestHTMLIndexRewrite(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/pypi/fake.pypi/simple/left-pad/",
		map[string]string{"Accept": "text/html"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("index status %d", res.StatusCode)
	}
	fakeHost := f.fake.srv.Listener.Addr().String()
	want := f.srv.URL + "/pypi/f/" + f.fake.wheelSha + "/" + fakeHost +
		"/packages/left_pad-1.3.0-py3-none-any.whl#sha256=" + f.fake.wheelSha
	if !strings.Contains(string(body), `href="`+want+`"`) {
		t.Fatalf("html href not rewritten with fragment preserved:\n%s", body)
	}
}

func TestCanonicalRedirect(t *testing.T) {
	f := newFarm(t)
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/pypi/fake.pypi/simple/Left_Pad/", nil)
	res, err := http.DefaultTransport.RoundTrip(req) // no auto-follow
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("status %d, want 301", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/pypi/fake.pypi/simple/left-pad/" {
		t.Fatalf("location %q", loc)
	}
}

func TestPolicyDeny(t *testing.T) {
	f := newFarm(t)
	res, body := get(t, f.srv.URL+"/pypi/fake.pypi/simple/requests2/", nil)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no-requests2") {
		t.Fatalf("status %d body %s", res.StatusCode, body)
	}
	if f.fake.indexGets.Load() != 0 {
		t.Fatal("denied request reached upstream")
	}
}

func TestProjectFromFilename(t *testing.T) {
	cases := []struct{ file, project, version string }{
		{"left_pad-1.3.0-py3-none-any.whl", "left-pad", "1.3.0"},
		{"left_pad-1.3.0-py3-none-any.whl.metadata", "left-pad", "1.3.0"},
		{"python-dateutil-2.8.2.tar.gz", "python-dateutil", "2.8.2"},
		{"requests-2.31.0.tar.gz", "requests", "2.31.0"},
		{"Django-4.2.zip", "django", "4.2"},
	}
	for _, tc := range cases {
		p, v := projectFromFilename(tc.file)
		if p != tc.project || v != tc.version {
			t.Errorf("projectFromFilename(%q) = %q,%q want %q,%q", tc.file, p, v, tc.project, tc.version)
		}
	}
}

func TestHashlessCopyDoesNotAnswerHashedRequest(t *testing.T) {
	f := newFarm(t)
	host := f.fake.srv.Listener.Addr().String()
	path := "/" + host + "/packages/left_pad-1.3.0-py3-none-any.whl"
	good := f.fake.wheel

	// A hashless request caches whatever the upstream sent at that moment.
	f.fake.wheel = []byte("tampered wheel")
	if res, body := get(t, f.srv.URL+"/pypi/f/-"+path, nil); res.StatusCode != 200 || string(body) != "tampered wheel" {
		t.Fatalf("hashless fetch: %d %q", res.StatusCode, body)
	}
	// A request naming the index's sha256 must not be served that copy.
	f.fake.wheel = good
	res, body := get(t, f.srv.URL+"/pypi/f/"+f.fake.wheelSha+path, nil)
	if res.StatusCode != 200 || string(body) != string(good) {
		t.Fatalf("hashed fetch served %d %q, want the verified wheel", res.StatusCode, body)
	}
	// A malformed hash is refused rather than cached unverified.
	if res, _ := get(t, f.srv.URL+"/pypi/f/not-a-sha"+path, nil); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed hash: got %d, want 400", res.StatusCode)
	}
}
