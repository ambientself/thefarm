package gomod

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

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
	"github.com/ambientself/thefarm/internal/core/upstream"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/server"
)

type fakeProxy struct {
	srv       *httptest.Server
	zip       []byte
	proxyGets atomic.Int64
	sumdbGets atomic.Int64
}

func newFakeProxy(t *testing.T) *fakeProxy {
	t.Helper()
	f := &fakeProxy{zip: []byte("pretend this is a module zip with lots of bytes")}
	mux := http.NewServeMux()
	// Escaped module path: golang.org/x/text and a capitalized one.
	mux.HandleFunc("/golang.org/x/text/@v/list", func(w http.ResponseWriter, r *http.Request) {
		f.proxyGets.Add(1)
		fmt.Fprint(w, "v0.16.0\nv0.17.0\n")
	})
	mux.HandleFunc("/golang.org/x/text/@latest", func(w http.ResponseWriter, r *http.Request) {
		f.proxyGets.Add(1)
		fmt.Fprint(w, `{"Version":"v0.17.0","Time":"2024-08-01T00:00:00Z"}`)
	})
	mux.HandleFunc("/golang.org/x/text/@v/v0.17.0.info", func(w http.ResponseWriter, r *http.Request) {
		f.proxyGets.Add(1)
		fmt.Fprint(w, `{"Version":"v0.17.0","Time":"2024-08-01T00:00:00Z"}`)
	})
	mux.HandleFunc("/golang.org/x/text/@v/v0.17.0.mod", func(w http.ResponseWriter, r *http.Request) {
		f.proxyGets.Add(1)
		fmt.Fprint(w, "module golang.org/x/text\n\ngo 1.18\n")
	})
	mux.HandleFunc("/golang.org/x/text/@v/v0.17.0.zip", func(w http.ResponseWriter, r *http.Request) {
		f.proxyGets.Add(1)
		w.Write(f.zip)
	})
	mux.HandleFunc("/github.com/!azure/thing/@v/v1.0.0.info", func(w http.ResponseWriter, r *http.Request) {
		f.proxyGets.Add(1)
		fmt.Fprint(w, `{"Version":"v1.0.0"}`)
	})
	// sumdb endpoints (served from the "checksum db host" fake).
	mux.HandleFunc("/lookup/golang.org/x/text@v0.17.0", func(w http.ResponseWriter, r *http.Request) {
		f.sumdbGets.Add(1)
		fmt.Fprint(w, "12345\ngolang.org/x/text v0.17.0 h1:fake\n")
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
  - id: no-azure
    action: deny
    match: { type: gomod, name: "github.com/Azure/**" }
`

type farm struct {
	srv  *httptest.Server
	db   *meta.DB
	fake *fakeProxy
}

func newFarm(t *testing.T) *farm {
	t.Helper()
	fake := newFakeProxy(t)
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
		Upstreams: upstream.NewResolver(upstream.Overrides(map[string]string{
			"fake.proxy": fake.srv.URL,
			"fake.sumdb": fake.srv.URL,
		}), log),
		Flight: &singleflight.Group{}, Log: log, Config: config.Default(),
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

func TestModuleFlow(t *testing.T) {
	f := newFarm(t)
	base := f.srv.URL + "/gomod/fake.proxy/golang.org/x/text"

	res, body := get(t, base+"/@v/list")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "v0.17.0") {
		t.Fatalf("list: %d %s", res.StatusCode, body)
	}
	res, body = get(t, base+"/@latest")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "v0.17.0") {
		t.Fatalf("latest: %d %s", res.StatusCode, body)
	}
	res, body = get(t, base+"/@v/v0.17.0.info")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"v0.17.0"`) {
		t.Fatalf("info: %d %s", res.StatusCode, body)
	}
	res, body = get(t, base+"/@v/v0.17.0.mod")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "module golang.org/x/text") {
		t.Fatalf("mod: %d %s", res.StatusCode, body)
	}
	res, body = get(t, base+"/@v/v0.17.0.zip")
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, f.fake.zip) {
		t.Fatalf("zip: %d (%d bytes)", res.StatusCode, len(body))
	}

	// Warm: immutable files must not refetch; list/@latest are fresh within
	// TTL so they also come from cache.
	cold := f.fake.proxyGets.Load()
	for _, p := range []string{"/@v/list", "/@latest", "/@v/v0.17.0.info", "/@v/v0.17.0.mod", "/@v/v0.17.0.zip"} {
		res, _ := get(t, base+p)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("warm %s: %d", p, res.StatusCode)
		}
	}
	if got := f.fake.proxyGets.Load(); got != cold {
		t.Fatalf("warm requests hit upstream: %d -> %d", cold, got)
	}

	versions, _ := f.db.ListVersions(context.Background(), "gomod", "", 10)
	found := false
	for _, v := range versions {
		if v.Name == "golang.org/x/text" && v.Version == "v0.17.0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("golang.org/x/text v0.17.0 missing from inventory: %+v", versions)
	}
}

func TestEscapedModulePolicy(t *testing.T) {
	f := newFarm(t)
	// github.com/Azure/thing arrives escaped as github.com/!azure/thing and
	// must be denied by the glob on the UNescaped name.
	res, body := get(t, f.srv.URL+"/gomod/fake.proxy/github.com/!azure/thing/@v/v1.0.0.info")
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no-azure") {
		t.Fatalf("status %d body %s, want 403 naming rule", res.StatusCode, body)
	}
	if f.fake.proxyGets.Load() != 0 {
		t.Fatal("denied request reached upstream")
	}
}

func TestSumdbPassthrough(t *testing.T) {
	f := newFarm(t)
	res, _ := get(t, f.srv.URL+"/gomod/fake.proxy/sumdb/fake.sumdb/supported")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("supported: %d", res.StatusCode)
	}
	res, body := get(t, f.srv.URL+"/gomod/fake.proxy/sumdb/fake.sumdb/lookup/golang.org/x/text@v0.17.0")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "golang.org/x/text v0.17.0") {
		t.Fatalf("lookup: %d %s", res.StatusCode, body)
	}
	cold := f.fake.sumdbGets.Load()
	res, _ = get(t, f.srv.URL+"/gomod/fake.proxy/sumdb/fake.sumdb/lookup/golang.org/x/text@v0.17.0")
	if res.StatusCode != http.StatusOK || f.fake.sumdbGets.Load() != cold {
		t.Fatal("warm sumdb lookup hit upstream")
	}
}

func TestSplitVersionFile(t *testing.T) {
	cases := []struct {
		in, version, ext string
		ok               bool
	}{
		{"v0.17.0.info", "v0.17.0", "info", true},
		{"v1.2.3-pre.1.mod", "v1.2.3-pre.1", "mod", true},
		{"v2.0.0+incompatible.zip", "v2.0.0+incompatible", "zip", true},
		{"list", "", "", false},
		{".zip", "", "", false},
	}
	for _, tc := range cases {
		v, e, ok := splitVersionFile(tc.in)
		if v != tc.version || e != tc.ext || ok != tc.ok {
			t.Errorf("splitVersionFile(%q) = %q,%q,%v", tc.in, v, e, ok)
		}
	}
}
