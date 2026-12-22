package upstream

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
)

func TestHTTPUpstreamBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "rb" || pass != "sekrit" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "private artifact")
	}))
	defer srv.Close()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	r := NewResolver(map[string]config.UpstreamConfig{
		"private.example.com": {URL: srv.URL, Username: "rb", Password: "sekrit"},
		"anon.example.com":    {URL: srv.URL},
	}, log)

	up, err := r.Resolve("generic", "private.example.com")
	if err != nil {
		t.Fatal(err)
	}
	res, err := up.Fetch(context.Background(), "/thing.tar.gz", core.FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Status != http.StatusOK || string(body) != "private artifact" {
		t.Fatalf("authed fetch: %d %q", res.Status, body)
	}

	// Without credentials the same upstream rejects us — proving the auth
	// header is per-host, not global.
	anon, _ := r.Resolve("generic", "anon.example.com")
	res, err = anon.Fetch(context.Background(), "/thing.tar.gz", core.FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Status != http.StatusUnauthorized {
		t.Fatalf("anonymous fetch: %d, want 401", res.Status)
	}
}

func TestBlockPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "internal")
	}))
	defer srv.Close()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	r := NewResolver(map[string]config.UpstreamConfig{"mirror.internal": {URL: srv.URL}}, log)
	r.BlockPrivate()

	// A client-chosen host key naming a loopback (or metadata) address is
	// refused at dial time, for every artifact type.
	hostKey := srv.Listener.Addr().String()
	for _, typ := range []string{"generic", "oci"} {
		up, err := r.Resolve(typ, hostKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := up.Fetch(context.Background(), "/v2/", core.FetchOptions{}); err == nil || !strings.Contains(err.Error(), "non-public") {
			t.Errorf("%s fetch from %s: err %v, want a non-public refusal", typ, hostKey, err)
		}
	}
	// A configured private mirror still works.
	up, _ := r.Resolve("generic", "mirror.internal")
	res, err := up.Fetch(context.Background(), "/x", core.FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Status != http.StatusOK {
		t.Fatalf("configured mirror: %d", res.Status)
	}
}
