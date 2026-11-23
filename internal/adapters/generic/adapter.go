// Package generic implements a URL-keyed pull-through cache for arbitrary
// HTTP(S) artifacts: GitHub release binaries, tarballs, apt/apk repository
// files — anything a cluster fetches by plain URL.
//
//	curl -LO http://farm/generic/github.com/cli/cli/releases/download/v2.64.0/gh_2.64.0_linux_amd64.tar.gz
//
// Content is cached under the requested URL with TTL + conditional
// revalidation (immutability is unknowable in general); bodies are stored by
// computed digest in the CAS, so identical content is never stored twice.
// Upstream redirect chains (GitHub -> signed CDN URLs) are followed
// server-side and never used as cache keys.
package generic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

// Adapter implements core.ProtocolAdapter for generic HTTP artifacts.
type Adapter struct {
	s *core.Services
}

// New returns the generic adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "generic" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/generic" }

// Routes implements core.ProtocolAdapter.
func (a *Adapter) Routes(s *core.Services) chi.Router {
	a.s = s
	r := chi.NewRouter()
	r.Get("/*", a.serve)
	r.Head("/*", a.serve)
	return r
}

func (a *Adapter) serve(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(chi.URLParam(r, "*"), "/")
	hostkey, fpath, ok := strings.Cut(rest, "/")
	if !ok || hostkey == "" || fpath == "" {
		a.writeError(w, http.StatusNotFound, "expected /generic/<host>/<path>")
		return
	}
	if r.URL.RawQuery != "" {
		fpath += "?" + r.URL.RawQuery
	}
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	preq := core.PolicyRequest{ArtifactType: "generic", Upstream: hostkey, Name: fpath, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("generic:%s:%s", hostkey, fpath)
	ptr, _ := a.s.LivePointer(ctx, key)
	if ptr != nil && ptr.Fresh() {
		a.serveCached(w, r, ptr, true)
		return
	}

	streamed := false
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		streamed = true
		return nil, a.streamCold(w, r, hostkey, fpath, key, ptr)
	})
	if streamed {
		if err != nil {
			a.s.Log.Warn("cold generic stream failed", "host", hostkey, "path", fpath, "err", err)
		}
		return
	}
	if err != nil {
		a.upstreamError(w, hostkey, fpath, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveCached(w, r, ptr, true)
		return
	}
	a.writeError(w, http.StatusBadGateway, "not cached after fetch")
}

func (a *Adapter) serveCached(w http.ResponseWriter, r *http.Request, ptr *meta.Pointer, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		a.internalError(w, "read", err)
		return
	}
	defer rc.Close()
	ct := ptr.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Thefarm-Digest", ptr.BlobDigest)
	http.ServeContent(w, r, "", time.Time{}, rc)
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: ptr.VersionID, BlobDigest: ptr.BlobDigest, CacheHit: hit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

// streamCold fetches (or revalidates) from the upstream, streaming to the
// client while hashing into the CAS.
func (a *Adapter) streamCold(w http.ResponseWriter, r *http.Request, hostkey, fpath, key string, prev *meta.Pointer) error {
	ctx := r.Context()
	up, err := a.s.Upstreams.Resolve("generic", hostkey)
	if err != nil {
		a.upstreamError(w, hostkey, fpath, err)
		return err
	}
	hdr := http.Header{}
	if prev != nil {
		if prev.ETag != "" {
			hdr.Set("If-None-Match", prev.ETag)
		}
		if prev.LastModified != "" {
			hdr.Set("If-Modified-Since", prev.LastModified)
		}
	}
	res, err := up.Fetch(ctx, "/"+fpath, core.FetchOptions{Header: hdr})
	if err != nil {
		// A revalidation failure against an existing cache entry degrades to
		// serving the stale copy rather than failing the client.
		if prev != nil {
			a.s.Log.Warn("revalidation failed; serving stale", "host", hostkey, "path", fpath, "err", err)
			a.serveCached(w, r, prev, true)
			return nil
		}
		a.upstreamError(w, hostkey, fpath, err)
		return err
	}
	defer res.Body.Close()
	switch {
	case res.Status == http.StatusNotModified && prev != nil:
		a.s.Meta.TouchPointer(ctx, key)
		a.serveCached(w, r, prev, true)
		return nil
	case res.Status == http.StatusOK:
	case res.Status == http.StatusNotFound, res.Status == http.StatusGone:
		a.upstreamError(w, hostkey, fpath, errNotFound)
		return errNotFound
	default:
		err := fmt.Errorf("upstream returned %d", res.Status)
		a.upstreamError(w, hostkey, fpath, err)
		return err
	}

	ct := res.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if cl := res.Header.Get("Content-Length"); cl != "" {
		w.Header().Set("Content-Length", cl)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}
	// Commit and inventory writes must not die with the client (see the npm
	// adapter's cold tarball path for the full story).
	ctx = context.WithoutCancel(ctx)
	dgst, size, err := a.s.Store.Put(ctx, io.TeeReader(res.Body, w), "")
	if err != nil {
		return fmt.Errorf("cache %s/%s: %w", hostkey, fpath, err)
	}
	artID, err := a.s.Meta.UpsertArtifact(ctx, "generic", hostkey, fpath)
	if err != nil {
		return err
	}
	verID, err := a.s.Meta.UpsertVersion(ctx, artID, "", dgst.String(), size)
	if err != nil {
		return err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), size, ct)
	a.s.Meta.LinkVersionBlob(ctx, verID, dgst.String())
	a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		LastModified: res.Header.Get("Last-Modified"), ContentType: ct,
		VersionID: verID, FetchedAt: time.Now().Unix(),
		TTLSeconds: int64(a.s.Config.TagTTL.Seconds()),
	})
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: verID, BlobDigest: dgst.String(), CacheHit: false,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
	return nil
}

// --- errors ---

var errNotFound = fmt.Errorf("not found upstream")

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, what string, err error) {
	if err == errNotFound {
		a.writeError(w, http.StatusNotFound, fmt.Sprintf("%s not found on %s", what, hostkey))
		return
	}
	a.s.Log.Error("generic upstream error", "host", hostkey, "what", what, "err", err)
	a.writeError(w, http.StatusBadGateway, fmt.Sprintf("upstream %s unavailable", hostkey))
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	a.s.Log.Error("generic internal error", "what", what, "err", err)
	a.writeError(w, http.StatusInternalServerError, "internal error")
}

func (a *Adapter) writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
