// Package gomod implements the Go module proxy protocol (GOPROXY) as a
// pull-through cache, including the /sumdb passthrough that keeps checksum
// database verification working through the proxy.
//
//	GOPROXY=http://farm/gomod/proxy.golang.org go mod download
//
// Immutable per-version files (.info/.mod/.zip) are cached forever; the
// mutable @v/list and @latest endpoints revalidate on the tag TTL. Module
// paths arrive !-escaped per the protocol and are unescaped for policy and
// inventory.
package gomod

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/opencontainers/go-digest"
	"golang.org/x/mod/module"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

const (
	maxMetaSize = 16 << 20 // @v/list, @latest, .info, .mod, sumdb records
	// immutableTTL marks per-version pointers effectively immutable.
	immutableTTL = int64(100 * 365 * 24 * 3600)
)

// Adapter implements core.ProtocolAdapter for the Go module proxy protocol.
type Adapter struct {
	s *core.Services
}

// New returns the gomod adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "gomod" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/gomod" }

// Routes implements core.ProtocolAdapter.
func (a *Adapter) Routes(s *core.Services) chi.Router {
	a.s = s
	r := chi.NewRouter()
	r.Get("/*", a.dispatch)
	r.Head("/*", a.dispatch)
	return r
}

func (a *Adapter) dispatch(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(chi.URLParam(r, "*"), "/")
	hostkey, sub, ok := strings.Cut(rest, "/")
	if !ok || hostkey == "" {
		http.Error(w, "expected /gomod/<upstream-host>/<module>/@v/<file>", http.StatusNotFound)
		return
	}
	switch {
	case strings.HasPrefix(sub, "sumdb/"):
		a.sumdb(w, r, hostkey, strings.TrimPrefix(sub, "sumdb/"))
	case strings.HasSuffix(sub, "/@latest"):
		a.mutable(w, r, hostkey, strings.TrimSuffix(sub, "/@latest"), "@latest")
	case strings.Contains(sub, "/@v/"):
		mod, file, _ := strings.Cut(sub, "/@v/")
		if file == "list" {
			a.mutable(w, r, hostkey, mod, "@v/list")
			return
		}
		a.versionFile(w, r, hostkey, mod, file)
	default:
		http.Error(w, "not a module proxy path", http.StatusNotFound)
	}
}

func unescape(escaped string) string {
	if m, err := module.UnescapePath(escaped); err == nil {
		return m
	}
	return escaped
}

func unescapeVersion(escaped string) string {
	if v, err := module.UnescapeVersion(escaped); err == nil {
		return v
	}
	return escaped
}

func (a *Adapter) gate(w http.ResponseWriter, r *http.Request, hostkey, modEscaped, version string) bool {
	ctx := r.Context()
	preq := core.PolicyRequest{
		ArtifactType: "gomod", Upstream: hostkey,
		Name: unescape(modEscaped), Version: unescapeVersion(version),
		Client: core.ClientFromContext(ctx),
	}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		// The go command surfaces the response body text.
		http.Error(w, fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason), http.StatusForbidden)
		return false
	}
	return true
}

// --- mutable endpoints: @v/list, @latest ---

func (a *Adapter) mutable(w http.ResponseWriter, r *http.Request, hostkey, mod, what string) {
	if !a.gate(w, r, hostkey, mod, "") {
		return
	}
	ctx := r.Context()
	key := fmt.Sprintf("gomod:%s:%s:%s", hostkey, what, mod)
	upPath := "/" + mod + "/" + what

	ptr, _ := a.s.LivePointer(ctx, key)
	if ptr != nil && ptr.Fresh() {
		a.serveSmall(w, r, ptr, true)
		return
	}
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return nil, a.fetchSmall(ctx, hostkey, upPath, key, int64(a.s.Config.TagTTL.Seconds()), ptr, 0)
	})
	if err != nil {
		a.upstreamError(w, hostkey, upPath, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveSmall(w, r, ptr, false)
		return
	}
	http.Error(w, "not cached after fetch", http.StatusBadGateway)
}

// --- immutable per-version files: .info, .mod, .zip ---

func (a *Adapter) versionFile(w http.ResponseWriter, r *http.Request, hostkey, mod, file string) {
	versionEsc, ext, ok := splitVersionFile(file)
	if !ok {
		http.Error(w, "expected <version>.info, .mod or .zip", http.StatusNotFound)
		return
	}
	if !a.gate(w, r, hostkey, mod, versionEsc) {
		return
	}
	ctx := r.Context()
	key := fmt.Sprintf("gomod:%s:file:%s/@v/%s", hostkey, mod, file)
	if ptr, _ := a.s.LivePointer(ctx, key); ptr != nil {
		// Served only when linked to an allowed version of this module;
		// files cached before .info/.mod were linked refetch once.
		_, dec, found, err := a.s.AllowContent(ctx, "gomod", hostkey, unescape(mod), ptr.BlobDigest)
		switch {
		case err != nil:
			a.internalError(w, "content gate", err)
			return
		case found && !dec.Allow:
			http.Error(w, fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason), http.StatusForbidden)
			return
		case found:
			a.serveSmall(w, r, ptr, true)
			return
		}
	}

	upPath := "/" + mod + "/@v/" + file
	if ext == "zip" {
		// Zips stream: tee to the client while hashing into the CAS.
		streamed := false
		_, err, _ := a.s.Flight.Do(key, func() (any, error) {
			streamed = true
			return nil, a.streamZipCold(w, r, hostkey, mod, versionEsc, upPath, key)
		})
		if streamed {
			if err != nil {
				a.s.Log.Warn("cold module zip stream failed", "path", upPath, "err", err)
			}
			return
		}
		if err != nil {
			a.upstreamError(w, hostkey, upPath, err)
			return
		}
	} else {
		verID, err := a.versionRow(ctx, hostkey, mod, versionEsc, 0)
		if err != nil {
			a.internalError(w, "version row", err)
			return
		}
		_, err, _ = a.s.Flight.Do(key, func() (any, error) {
			return nil, a.fetchSmall(ctx, hostkey, upPath, key, immutableTTL, nil, verID)
		})
		if err != nil {
			a.upstreamError(w, hostkey, upPath, err)
			return
		}
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveSmall(w, r, ptr, false)
		return
	}
	http.Error(w, "not cached after fetch", http.StatusBadGateway)
}

func splitVersionFile(file string) (version, ext string, ok bool) {
	for _, e := range []string{"info", "mod", "zip"} {
		if v, found := strings.CutSuffix(file, "."+e); found && v != "" {
			return v, e, true
		}
	}
	return "", "", false
}

func (a *Adapter) versionRow(ctx context.Context, hostkey, mod, versionEsc string, size int64) (int64, error) {
	artID, err := a.s.Meta.UpsertArtifact(ctx, "gomod", hostkey, unescape(mod))
	if err != nil {
		return 0, err
	}
	return a.s.Meta.UpsertVersion(ctx, artID, unescapeVersion(versionEsc), "", size)
}

func (a *Adapter) streamZipCold(w http.ResponseWriter, r *http.Request, hostkey, mod, versionEsc, upPath, key string) error {
	ctx := r.Context()
	up, err := a.s.Upstreams.Resolve("gomod", hostkey)
	if err != nil {
		a.upstreamError(w, hostkey, upPath, err)
		return err
	}
	res, err := up.Fetch(ctx, upPath, core.FetchOptions{})
	if err != nil {
		a.upstreamError(w, hostkey, upPath, err)
		return err
	}
	defer res.Body.Close()
	switch res.Status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		a.upstreamError(w, hostkey, upPath, errNotFound)
		return errNotFound
	default:
		err := fmt.Errorf("upstream returned %d", res.Status)
		a.upstreamError(w, hostkey, upPath, err)
		return err
	}
	w.Header().Set("Content-Type", "application/zip")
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
		return fmt.Errorf("cache module zip %s: %w", upPath, err)
	}
	verID, err := a.versionRow(ctx, hostkey, mod, versionEsc, size)
	if err != nil {
		return err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), size, "application/zip")
	a.s.Meta.LinkVersionBlob(ctx, verID, dgst.String())
	a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ContentType: "application/zip",
		VersionID: verID, FetchedAt: time.Now().Unix(), TTLSeconds: immutableTTL,
	})
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: verID, BlobDigest: dgst.String(), CacheHit: false,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
	return nil
}

// --- sumdb passthrough ---

// sumdb proxies /sumdb/<db-host>/<path> to https://<db-host>/<path> per the
// module proxy protocol, so clients keep verifying against sum.golang.org
// without direct network access. Responses are cached on the tag TTL.
func (a *Adapter) sumdb(w http.ResponseWriter, r *http.Request, hostkey, rest string) {
	dbHost, dbPath, ok := strings.Cut(rest, "/")
	if !ok || dbHost == "" {
		http.Error(w, "expected /sumdb/<db-host>/<path>", http.StatusNotFound)
		return
	}
	if dbPath == "supported" {
		w.WriteHeader(http.StatusOK)
		return
	}
	ctx := r.Context()
	key := fmt.Sprintf("gomod:sumdb:%s:%s", dbHost, dbPath)
	ptr, _ := a.s.LivePointer(ctx, key)
	if ptr != nil && ptr.Fresh() {
		a.serveSmall(w, r, ptr, true)
		return
	}
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return nil, a.fetchSumdb(ctx, dbHost, "/"+dbPath, key, ptr)
	})
	if err != nil {
		a.upstreamError(w, dbHost, dbPath, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveSmall(w, r, ptr, false)
		return
	}
	http.Error(w, "not cached after fetch", http.StatusBadGateway)
}

func (a *Adapter) fetchSumdb(ctx context.Context, dbHost, path, key string, prev *meta.Pointer) error {
	return a.fetchSmallFrom(ctx, "gomod", dbHost, path, key, int64(a.s.Config.TagTTL.Seconds()), prev, 0)
}

// --- shared small-document fetch/serve ---

func (a *Adapter) fetchSmall(ctx context.Context, hostkey, path, key string, ttl int64, prev *meta.Pointer, versionID int64) error {
	return a.fetchSmallFrom(ctx, "gomod", hostkey, path, key, ttl, prev, versionID)
}

func (a *Adapter) fetchSmallFrom(ctx context.Context, kind, hostkey, path, key string, ttl int64, prev *meta.Pointer, versionID int64) error {
	up, err := a.s.Upstreams.Resolve(kind, hostkey)
	if err != nil {
		return err
	}
	hdr := http.Header{}
	if prev != nil && prev.ETag != "" {
		hdr.Set("If-None-Match", prev.ETag)
	}
	res, err := up.Fetch(ctx, path, core.FetchOptions{Header: hdr})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.Status == http.StatusNotModified && prev != nil:
		a.s.Meta.TouchPointer(ctx, key)
		return nil
	case res.Status == http.StatusOK:
	case res.Status == http.StatusNotFound, res.Status == http.StatusGone:
		return errNotFound
	default:
		return fmt.Errorf("upstream returned %d", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxMetaSize+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(body) > maxMetaSize {
		return fmt.Errorf("%s exceeds %d bytes", path, maxMetaSize)
	}
	dgst := digest.FromBytes(body)
	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), dgst); err != nil {
		return err
	}
	ct := res.Header.Get("Content-Type")
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), ct)
	if versionID != 0 {
		// .info and .mod: the link is what lets the content gate serve them.
		a.s.Meta.LinkVersionBlob(ctx, versionID, dgst.String())
	}
	return a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		ContentType: ct, VersionID: versionID,
		FetchedAt: time.Now().Unix(), TTLSeconds: ttl,
	})
}

func (a *Adapter) serveSmall(w http.ResponseWriter, r *http.Request, ptr *meta.Pointer, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		a.internalError(w, "read", err)
		return
	}
	defer rc.Close()
	ct := ptr.ContentType
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	http.ServeContent(w, r, "", time.Time{}, rc)
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: ptr.VersionID, BlobDigest: ptr.BlobDigest, CacheHit: hit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

// --- errors ---

var errNotFound = fmt.Errorf("not found upstream")

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, what string, err error) {
	if err == errNotFound {
		// The go client expects 404/410 for unknown versions and falls
		// through its proxy list correctly.
		http.Error(w, fmt.Sprintf("%s not found on %s", what, hostkey), http.StatusNotFound)
		return
	}
	a.s.Log.Error("gomod upstream error", "host", hostkey, "what", what, "err", err)
	http.Error(w, fmt.Sprintf("upstream %s unavailable", hostkey), http.StatusBadGateway)
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	a.s.Log.Error("gomod internal error", "what", what, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
