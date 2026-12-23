// Package crates implements the Cargo sparse registry protocol as a
// pull-through cache.
//
//	# .cargo/config.toml
//	[source.crates-io]
//	replace-with = "farm"
//	[registries.farm]
//	index = "sparse+http://farm/crates/index.crates.io/"
//
// The registry's config.json is rewritten so its "dl" template points at the
// farm (/crates/dl/<host>/{crate}/{version}); without that rewrite cargo
// would download .crate files straight from the upstream CDN and bypass the
// cache. Downloads are verified against the sparse index's cksum before
// being committed.
package crates

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/adapters/adapterutil"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

const (
	maxIndexFileSize = 64 << 20
	// crateTTL marks .crate pointers effectively immutable (crates.io files
	// never change; yanking is an index-level event).
	crateTTL = int64(100 * 365 * 24 * 3600)
)

// Adapter implements core.ProtocolAdapter for Cargo sparse registries.
type Adapter struct {
	s *core.Services
}

// New returns the crates adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "crates" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/crates" }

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
	if sub, ok := strings.CutPrefix(rest, "dl/"); ok {
		parts := strings.Split(sub, "/")
		if len(parts) != 3 {
			a.writeError(w, http.StatusNotFound, "expected /crates/dl/<host>/<crate>/<version>")
			return
		}
		a.download(w, r, parts[0], parts[1], parts[2])
		return
	}
	hostkey, sub, ok := strings.Cut(rest, "/")
	if !ok || hostkey == "" || sub == "" {
		a.writeError(w, http.StatusNotFound, "expected /crates/<index-host>/<path>")
		return
	}
	if sub == "config.json" {
		a.configJSON(w, r, hostkey)
		return
	}
	a.indexFile(w, r, hostkey, sub)
}

// --- config.json ---

func configKey(hostkey string) string { return "crates:" + hostkey + ":config" }

func (a *Adapter) configJSON(w http.ResponseWriter, r *http.Request, hostkey string) {
	ctx := r.Context()
	raw, _, err := a.loadConfig(ctx, hostkey)
	if err != nil {
		a.upstreamError(w, hostkey, "config.json", err)
		return
	}
	var doc map[string]any
	rewritten := raw
	if err := json.Unmarshal(raw, &doc); err == nil {
		// All downloads route through the farm with an explicit template, so
		// the upstream's own URL shape stays an implementation detail. The
		// "api" endpoint stays direct: it serves publish/search/yank, which a
		// read-only cache does not mediate.
		doc["dl"] = a.s.BaseURL(r) + "/crates/dl/" + hostkey + "/{crate}/{version}"
		if a.s.Config.Production {
			// Cargo sends its registry token only to registries that ask.
			doc["auth-required"] = true
		}
		if b, err := json.Marshal(doc); err == nil {
			rewritten = b
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Write(rewritten)
}

// loadConfig returns the upstream's original config.json (cached).
func (a *Adapter) loadConfig(ctx context.Context, hostkey string) ([]byte, *meta.Pointer, error) {
	key := configKey(hostkey)
	ptr, _ := a.s.LivePointer(ctx, key)
	if ptr != nil && ptr.Fresh() {
		if raw, err := a.readBlob(ctx, ptr.BlobDigest); err == nil {
			return raw, ptr, nil
		}
	}
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return nil, a.fetchSmall(ctx, hostkey, "/config.json", key, int64(a.s.Config.TagTTL.Seconds()), ptr)
	})
	if err != nil {
		return nil, nil, err
	}
	ptr, _ = a.s.Meta.GetPointer(ctx, key)
	if ptr == nil {
		return nil, nil, fmt.Errorf("config.json not cached after fetch")
	}
	raw, err := a.readBlob(ctx, ptr.BlobDigest)
	return raw, ptr, err
}

// --- sparse index files ---

func (a *Adapter) indexFile(w http.ResponseWriter, r *http.Request, hostkey, sub string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	crate := sub[strings.LastIndex(sub, "/")+1:]
	preq := core.PolicyRequest{ArtifactType: "crates", Upstream: hostkey, Name: crate, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("crates:%s:index:%s", hostkey, sub)
	ptr, _ := a.s.LivePointer(ctx, key)
	if ptr == nil || !ptr.Fresh() {
		_, err, _ := a.s.Flight.Do(key, func() (any, error) {
			ferr := a.fetchSmall(ctx, hostkey, "/"+sub, key, int64(a.s.Config.TagTTL.Seconds()), ptr)
			if ferr == nil {
				a.s.Meta.UpsertArtifact(ctx, "crates", hostkey, crate)
			}
			return nil, ferr
		})
		if err != nil {
			a.upstreamError(w, hostkey, sub, err)
			return
		}
		ptr, _ = a.s.Meta.GetPointer(ctx, key)
		if ptr == nil {
			a.writeError(w, http.StatusBadGateway, "index not cached after fetch")
			return
		}
	}
	// Cargo revalidates with If-None-Match; honor it against our stored ETag.
	if ptr.ETag != "" && r.Header.Get("If-None-Match") == ptr.ETag {
		w.Header().Set("ETag", ptr.ETag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	raw, err := a.readBlob(ctx, ptr.BlobDigest)
	if err != nil {
		a.internalError(w, "index read", err)
		return
	}
	if ptr.ETag != "" {
		w.Header().Set("ETag", ptr.ETag)
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
	} else {
		w.Write(raw)
	}
	a.s.Inventory.RecordPull(core.PullEvent{
		BlobDigest: ptr.BlobDigest, CacheHit: true,
		Client: ci, UserAgent: r.UserAgent(),
	})
}

// --- crate downloads ---

func (a *Adapter) download(w http.ResponseWriter, r *http.Request, hostkey, crate, version string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	preq := core.PolicyRequest{ArtifactType: "crates", Upstream: hostkey, Name: crate, Version: version, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("crates:%s:crate:%s/%s", hostkey, crate, version)
	if ptr, _ := a.s.LivePointer(ctx, key); ptr != nil {
		if serve, done := adapterutil.CachedAllowed(a.s, w, r, "crates", hostkey, crate, ptr); serve || done {
			if serve {
				a.serveCrate(w, r, ptr, true)
			}
			return
		}
	}
	streamed := false
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		streamed = true
		return nil, a.streamCrateCold(w, r, hostkey, crate, version, key)
	})
	if streamed {
		if err != nil {
			a.s.Log.Warn("cold crate stream failed", "crate", crate, "version", version, "err", err)
		}
		return
	}
	if err != nil {
		a.upstreamError(w, hostkey, crate, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveCrate(w, r, ptr, true)
		return
	}
	a.writeError(w, http.StatusBadGateway, "crate not cached after fetch")
}

func (a *Adapter) serveCrate(w http.ResponseWriter, r *http.Request, ptr *meta.Pointer, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		a.internalError(w, "crate read", err)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/gzip")
	http.ServeContent(w, r, "", time.Time{}, rc)
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: ptr.VersionID, BlobDigest: ptr.BlobDigest, CacheHit: hit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

func (a *Adapter) streamCrateCold(w http.ResponseWriter, r *http.Request, hostkey, crate, version, key string) error {
	ctx := r.Context()
	cksum, err := a.lookupCksum(ctx, hostkey, crate, version)
	if err != nil {
		a.upstreamError(w, hostkey, crate, err)
		return err
	}
	srcURL, err := a.upstreamDownloadURL(ctx, hostkey, crate, version, cksum)
	if err != nil {
		a.upstreamError(w, hostkey, crate, err)
		return err
	}
	u, err := url.Parse(srcURL)
	if err != nil || u.Host == "" {
		err = fmt.Errorf("bad upstream dl url %q", srcURL)
		a.upstreamError(w, hostkey, crate, err)
		return err
	}
	up, err := a.s.Upstreams.Resolve("crates", u.Host)
	if err != nil {
		a.upstreamError(w, hostkey, crate, err)
		return err
	}
	path := u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	res, err := up.Fetch(ctx, path, core.FetchOptions{})
	if err != nil {
		a.upstreamError(w, hostkey, crate, err)
		return err
	}
	defer res.Body.Close()
	switch res.Status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		a.upstreamError(w, hostkey, crate, errNotFound)
		return errNotFound
	default:
		err := fmt.Errorf("upstream returned %d", res.Status)
		a.upstreamError(w, hostkey, crate, err)
		return err
	}

	expected := digest.NewDigestFromEncoded(digest.SHA256, cksum) // validated by cksumFor
	w.Header().Set("Content-Type", "application/gzip")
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
	dgst, size, err := a.s.Store.Put(ctx, io.TeeReader(res.Body, w), expected)
	if err != nil {
		return fmt.Errorf("cache crate %s-%s: %w", crate, version, err)
	}
	artID, err := a.s.Meta.UpsertArtifact(ctx, "crates", hostkey, crate)
	if err != nil {
		return err
	}
	verID, err := a.s.Meta.UpsertVersion(ctx, artID, version, dgst.String(), size)
	if err != nil {
		return err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), size, "application/gzip")
	a.s.Meta.LinkVersionBlob(ctx, verID, dgst.String())
	a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ContentType: "application/gzip",
		VersionID: verID, FetchedAt: time.Now().Unix(), TTLSeconds: crateTTL,
	})
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: verID, BlobDigest: dgst.String(), CacheHit: false,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
	return nil
}

// lookupCksum finds the crate version's sha256 in the sparse index file,
// fetching it through the normal index cache if needed.
func (a *Adapter) lookupCksum(ctx context.Context, hostkey, crate, version string) (string, error) {
	sub := indexPathFor(crate)
	key := fmt.Sprintf("crates:%s:index:%s", hostkey, sub)
	ptr, _ := a.s.LivePointer(ctx, key)
	if ptr == nil {
		_, err, _ := a.s.Flight.Do(key, func() (any, error) {
			return nil, a.fetchSmall(ctx, hostkey, "/"+sub, key, int64(a.s.Config.TagTTL.Seconds()), nil)
		})
		if err != nil {
			return "", err
		}
		ptr, _ = a.s.Meta.GetPointer(ctx, key)
		if ptr == nil {
			return "", fmt.Errorf("index file for %s not cached after fetch", crate)
		}
	}
	raw, err := a.readBlob(ctx, ptr.BlobDigest)
	if err != nil {
		return "", err
	}
	if cksum := cksumFor(raw, version); cksum != "" {
		return cksum, nil
	}
	return "", fmt.Errorf("version %s not in index for %s, or has no valid sha256 cksum", version, crate)
}

// cksumFor returns the sha256 cksum the sparse index file raw lists for
// version, "" when the version is absent or its cksum is not 64 hex digits:
// a crate whose checksum cannot be verified is never cached.
func cksumFor(raw []byte, version string) string {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20) // index lines are a few KB; a longer line ends the search
	for sc.Scan() {
		var line struct {
			Vers  string `json:"vers"`
			Cksum string `json:"cksum"`
		}
		if json.Unmarshal(sc.Bytes(), &line) == nil && line.Vers == version {
			if digest.NewDigestFromEncoded(digest.SHA256, line.Cksum).Validate() != nil {
				return ""
			}
			return line.Cksum
		}
	}
	return ""
}

// upstreamDownloadURL builds the real download URL from the upstream's
// original config.json dl template.
func (a *Adapter) upstreamDownloadURL(ctx context.Context, hostkey, crate, version, cksum string) (string, error) {
	raw, _, err := a.loadConfig(ctx, hostkey)
	if err != nil {
		return "", err
	}
	var cfg struct {
		DL string `json:"dl"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.DL == "" {
		return "", fmt.Errorf("upstream config.json has no dl endpoint")
	}
	return substituteDL(cfg.DL, crate, version, cksum), nil
}

// substituteDL applies the registry dl template rules: marker substitution,
// or the default /{crate}/{version}/download suffix when no markers appear.
func substituteDL(tmpl, crate, version, cksum string) string {
	if !strings.Contains(tmpl, "{") {
		return tmpl + "/" + crate + "/" + version + "/download"
	}
	lower := strings.ToLower(crate)
	return strings.NewReplacer(
		"{crate}", crate,
		"{version}", version,
		"{prefix}", prefixFor(crate),
		"{lowerprefix}", prefixFor(lower),
		"{sha256-checksum}", cksum,
	).Replace(tmpl)
}

// prefixFor computes the sparse/git index fan-out prefix for a crate name.
func prefixFor(name string) string {
	switch len(name) {
	case 0:
		return ""
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3/" + name[:1]
	default:
		return name[:2] + "/" + name[2:4]
	}
}

// indexPathFor is the sparse index file path for a crate name.
func indexPathFor(name string) string {
	lower := strings.ToLower(name)
	return prefixFor(lower) + "/" + lower
}

// --- shared small-document fetch ---

func (a *Adapter) fetchSmall(ctx context.Context, hostkey, path, key string, ttl int64, prev *meta.Pointer) error {
	up, err := a.s.Upstreams.Resolve("crates", hostkey)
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
	body, err := io.ReadAll(io.LimitReader(res.Body, maxIndexFileSize+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(body) > maxIndexFileSize {
		return fmt.Errorf("%s exceeds %d bytes", path, maxIndexFileSize)
	}
	dgst := digest.FromBytes(body)
	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), dgst); err != nil {
		return err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), "text/plain")
	return a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		ContentType: "text/plain", FetchedAt: time.Now().Unix(), TTLSeconds: ttl,
	})
}

func (a *Adapter) readBlob(ctx context.Context, dgst string) ([]byte, error) {
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(dgst))
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// --- errors ---

var errNotFound = adapterutil.ErrNotFound

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, what string, err error) {
	adapterutil.UpstreamError(a.s.Log, w, "crates", hostkey, what, err)
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	adapterutil.InternalError(a.s.Log, w, "crates", what, err)
}

func (a *Adapter) writeError(w http.ResponseWriter, status int, msg string) {
	adapterutil.WriteError(w, status, msg)
}
