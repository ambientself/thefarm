// Package pypi implements the Python simple repository API (PEP 503 HTML and
// PEP 691 JSON) as a pull-through cache.
//
//	pip install --index-url http://farm/pypi/pypi.org/simple requests
//
// Index pages are cached as stored originals and rewritten at serve time:
// every file URL becomes /pypi/f/<sha256|->/<host>/<path>, carrying the
// expected hash in the path so the file fetch can verify it server-side
// (URL fragments never reach the server, and a query string would break
// PEP 658's "append .metadata" rule — a path segment survives both).
package pypi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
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
	maxIndexSize = 64 << 20
	// fileTTL marks file pointers effectively immutable (PyPI files never
	// change; they can only be yanked, which the index reflects).
	fileTTL = int64(100 * 365 * 24 * 3600)
)

// Adapter implements core.ProtocolAdapter for PyPI-style simple indexes.
type Adapter struct {
	s *core.Services
}

// New returns the pypi adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "pypi" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/pypi" }

// Routes implements core.ProtocolAdapter.
func (a *Adapter) Routes(s *core.Services) chi.Router {
	a.s = s
	r := chi.NewRouter()
	r.Get("/*", a.dispatch)
	r.Head("/*", a.dispatch)
	return r
}

func (a *Adapter) dispatch(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(chi.URLParam(r, "*"), "/")
	// File form: f/<sha256|->/<host>/<path...>
	if strings.HasPrefix(rest, "f/") {
		parts := strings.SplitN(rest[2:], "/", 3)
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			a.writeError(w, http.StatusNotFound, "expected /pypi/f/<sha256>/<host>/<path>")
			return
		}
		if parts[0] != "-" && digest.NewDigestFromEncoded(digest.SHA256, parts[0]).Validate() != nil {
			a.writeError(w, http.StatusBadRequest, "file hash must be 64 hex digits of sha256, or -")
			return
		}
		a.file(w, r, parts[0], parts[1], parts[2])
		return
	}
	// Index form: <host>/simple[/<project>[/]]
	hostkey, sub, ok := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	if !ok || !strings.HasPrefix(sub, "simple") {
		a.writeError(w, http.StatusNotFound, "expected /pypi/<upstream-host>/simple/<project>/")
		return
	}
	project := strings.TrimPrefix(strings.TrimPrefix(sub, "simple"), "/")
	if project == "" {
		// The full project list is enormous and rarely wanted through a
		// proxy; pip never needs it for installs.
		a.writeError(w, http.StatusNotFound, "root index not proxied; request /simple/<project>/")
		return
	}
	if canonical := Canonicalize(project); canonical != project {
		http.Redirect(w, r, "/pypi/"+hostkey+"/simple/"+canonical+"/", http.StatusMovedPermanently)
		return
	}
	a.index(w, r, hostkey, project)
}

// Canonicalize applies PEP 503 name normalization.
func Canonicalize(name string) string {
	return strings.ToLower(nonCanonicalRe.ReplaceAllString(name, "-"))
}

var nonCanonicalRe = regexp.MustCompile(`[-_.]+`)

// --- simple index ---

type indexResult struct {
	dgst        digest.Digest
	contentType string
	cacheHit    bool
}

func (a *Adapter) index(w http.ResponseWriter, r *http.Request, hostkey, project string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	preq := core.PolicyRequest{ArtifactType: "pypi", Upstream: hostkey, Name: project, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("pypi:%s:simple:%s:%s", hostkey, project, acceptProfile(r.Header.Values("Accept")))
	ptr, err := a.s.LivePointer(ctx, key)
	if err != nil {
		a.internalError(w, "pointer lookup", err)
		return
	}
	if ptr != nil && ptr.Fresh() {
		a.serveIndex(w, r, indexResult{dgst: digest.Digest(ptr.BlobDigest), contentType: ptr.ContentType, cacheHit: true})
		return
	}
	v, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return a.fetchIndex(ctx, hostkey, project, r.Header.Get("Accept"), key, ptr)
	})
	if err != nil {
		a.upstreamError(w, hostkey, project, err)
		return
	}
	a.serveIndex(w, r, v.(indexResult))
}

func (a *Adapter) fetchIndex(ctx context.Context, hostkey, project, accept, key string, prev *meta.Pointer) (indexResult, error) {
	up, err := a.s.Upstreams.Resolve("pypi", hostkey)
	if err != nil {
		return indexResult{}, err
	}
	hdr := http.Header{}
	if accept != "" {
		hdr.Set("Accept", accept)
	}
	if prev != nil && prev.ETag != "" {
		hdr.Set("If-None-Match", prev.ETag)
	}
	res, err := up.Fetch(ctx, "/simple/"+project+"/", core.FetchOptions{Header: hdr})
	if err != nil {
		return indexResult{}, err
	}
	defer res.Body.Close()
	switch {
	case res.Status == http.StatusNotModified && prev != nil:
		a.s.Meta.TouchPointer(ctx, key)
		return indexResult{dgst: digest.Digest(prev.BlobDigest), contentType: prev.ContentType, cacheHit: true}, nil
	case res.Status == http.StatusOK:
	case res.Status == http.StatusNotFound:
		return indexResult{}, errNotFound
	default:
		return indexResult{}, fmt.Errorf("upstream returned %d", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxIndexSize+1))
	if err != nil {
		return indexResult{}, fmt.Errorf("read index: %w", err)
	}
	if len(body) > maxIndexSize {
		return indexResult{}, fmt.Errorf("index exceeds %d bytes", maxIndexSize)
	}
	dgst := digest.FromBytes(body)
	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), dgst); err != nil {
		return indexResult{}, err
	}
	ct := res.Header.Get("Content-Type")
	if ct == "" {
		ct = "text/html"
	}
	if _, err := a.s.Meta.UpsertArtifact(ctx, "pypi", hostkey, project); err != nil {
		return indexResult{}, err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), ct)
	if err := a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		LastModified: res.Header.Get("Last-Modified"), ContentType: ct,
		FetchedAt: time.Now().Unix(), TTLSeconds: int64(a.s.Config.TagTTL.Seconds()),
	}); err != nil {
		a.s.Log.Warn("put pointer failed", "key", key, "err", err)
	}
	return indexResult{dgst: dgst, contentType: ct}, nil
}

func (a *Adapter) serveIndex(w http.ResponseWriter, r *http.Request, ir indexResult) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, ir.dgst)
	if err != nil {
		a.internalError(w, "index read", err)
		return
	}
	raw, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		a.internalError(w, "index read", err)
		return
	}
	base := a.s.BaseURL(r)
	var rewritten []byte
	if strings.Contains(ir.contentType, "json") {
		rewritten, err = rewriteJSONIndex(raw, base)
	} else {
		rewritten, err = rewriteHTMLIndex(raw, base)
	}
	if err != nil {
		a.s.Log.Warn("index rewrite failed; serving original", "err", err)
		rewritten = raw
	}
	w.Header().Set("Content-Type", ir.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
	} else {
		w.Write(rewritten)
	}
	a.s.Inventory.RecordPull(core.PullEvent{
		BlobDigest: ir.dgst.String(), CacheHit: ir.cacheHit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

// rewriteJSONIndex rewrites PEP 691 file URLs, embedding each file's sha256
// in the farm path.
func rewriteJSONIndex(raw []byte, base string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	files, _ := doc["files"].([]any)
	for _, f := range files {
		fm, _ := f.(map[string]any)
		u, _ := fm["url"].(string)
		if u == "" {
			continue
		}
		sha := ""
		if hashes, _ := fm["hashes"].(map[string]any); hashes != nil {
			sha, _ = hashes["sha256"].(string)
		}
		if nu := farmFileURL(base, u, sha); nu != "" {
			fm["url"] = nu
		}
	}
	return json.Marshal(doc)
}

var hrefRe = regexp.MustCompile(`href="([^"]+)"`)

// rewriteHTMLIndex rewrites PEP 503 anchor hrefs, keeping #sha256= fragments
// (pip verifies with them) while also embedding the hash in the farm path.
func rewriteHTMLIndex(raw []byte, base string) ([]byte, error) {
	out := hrefRe.ReplaceAllFunc(raw, func(m []byte) []byte {
		href := string(m[len(`href="`) : len(m)-1])
		u, frag, _ := strings.Cut(href, "#")
		sha := ""
		if h, ok := strings.CutPrefix(frag, "sha256="); ok {
			sha = h
		}
		nu := farmFileURL(base, u, sha)
		if nu == "" {
			return m
		}
		if frag != "" {
			nu += "#" + frag
		}
		return []byte(`href="` + nu + `"`)
	})
	return out, nil
}

// farmFileURL maps an upstream file URL to the farm's /pypi/f/... form.
// Returns "" for URLs that should be left alone (relative, unparsable).
func farmFileURL(base, raw, sha256hex string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	if sha256hex == "" {
		sha256hex = "-"
	}
	return base + "/pypi/f/" + sha256hex + "/" + u.Host + u.Path
}

// --- files ---

func (a *Adapter) file(w http.ResponseWriter, r *http.Request, shaHex, hostkey, fpath string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	project, version := projectFromFilename(fpath[strings.LastIndex(fpath, "/")+1:])
	preq := core.PolicyRequest{ArtifactType: "pypi", Upstream: hostkey, Name: project, Version: version, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("pypi:file:%s:%s", hostkey, fpath)
	// The key carries no hash, so a copy cached by a hashless request ("-")
	// must not answer a request that names a sha256 it does not match: that
	// request refetches with verification instead.
	if ptr, _ := a.s.LivePointer(ctx, key); ptr != nil && (shaHex == "-" || ptr.BlobDigest == "sha256:"+shaHex) {
		if serve, done := adapterutil.CachedAllowed(a.s, w, r, "pypi", hostkey, project, ptr); serve || done {
			if serve {
				a.serveFile(w, r, ptr, true)
			}
			return
		}
	}

	streamed := false
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		streamed = true
		return nil, a.streamFileCold(w, r, shaHex, hostkey, fpath, project, version, key)
	})
	if streamed {
		if err != nil {
			a.s.Log.Warn("cold pypi file stream failed", "path", fpath, "err", err)
		}
		return
	}
	if err != nil {
		a.upstreamError(w, hostkey, fpath, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveFile(w, r, ptr, true)
		return
	}
	a.writeError(w, http.StatusBadGateway, "file not cached after fetch")
}

func (a *Adapter) serveFile(w http.ResponseWriter, r *http.Request, ptr *meta.Pointer, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		a.internalError(w, "file read", err)
		return
	}
	defer rc.Close()
	ct := ptr.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	http.ServeContent(w, r, "", time.Time{}, rc)
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: ptr.VersionID, BlobDigest: ptr.BlobDigest, CacheHit: hit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

func (a *Adapter) streamFileCold(w http.ResponseWriter, r *http.Request, shaHex, hostkey, fpath, project, version, key string) error {
	ctx := r.Context()
	up, err := a.s.Upstreams.Resolve("pypi", hostkey)
	if err != nil {
		a.upstreamError(w, hostkey, fpath, err)
		return err
	}
	res, err := up.Fetch(ctx, "/"+fpath, core.FetchOptions{})
	if err != nil {
		a.upstreamError(w, hostkey, fpath, err)
		return err
	}
	defer res.Body.Close()
	switch res.Status {
	case http.StatusOK:
	case http.StatusNotFound:
		a.upstreamError(w, hostkey, fpath, errNotFound)
		return errNotFound
	default:
		err := fmt.Errorf("upstream returned %d", res.Status)
		a.upstreamError(w, hostkey, fpath, err)
		return err
	}

	var expected digest.Digest
	if shaHex != "-" {
		expected = digest.NewDigestFromEncoded(digest.SHA256, shaHex)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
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
		return fmt.Errorf("cache pypi file %s: %w", fpath, err)
	}
	artID, err := a.s.Meta.UpsertArtifact(ctx, "pypi", hostkey, project)
	if err != nil {
		return err
	}
	verID, err := a.s.Meta.UpsertVersion(ctx, artID, version, dgst.String(), size)
	if err != nil {
		return err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), size, "application/octet-stream")
	a.s.Meta.LinkVersionBlob(ctx, verID, dgst.String())
	a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ContentType: "application/octet-stream",
		VersionID: verID, FetchedAt: time.Now().Unix(), TTLSeconds: fileTTL,
	})
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: verID, BlobDigest: dgst.String(), CacheHit: false,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
	return nil
}

// projectFromFilename extracts the canonical project name and version from a
// wheel or sdist filename ("left_pad-1.3.0-py3-none-any.whl", or the PEP 658
// sidecar "....whl.metadata").
func projectFromFilename(file string) (project, version string) {
	file = strings.TrimSuffix(file, ".metadata")
	stem := file
	for _, ext := range []string{".whl", ".tar.gz", ".tar.bz2", ".zip", ".egg"} {
		if strings.HasSuffix(stem, ext) {
			stem = strings.TrimSuffix(stem, ext)
			break
		}
	}
	if strings.HasSuffix(file, ".whl") || strings.HasSuffix(file, ".whl.metadata") {
		parts := strings.SplitN(stem, "-", 3)
		if len(parts) >= 2 {
			return Canonicalize(parts[0]), parts[1]
		}
		return Canonicalize(stem), ""
	}
	// sdist: the version starts at the last dash followed by a digit.
	for i := len(stem) - 1; i > 0; i-- {
		if stem[i] == '-' && i+1 < len(stem) && stem[i+1] >= '0' && stem[i+1] <= '9' {
			return Canonicalize(stem[:i]), stem[i+1:]
		}
	}
	return Canonicalize(stem), ""
}

// acceptProfile collapses Accept headers into a short cache-key token.
func acceptProfile(values []string) string {
	var parts []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
	}
	if len(parts) == 0 {
		return "default"
	}
	sort.Strings(parts)
	return digest.FromString(strings.Join(parts, "|")).Encoded()[:8]
}

// --- errors ---

var errNotFound = adapterutil.ErrNotFound

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, what string, err error) {
	adapterutil.UpstreamError(a.s.Log, w, "pypi", hostkey, what, err)
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	adapterutil.InternalError(a.s.Log, w, "pypi", what, err)
}

func (a *Adapter) writeError(w http.ResponseWriter, status int, msg string) {
	adapterutil.WriteError(w, status, msg)
}
