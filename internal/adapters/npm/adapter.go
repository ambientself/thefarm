// Package npm implements the npm registry protocol as a pull-through cache:
// /npm/<upstream-host>/<package> serves packuments with tarball URLs rewritten
// to the farm, and /npm/<upstream-host>/<package>/-/<file> serves integrity-
// verified tarballs. Point a client at it with
// `npm install --registry=http://farm/npm/registry.npmjs.org`.
package npm

import (
	"bytes"
	"context"
	"encoding/base64"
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
	// maxPackumentSize bounds packument documents; the worst offenders
	// (@types/node full packuments) run tens of MB.
	maxPackumentSize = 128 << 20
	corgiAccept      = "application/vnd.npm.install-v1+json"
	// tarballTTL marks tarball pointers effectively immutable.
	tarballTTL = int64(100 * 365 * 24 * 3600)
)

// Adapter implements core.ProtocolAdapter for npm.
type Adapter struct {
	s *core.Services
}

// New returns the npm adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "npm" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/npm" }

// Routes implements core.ProtocolAdapter.
func (a *Adapter) Routes(s *core.Services) chi.Router {
	a.s = s
	r := chi.NewRouter()
	r.HandleFunc("/*", a.dispatch)
	return r
}

func (a *Adapter) dispatch(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPut, http.MethodPost, http.MethodDelete:
		// npm publish/unpublish: the farm is a read-only cache.
		a.writeError(w, http.StatusMethodNotAllowed, "thefarm is a read-only pull-through cache; publish to the upstream registry")
		return
	default:
		a.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rest := strings.Trim(chi.URLParam(r, "*"), "/")
	// chi hands back the escaped path; npm encodes scoped names as
	// @scope%2Fname.
	if unescaped, err := url.PathUnescape(rest); err == nil {
		rest = unescaped
	}
	hostkey, sub, ok := strings.Cut(rest, "/")
	if !ok || hostkey == "" {
		a.writeError(w, http.StatusNotFound, "expected /npm/<upstream-host>/<package>")
		return
	}
	switch {
	case strings.HasPrefix(sub, "-/"):
		// Registry meta endpoints (audit, security advisories, search): not
		// proxied. npm degrades gracefully on 404.
		a.writeError(w, http.StatusNotFound, "registry meta endpoints are not proxied")
	case strings.Contains(sub, "/-/"):
		name, file, _ := strings.Cut(sub, "/-/")
		a.tarball(w, r, hostkey, name, file)
	default:
		if !validPackageName(sub) {
			a.writeError(w, http.StatusNotFound, "not a package name")
			return
		}
		a.packument(w, r, hostkey, sub)
	}
}

func validPackageName(name string) bool {
	if name == "" || strings.Contains(name, "/-/") {
		return false
	}
	segs := strings.Split(name, "/")
	switch len(segs) {
	case 1:
		return !strings.HasPrefix(name, "@")
	case 2:
		return strings.HasPrefix(segs[0], "@") && segs[1] != ""
	default:
		return false
	}
}

// --- packuments ---

type packumentResult struct {
	dgst        digest.Digest
	contentType string
	cacheHit    bool
}

func (a *Adapter) packument(w http.ResponseWriter, r *http.Request, hostkey, name string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	preq := core.PolicyRequest{ArtifactType: "npm", Upstream: hostkey, Name: name, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	profile := "full"
	accept := "application/json"
	if strings.Contains(r.Header.Get("Accept"), corgiAccept) {
		profile = "corgi"
		accept = r.Header.Get("Accept")
	}
	key := packumentKey(hostkey, name, profile)

	ptr, err := a.s.LivePointer(ctx, key)
	if err != nil {
		a.internalError(w, "pointer lookup", err)
		return
	}
	if ptr != nil && ptr.Fresh() {
		a.servePackument(w, r, hostkey, name, packumentResult{
			dgst: digest.Digest(ptr.BlobDigest), contentType: ptr.ContentType, cacheHit: true,
		})
		return
	}
	v, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return a.fetchPackument(ctx, hostkey, name, accept, key, ptr)
	})
	if err != nil {
		a.upstreamError(w, hostkey, name, err)
		return
	}
	a.servePackument(w, r, hostkey, name, v.(packumentResult))
}

func packumentKey(hostkey, name, profile string) string {
	return fmt.Sprintf("npm:%s:packument:%s:%s", hostkey, name, profile)
}

func upstreamPackagePath(name string) string {
	// Scoped packages go upstream with an encoded slash: /@scope%2Fname.
	return "/" + strings.Replace(name, "/", "%2F", 1)
}

func (a *Adapter) fetchPackument(ctx context.Context, hostkey, name, accept, key string, prev *meta.Pointer) (packumentResult, error) {
	up, err := a.s.Upstreams.Resolve("npm", hostkey)
	if err != nil {
		return packumentResult{}, err
	}
	hdr := http.Header{}
	hdr.Set("Accept", accept)
	if prev != nil && prev.ETag != "" {
		hdr.Set("If-None-Match", prev.ETag)
	}
	res, err := up.Fetch(ctx, upstreamPackagePath(name), core.FetchOptions{Header: hdr})
	if err != nil {
		return packumentResult{}, err
	}
	defer res.Body.Close()
	switch {
	case res.Status == http.StatusNotModified && prev != nil:
		a.s.Meta.TouchPointer(ctx, key)
		return packumentResult{dgst: digest.Digest(prev.BlobDigest), contentType: prev.ContentType, cacheHit: true}, nil
	case res.Status == http.StatusOK:
	case res.Status == http.StatusNotFound:
		return packumentResult{}, errNotFound
	default:
		return packumentResult{}, fmt.Errorf("upstream returned %d", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPackumentSize+1))
	if err != nil {
		return packumentResult{}, fmt.Errorf("read packument: %w", err)
	}
	if len(body) > maxPackumentSize {
		return packumentResult{}, fmt.Errorf("packument exceeds %d bytes", maxPackumentSize)
	}
	dgst := digest.FromBytes(body)
	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), dgst); err != nil {
		return packumentResult{}, err
	}
	ct := res.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	if _, err := a.s.Meta.UpsertArtifact(ctx, "npm", hostkey, name); err != nil {
		return packumentResult{}, err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), ct)
	ptr := meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		LastModified: res.Header.Get("Last-Modified"), ContentType: ct,
		FetchedAt: time.Now().Unix(), TTLSeconds: int64(a.s.Config.TagTTL.Seconds()),
	}
	if err := a.s.Meta.PutPointer(ctx, ptr); err != nil {
		a.s.Log.Warn("put pointer failed", "key", key, "err", err)
	}
	return packumentResult{dgst: dgst, contentType: ct}, nil
}

// servePackument rewrites every dist.tarball URL in the stored original to
// point at the farm, then serves the result.
func (a *Adapter) servePackument(w http.ResponseWriter, r *http.Request, hostkey, name string, pr packumentResult) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, pr.dgst)
	if err != nil {
		a.internalError(w, "packument read", err)
		return
	}
	raw, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		a.internalError(w, "packument read", err)
		return
	}
	rewritten, err := rewritePackument(raw, a.s.BaseURL(r), hostkey, name)
	if err != nil {
		a.s.Log.Warn("packument rewrite failed; serving original", "name", name, "err", err)
		rewritten = raw
	}
	w.Header().Set("Content-Type", pr.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
	} else {
		w.Write(rewritten)
	}
	a.s.Inventory.RecordPull(core.PullEvent{
		BlobDigest: pr.dgst.String(), CacheHit: pr.cacheHit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

func rewritePackument(raw []byte, base, hostkey, name string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	versions, _ := doc["versions"].(map[string]any)
	for _, v := range versions {
		vm, _ := v.(map[string]any)
		dist, _ := vm["dist"].(map[string]any)
		if dist == nil {
			continue
		}
		tarball, _ := dist["tarball"].(string)
		if tarball == "" {
			continue
		}
		file := tarball[strings.LastIndex(tarball, "/")+1:]
		dist["tarball"] = base + "/npm/" + hostkey + "/" + name + "/-/" + file
	}
	return json.Marshal(doc)
}

// --- tarballs ---

func (a *Adapter) tarball(w http.ResponseWriter, r *http.Request, hostkey, name, file string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	version := versionFromFile(name, file)
	preq := core.PolicyRequest{ArtifactType: "npm", Upstream: hostkey, Name: name, Version: version, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("npm:%s:tarball:%s:%s", hostkey, name, file)
	if ptr, _ := a.s.LivePointer(ctx, key); ptr != nil {
		if serve, done := adapterutil.CachedAllowed(a.s, w, r, "npm", hostkey, name, ptr); serve || done {
			if serve {
				a.serveTarball(w, r, ptr, true)
			}
			return
		}
	}

	streamed := false
	v, err, _ := a.s.Flight.Do(key, func() (any, error) {
		streamed = true
		return nil, a.streamTarballCold(w, r, hostkey, name, file, version, key)
	})
	_ = v
	if streamed {
		if err != nil {
			a.s.Log.Warn("cold tarball stream failed", "name", name, "file", file, "err", err)
		}
		return
	}
	if err != nil {
		a.upstreamError(w, hostkey, name, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveTarball(w, r, ptr, true)
		return
	}
	a.writeError(w, http.StatusBadGateway, "tarball not cached after fetch")
}

func (a *Adapter) serveTarball(w http.ResponseWriter, r *http.Request, ptr *meta.Pointer, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		a.internalError(w, "tarball read", err)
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

// streamTarballCold fetches the tarball at the URL the packument advertised,
// verifying against its integrity hash while streaming to the client.
func (a *Adapter) streamTarballCold(w http.ResponseWriter, r *http.Request, hostkey, name, file, version, key string) error {
	ctx := r.Context()
	srcURL, expected, exactVersion, err := a.lookupDist(ctx, hostkey, name, file)
	if err != nil {
		a.upstreamError(w, hostkey, name, err)
		return err
	}
	if exactVersion != "" {
		version = exactVersion
	}

	fetchHost, fetchPath := hostkey, "/"+name+"/-/"+file
	if u, err := url.Parse(srcURL); err == nil && u.Host != "" {
		fetchHost, fetchPath = u.Host, u.Path
	}
	up, err := a.s.Upstreams.Resolve("npm", fetchHost)
	if err != nil {
		a.upstreamError(w, hostkey, name, err)
		return err
	}
	res, err := up.Fetch(ctx, fetchPath, core.FetchOptions{})
	if err != nil {
		a.upstreamError(w, hostkey, name, err)
		return err
	}
	defer res.Body.Close()
	if res.Status != http.StatusOK {
		err := fmt.Errorf("upstream returned %d", res.Status)
		if res.Status == http.StatusNotFound {
			err = errNotFound
		}
		a.upstreamError(w, hostkey, name, err)
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if cl := res.Header.Get("Content-Length"); cl != "" {
		w.Header().Set("Content-Length", cl)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}

	if expected == "" {
		// No integrity in the packument (pre-2017 uploads use sha1 only,
		// which the CAS doesn't speak): proxy without caching.
		a.s.Log.Warn("npm tarball has no cacheable integrity; proxying uncached", "name", name, "file", file)
		_, err := io.Copy(w, res.Body)
		return err
	}
	// The cache commit and inventory writes must not die with the client: one
	// that closes its connection as the last byte arrives (curl does) would
	// cancel the S3 completion — artifact served but nothing cached or
	// recorded. Mid-stream disconnects still abort via the response writer
	// and the upstream body, which keep the request context.
	ctx = context.WithoutCancel(ctx)
	dgst, size, err := a.s.Store.Put(ctx, io.TeeReader(res.Body, w), expected)
	if err != nil {
		return fmt.Errorf("cache tarball %s: %w", file, err)
	}
	artID, err := a.s.Meta.UpsertArtifact(ctx, "npm", hostkey, name)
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
		VersionID: verID, FetchedAt: time.Now().Unix(), TTLSeconds: tarballTTL,
	})
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: verID, BlobDigest: dgst.String(), CacheHit: false,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
	return nil
}

// lookupDist finds the tarball's upstream URL, integrity digest, and version
// from the cached packument (fetching one if needed: npm always asks for the
// packument first, so this is rare).
func (a *Adapter) lookupDist(ctx context.Context, hostkey, name, file string) (srcURL string, expected digest.Digest, version string, err error) {
	var raw []byte
	for _, profile := range []string{"corgi", "full"} {
		ptr, _ := a.s.Meta.GetPointer(ctx, packumentKey(hostkey, name, profile))
		if ptr == nil {
			continue
		}
		rc, _, gerr := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
		if gerr != nil {
			continue
		}
		raw, _ = io.ReadAll(rc)
		rc.Close()
		if raw != nil {
			break
		}
	}
	if raw == nil {
		pr, ferr := a.fetchPackument(ctx, hostkey, name, "application/json",
			packumentKey(hostkey, name, "full"), nil)
		if ferr != nil {
			return "", "", "", ferr
		}
		rc, _, gerr := a.s.Store.Get(ctx, pr.dgst)
		if gerr != nil {
			return "", "", "", gerr
		}
		raw, _ = io.ReadAll(rc)
		rc.Close()
	}
	return distFor(raw, file)
}

// distFor finds file's tarball URL, integrity digest, and version in a
// packument.
func distFor(raw []byte, file string) (srcURL string, expected digest.Digest, version string, err error) {
	var doc struct {
		Versions map[string]struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", "", "", fmt.Errorf("parse packument: %w", err)
	}
	for ver, v := range doc.Versions {
		t := v.Dist.Tarball
		if t == "" {
			continue
		}
		if t[strings.LastIndex(t, "/")+1:] == file {
			return t, digestFromIntegrity(v.Dist.Integrity), ver, nil
		}
	}
	return "", "", "", errNotFound
}

// digestFromIntegrity converts an SRI string ("sha512-<b64> ...") to a digest
// the CAS can verify. Returns "" when no supported algorithm is present.
func digestFromIntegrity(integrity string) digest.Digest {
	for _, part := range strings.Fields(integrity) {
		alg, b64, ok := strings.Cut(part, "-")
		if !ok {
			continue
		}
		var da digest.Algorithm
		switch alg {
		case "sha512":
			da = digest.SHA512
		case "sha384":
			da = digest.SHA384
		case "sha256":
			da = digest.SHA256
		default:
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		// A truncated or empty hash would be an invalid digest, which the
		// CAS rejects only after the client was already sent a 200.
		if d := digest.NewDigestFromBytes(da, raw); d.Validate() == nil {
			return d
		}
	}
	return ""
}

// versionFromFile derives the version from "<base>-<version>.tgz".
func versionFromFile(name, file string) string {
	base := name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		base = name[i+1:]
	}
	v := strings.TrimSuffix(file, ".tgz")
	if strings.HasPrefix(v, base+"-") {
		return strings.TrimPrefix(v, base+"-")
	}
	return ""
}

// --- errors ---

var errNotFound = adapterutil.ErrNotFound

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, name string, err error) {
	adapterutil.UpstreamError(a.s.Log, w, "npm", hostkey, "package "+name, err)
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	adapterutil.InternalError(a.s.Log, w, "npm", what, err)
}

func (a *Adapter) writeError(w http.ResponseWriter, status int, msg string) {
	adapterutil.WriteError(w, status, msg)
}
