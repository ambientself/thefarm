// Package oci implements the server side of the OCI Distribution API as a
// pull-through cache: /v2/<hostkey>/<repository>/{manifests,blobs}/<ref>.
// Pulling proxy.host/docker.io/library/nginx:1.25 proxies docker.io.
package oci

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

const (
	// maxManifestSize bounds manifest documents (the spec suggests 4 MiB;
	// some indexes run larger).
	maxManifestSize = 10 << 20

	defaultAccept = "application/vnd.oci.image.index.v1+json, " +
		"application/vnd.docker.distribution.manifest.list.v2+json, " +
		"application/vnd.oci.image.manifest.v1+json, " +
		"application/vnd.docker.distribution.manifest.v2+json"
)

// Adapter implements core.ProtocolAdapter for OCI.
type Adapter struct {
	s *core.Services
	// linked remembers (version, manifest) pairs whose children this process
	// already linked, so a warm by-digest manifest relinks at most once.
	linked sync.Map
}

type linkedKey struct {
	versionID int64
	dgst      digest.Digest
}

// New returns the OCI adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "oci" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/v2" }

// Routes implements core.ProtocolAdapter.
func (a *Adapter) Routes(s *core.Services) chi.Router {
	a.s = s
	r := chi.NewRouter()
	r.Get("/", a.ping)
	r.Head("/", a.ping)
	r.Get("/*", a.dispatch)
	r.Head("/*", a.dispatch)
	return r
}

func (a *Adapter) ping(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte("{}"))
}

func (a *Adapter) dispatch(w http.ResponseWriter, r *http.Request) {
	rest := chi.URLParam(r, "*")
	hostkey, name, kind, ref, ok := splitPath(rest)
	if !ok {
		a.writeError(w, http.StatusNotFound, "NAME_UNKNOWN",
			"expected /v2/<upstream-host>/<repository>/{manifests|blobs}/<reference>")
		return
	}
	name = normalizeName(hostkey, name)
	switch kind {
	case "manifests":
		a.manifest(w, r, hostkey, name, ref)
	default:
		a.blob(w, r, hostkey, name, ref)
	}
}

// splitPath parses "<hostkey>/<name...>/{manifests|blobs}/<ref>" from the end,
// since repository names contain slashes.
func splitPath(rest string) (hostkey, name, kind, ref string, ok bool) {
	for _, sep := range []string{"/manifests/", "/blobs/"} {
		i := strings.LastIndex(rest, sep)
		if i < 0 {
			continue
		}
		pre := rest[:i]
		ref = rest[i+len(sep):]
		slash := strings.Index(pre, "/")
		if slash <= 0 || ref == "" || strings.Contains(ref, "/") {
			return "", "", "", "", false
		}
		return pre[:slash], pre[slash+1:], strings.Trim(sep, "/"), ref, pre[slash+1:] != ""
	}
	return "", "", "", "", false
}

// normalizeName applies Docker Hub's implicit library/ namespace.
func normalizeName(hostkey, name string) string {
	if hostkey == "docker.io" && !strings.Contains(name, "/") {
		return "library/" + name
	}
	return name
}

// --- manifests ---

func (a *Adapter) manifest(w http.ResponseWriter, r *http.Request, hostkey, name, ref string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)

	version, dgstRef := ref, ""
	if strings.Contains(ref, ":") {
		version, dgstRef = "", ref
	}
	preq := core.PolicyRequest{
		ArtifactType: "oci", Upstream: hostkey, Name: name,
		Version: version, Digest: dgstRef, Client: ci,
	}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.s.Log.Info("policy deny", "rule", dec.RuleID, "name", hostkey+"/"+name, "ref", ref, "client", ci.IP)
		a.writeError(w, http.StatusForbidden, "DENIED",
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}
	if dgstRef != "" {
		a.manifestByDigest(w, r, hostkey, name, dgstRef)
		return
	}
	a.manifestByTag(w, r, hostkey, name, ref)
}

type manifestResult struct {
	dgst      digest.Digest
	mediaType string
	versionID int64
	cacheHit  bool
	// relink links the manifest's children to versionID while serving it: a
	// platform manifest cached through one repository's index has its
	// layers linked there, not to the repository now pulling it.
	relink bool
}

func (a *Adapter) manifestByTag(w http.ResponseWriter, r *http.Request, hostkey, name, tag string) {
	ctx := r.Context()
	accept := r.Header.Get("Accept")
	if accept == "" || accept == "*/*" {
		accept = defaultAccept
	}
	key := fmt.Sprintf("oci:%s:%s:tag:%s:%s", hostkey, name, tag, acceptProfile(r.Header.Values("Accept")))

	ptr, err := a.s.LivePointer(ctx, key)
	if err != nil {
		a.internalError(w, "pointer lookup", err)
		return
	}
	if ptr != nil && ptr.Fresh() {
		a.serveManifest(w, r, manifestResult{
			dgst: digest.Digest(ptr.BlobDigest), mediaType: ptr.ContentType,
			versionID: ptr.VersionID, cacheHit: true,
		})
		return
	}

	v, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return a.fetchManifestByTag(ctx, hostkey, name, tag, accept, key, ptr)
	})
	if err != nil {
		a.upstreamError(w, hostkey, name, "manifest", err)
		return
	}
	a.serveManifest(w, r, v.(manifestResult))
}

func (a *Adapter) fetchManifestByTag(ctx context.Context, hostkey, name, tag, accept, key string, prev *meta.Pointer) (manifestResult, error) {
	up, err := a.s.Upstreams.Resolve("oci", hostkey)
	if err != nil {
		return manifestResult{}, err
	}
	hdr := http.Header{}
	hdr.Set("Accept", accept)
	if prev != nil && prev.ETag != "" {
		hdr.Set("If-None-Match", prev.ETag)
	}
	res, err := up.Fetch(ctx, "/v2/"+name+"/manifests/"+tag, core.FetchOptions{Header: hdr, Scope: name})
	if err != nil {
		return manifestResult{}, err
	}
	defer res.Body.Close()

	switch {
	case res.Status == http.StatusNotModified && prev != nil:
		if err := a.s.Meta.TouchPointer(ctx, key); err != nil {
			a.s.Log.Warn("touch pointer failed", "key", key, "err", err)
		}
		return manifestResult{
			dgst: digest.Digest(prev.BlobDigest), mediaType: prev.ContentType,
			versionID: prev.VersionID, cacheHit: true,
		}, nil
	case res.Status == http.StatusOK:
	default:
		return manifestResult{}, &upstreamStatusError{status: res.Status}
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxManifestSize+1))
	if err != nil {
		return manifestResult{}, fmt.Errorf("read manifest: %w", err)
	}
	if len(body) > maxManifestSize {
		return manifestResult{}, fmt.Errorf("manifest exceeds %d bytes", maxManifestSize)
	}
	dgst := digest.FromBytes(body)
	if hd := res.Header.Get("Docker-Content-Digest"); hd != "" && hd != dgst.String() {
		return manifestResult{}, fmt.Errorf("upstream digest %s does not match body digest %s", hd, dgst)
	}
	mediaType := res.Header.Get("Content-Type")

	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), dgst); err != nil {
		return manifestResult{}, err
	}
	artID, err := a.s.Meta.UpsertArtifact(ctx, "oci", hostkey, name)
	if err != nil {
		return manifestResult{}, err
	}
	verID, err := a.s.Meta.UpsertVersion(ctx, artID, tag, dgst.String(), int64(len(body)))
	if err != nil {
		return manifestResult{}, err
	}
	if err := a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), mediaType); err != nil {
		return manifestResult{}, err
	}
	a.linkChildren(ctx, verID, body)
	ptr := meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		LastModified: res.Header.Get("Last-Modified"), ContentType: mediaType,
		VersionID: verID, FetchedAt: time.Now().Unix(),
		TTLSeconds: int64(a.s.Config.TagTTL.Seconds()),
	}
	if err := a.s.Meta.PutPointer(ctx, ptr); err != nil {
		a.s.Log.Warn("put pointer failed", "key", key, "err", err)
	}
	return manifestResult{dgst: dgst, mediaType: mediaType, versionID: verID}, nil
}

func (a *Adapter) manifestByDigest(w http.ResponseWriter, r *http.Request, hostkey, name, ref string) {
	ctx := r.Context()
	d, err := digest.Parse(ref)
	if err != nil {
		a.writeError(w, http.StatusBadRequest, "DIGEST_INVALID", err.Error())
		return
	}
	if has, _ := a.s.Store.Has(ctx, d); has {
		// The cached copy may belong to another repository. It is served
		// here only when a version of this repository references it and
		// policy allows that version; otherwise the upstream must confirm
		// this repository has it (the cold path below).
		verID, dec, found, err := a.s.AllowContent(ctx, "oci", hostkey, name, d.String())
		if err != nil {
			a.internalError(w, "manifest gate", err)
			return
		}
		if found && !dec.Allow {
			a.deny(w, dec)
			return
		}
		if found {
			mt, _ := a.s.Meta.BlobMediaType(ctx, d.String())
			a.serveManifest(w, r, manifestResult{dgst: d, mediaType: mt, versionID: verID, cacheHit: true, relink: true})
			return
		}
	}
	// Keyed by repository too: a fetch for another repository proves
	// nothing about this one.
	v, err, _ := a.s.Flight.Do("manifest:"+hostkey+"/"+name+"@"+d.String(), func() (any, error) {
		return a.fetchManifestByDigest(ctx, hostkey, name, d)
	})
	if err != nil {
		a.upstreamError(w, hostkey, name, "manifest", err)
		return
	}
	a.serveManifest(w, r, v.(manifestResult))
}

func (a *Adapter) fetchManifestByDigest(ctx context.Context, hostkey, name string, d digest.Digest) (manifestResult, error) {
	up, err := a.s.Upstreams.Resolve("oci", hostkey)
	if err != nil {
		return manifestResult{}, err
	}
	hdr := http.Header{}
	hdr.Set("Accept", defaultAccept)
	res, err := up.Fetch(ctx, "/v2/"+name+"/manifests/"+d.String(), core.FetchOptions{Header: hdr, Scope: name})
	if err != nil {
		return manifestResult{}, err
	}
	defer res.Body.Close()
	if res.Status != http.StatusOK {
		return manifestResult{}, &upstreamStatusError{status: res.Status}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxManifestSize+1))
	if err != nil {
		return manifestResult{}, fmt.Errorf("read manifest: %w", err)
	}
	if got := digest.FromBytes(body); got != d {
		return manifestResult{}, fmt.Errorf("manifest body digest %s does not match requested %s", got, d)
	}
	mediaType := res.Header.Get("Content-Type")
	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), d); err != nil {
		return manifestResult{}, err
	}
	if err := a.s.Meta.RecordBlob(ctx, d.String(), int64(len(body)), mediaType); err != nil {
		return manifestResult{}, err
	}
	// Attach to this repository's version that referenced this digest (a
	// platform manifest under a previously served index); create a bare
	// version row otherwise. Never another repository's version: links are
	// what lets this repository serve the manifest's blobs.
	refs, err := a.s.Meta.ReferencingVersions(ctx, "oci", hostkey, name, d.String(), 1)
	if err != nil {
		return manifestResult{}, err
	}
	ok := len(refs) > 0
	var verID int64
	if ok {
		verID = refs[0].VersionID
	} else {
		artID, err := a.s.Meta.UpsertArtifact(ctx, "oci", hostkey, name)
		if err != nil {
			return manifestResult{}, err
		}
		verID, err = a.s.Meta.UpsertVersion(ctx, artID, "", d.String(), int64(len(body)))
		if err != nil {
			return manifestResult{}, err
		}
	}
	a.linkChildren(ctx, verID, body)
	if ok {
		// New platform-manifest content attached to an existing version:
		// what the image contains may differ from what was scanned.
		if err := a.s.Meta.InvalidateScan(ctx, verID); err != nil {
			a.s.Log.Warn("invalidate scan failed", "version_id", verID, "err", err)
		}
	}
	return manifestResult{dgst: d, mediaType: mediaType, versionID: verID}, nil
}

func (a *Adapter) serveManifest(w http.ResponseWriter, r *http.Request, m manifestResult) {
	ctx := r.Context()
	rc, size, err := a.s.Store.Get(ctx, m.dgst)
	if err != nil {
		a.internalError(w, "manifest read", err)
		return
	}
	defer rc.Close()
	mt := m.mediaType
	if mt == "" {
		mt = "application/vnd.oci.image.manifest.v1+json"
	}
	w.Header().Set("Content-Type", mt)
	w.Header().Set("Docker-Content-Digest", m.dgst.String())
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	var body io.Reader = rc
	key := linkedKey{m.versionID, m.dgst}
	if m.relink && m.versionID != 0 && size <= maxManifestSize {
		if _, done := a.linked.Load(key); !done {
			// Read once, both to link and to serve: no second store read.
			b, err := io.ReadAll(rc)
			if err != nil {
				a.internalError(w, "manifest read", err)
				return
			}
			a.linkChildren(context.WithoutCancel(ctx), m.versionID, b)
			a.linked.Store(key, struct{}{})
			body = bytes.NewReader(b)
		}
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
	} else if _, err := io.Copy(w, body); err != nil {
		a.s.Log.Debug("manifest write aborted", "digest", m.dgst, "err", err)
	}
	a.s.Inventory.RecordPull(core.PullEvent{
		VersionID: m.versionID, BlobDigest: m.dgst.String(), CacheHit: m.cacheHit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

// linkChildren parses a manifest or index and records every referenced digest
// as belonging to the version — the allow-gate for later by-digest requests.
func (a *Adapter) linkChildren(ctx context.Context, versionID int64, body []byte) {
	var m struct {
		Manifests []childRef `json:"manifests"`
		Config    *childRef  `json:"config"`
		Layers    []childRef `json:"layers"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		a.s.Log.Warn("manifest parse for child links failed", "err", err)
		return
	}
	children := m.Manifests
	if m.Config != nil {
		children = append(children, *m.Config)
	}
	children = append(children, m.Layers...)
	for _, c := range children {
		if c.Digest == "" {
			continue
		}
		if err := a.s.Meta.RecordBlob(ctx, c.Digest, c.Size, c.MediaType); err != nil {
			a.s.Log.Warn("record child blob failed", "digest", c.Digest, "err", err)
			continue
		}
		if err := a.s.Meta.LinkVersionBlob(ctx, versionID, c.Digest); err != nil {
			a.s.Log.Warn("link child blob failed", "digest", c.Digest, "err", err)
		}
	}
}

type childRef struct {
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	MediaType string `json:"mediaType"`
}

// --- blobs ---

func (a *Adapter) blob(w http.ResponseWriter, r *http.Request, hostkey, name, ref string) {
	ctx := r.Context()
	d, err := digest.Parse(ref)
	if err != nil {
		a.writeError(w, http.StatusBadRequest, "DIGEST_INVALID", err.Error())
		return
	}

	// Blobs are served, cached or not, only when a manifest of this
	// repository references them and policy allows that manifest's version.
	// Clients always fetch the manifest first, which links its blobs. The
	// CAS is shared by every repository and protocol, so without this any
	// cached digest (a denied image's layer, an npm tarball) would be
	// readable through any allowed repository name.
	_, dec, found, err := a.s.AllowContent(ctx, "oci", hostkey, name, d.String())
	if err != nil {
		a.internalError(w, "blob gate", err)
		return
	}
	if !found {
		a.writeError(w, http.StatusNotFound, "BLOB_UNKNOWN",
			fmt.Sprintf("blob %s is not referenced by any manifest of %s/%s pulled through the farm; pull the manifest first", d, hostkey, name))
		return
	}
	if !dec.Allow {
		a.deny(w, dec)
		return
	}
	if has, _ := a.s.Store.Has(ctx, d); has {
		a.serveBlobFromCAS(w, r, d, true)
		return
	}

	if r.Method == http.MethodHead {
		a.headBlobUpstream(w, r, hostkey, name, d)
		return
	}

	// Singleflight: the first requester streams from upstream to its client
	// while uploading to the CAS; concurrent requesters wait, then serve from
	// the CAS.
	streamed := false
	_, err, _ = a.s.Flight.Do("blob:"+d.String(), func() (any, error) {
		streamed = true
		return nil, a.streamBlobCold(w, r, hostkey, name, d)
	})
	if streamed {
		if err != nil {
			a.s.Log.Warn("cold blob stream failed", "digest", d, "err", err)
			// Headers may already be written; nothing more we can do.
		}
		return
	}
	if err != nil {
		a.upstreamError(w, hostkey, name, "blob", err)
		return
	}
	a.serveBlobFromCAS(w, r, d, true)
}

func (a *Adapter) serveBlobFromCAS(w http.ResponseWriter, r *http.Request, d digest.Digest, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, d)
	if err != nil {
		a.internalError(w, "blob read", err)
		return
	}
	defer rc.Close()
	mt, _ := a.s.Meta.BlobMediaType(ctx, d.String())
	if mt == "" {
		mt = "application/octet-stream"
	}
	w.Header().Set("Content-Type", mt)
	w.Header().Set("Docker-Content-Digest", d.String())
	http.ServeContent(w, r, "", time.Time{}, rc)
	a.s.Inventory.RecordPull(core.PullEvent{
		BlobDigest: d.String(), CacheHit: hit,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
}

func (a *Adapter) streamBlobCold(w http.ResponseWriter, r *http.Request, hostkey, name string, d digest.Digest) error {
	ctx := r.Context()
	up, err := a.s.Upstreams.Resolve("oci", hostkey)
	if err != nil {
		a.upstreamError(w, hostkey, name, "blob", err)
		return err
	}
	res, err := up.Fetch(ctx, "/v2/"+name+"/blobs/"+d.String(), core.FetchOptions{Scope: name})
	if err != nil {
		a.upstreamError(w, hostkey, name, "blob", err)
		return err
	}
	defer res.Body.Close()
	if res.Status != http.StatusOK {
		err := &upstreamStatusError{status: res.Status}
		a.upstreamError(w, hostkey, name, "blob", err)
		return err
	}
	mt := res.Header.Get("Content-Type")
	if mt == "" {
		mt = "application/octet-stream"
	}
	w.Header().Set("Content-Type", mt)
	w.Header().Set("Docker-Content-Digest", d.String())
	if cl := res.Header.Get("Content-Length"); cl != "" {
		w.Header().Set("Content-Length", cl)
	}
	w.WriteHeader(http.StatusOK)

	// Tee: the client receives bytes as the CAS upload consumes them. On
	// digest mismatch the upload aborts uncommitted; the client's own digest
	// verification fails its pull. Nothing bad is cached.
	// Commit and inventory writes must not die with the client (see the npm
	// adapter's cold tarball path for the full story).
	ctx = context.WithoutCancel(ctx)
	_, size, err := a.s.Store.Put(ctx, io.TeeReader(res.Body, w), d)
	if err != nil {
		return fmt.Errorf("cache blob %s: %w", d, err)
	}
	if err := a.s.Meta.RecordBlob(ctx, d.String(), size, mt); err != nil {
		a.s.Log.Warn("record blob failed", "digest", d, "err", err)
	}
	// A layer just landed: images scanned while it was missing can now be
	// extracted fully, so their scans are re-armed (and the scanner kicked).
	if err := a.s.Meta.InvalidateScansForBlob(ctx, d.String()); err != nil {
		a.s.Log.Warn("invalidate scans failed", "digest", d, "err", err)
	}
	a.s.Inventory.RecordPull(core.PullEvent{
		BlobDigest: d.String(), CacheHit: false,
		Client: core.ClientFromContext(ctx), UserAgent: r.UserAgent(),
	})
	return nil
}

func (a *Adapter) headBlobUpstream(w http.ResponseWriter, r *http.Request, hostkey, name string, d digest.Digest) {
	ctx := r.Context()
	up, err := a.s.Upstreams.Resolve("oci", hostkey)
	if err != nil {
		a.upstreamError(w, hostkey, name, "blob", err)
		return
	}
	res, err := up.Fetch(ctx, "/v2/"+name+"/blobs/"+d.String(),
		core.FetchOptions{Method: http.MethodHead, Scope: name})
	if err != nil {
		a.upstreamError(w, hostkey, name, "blob", err)
		return
	}
	if res.Body != nil {
		res.Body.Close()
	}
	if res.Status != http.StatusOK {
		a.upstreamError(w, hostkey, name, "blob", &upstreamStatusError{status: res.Status})
		return
	}
	w.Header().Set("Docker-Content-Digest", d.String())
	if cl := res.Header.Get("Content-Length"); cl != "" {
		w.Header().Set("Content-Length", cl)
	}
	w.WriteHeader(http.StatusOK)
}

// --- helpers ---

// acceptProfile collapses the client's Accept headers into a short stable
// token so tag pointers are cached per media-type profile.
func acceptProfile(values []string) string {
	var parts []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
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

type upstreamStatusError struct{ status int }

func (e *upstreamStatusError) Error() string { return fmt.Sprintf("upstream returned %d", e.status) }

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, name, what string, err error) {
	var se *upstreamStatusError
	if errors.As(err, &se) {
		switch se.status {
		case http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden:
			// Anonymous registries answer 401 for missing and private repos
			// alike; to the puller both are "unknown".
			a.writeError(w, http.StatusNotFound, "MANIFEST_UNKNOWN",
				fmt.Sprintf("%s for %s/%s not available upstream (status %d)", what, hostkey, name, se.status))
			return
		}
	}
	a.s.Log.Error("upstream error", "host", hostkey, "name", name, "what", what, "err", err)
	a.writeError(w, http.StatusBadGateway, "UNAVAILABLE",
		fmt.Sprintf("upstream %s unavailable: %v", hostkey, err))
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	a.s.Log.Error("internal error", "what", what, "err", err)
	a.writeError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
}

func (a *Adapter) deny(w http.ResponseWriter, dec core.Decision) {
	a.writeError(w, http.StatusForbidden, "DENIED",
		fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
}

// writeError emits the OCI error body shape.
func (a *Adapter) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{"code": code, "message": message}},
	})
}
