// Package helmrepo implements classic Helm chart repositories (index.yaml
// over HTTP) as a pull-through cache: /helm/<upstream-host>/<path>/index.yaml
// serves the index with chart URLs rewritten to the farm, and chart tarballs
// are cached by digest. Use it with
// `helm repo add name http://farm/helm/charts.example.com/stable`.
// (OCI charts go through the farm's /v2 endpoint instead.)
package helmrepo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/opencontainers/go-digest"
	"gopkg.in/yaml.v3"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

const (
	// maxIndexSize bounds index.yaml documents (bitnami's runs tens of MB).
	maxIndexSize = 64 << 20
	// maxChartSize bounds chart tarballs.
	maxChartSize = 64 << 20
	// chartTTL marks chart pointers effectively immutable.
	chartTTL = int64(100 * 365 * 24 * 3600)
)

// Adapter implements core.ProtocolAdapter for classic Helm repositories.
type Adapter struct {
	s *core.Services
}

// New returns the helm adapter.
func New() *Adapter { return &Adapter{} }

// Name implements core.ProtocolAdapter.
func (a *Adapter) Name() string { return "helm" }

// MountPath implements core.ProtocolAdapter.
func (a *Adapter) MountPath() string { return "/helm" }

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
	if !ok || hostkey == "" || sub == "" {
		a.writeError(w, http.StatusNotFound, "expected /helm/<upstream-host>/<repo-path>")
		return
	}
	switch {
	case sub == "index.yaml" || strings.HasSuffix(sub, "/index.yaml"):
		a.index(w, r, hostkey, sub)
	case strings.HasSuffix(sub, ".tgz") || strings.HasSuffix(sub, ".tgz.prov"):
		a.chart(w, r, hostkey, sub)
	default:
		a.writeError(w, http.StatusNotFound, "not an index.yaml or chart path")
	}
}

// --- index.yaml ---

type indexResult struct {
	dgst     digest.Digest
	cacheHit bool
}

func (a *Adapter) index(w http.ResponseWriter, r *http.Request, hostkey, sub string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	repoPath := strings.TrimSuffix(strings.TrimSuffix(sub, "index.yaml"), "/")
	preq := core.PolicyRequest{ArtifactType: "helm", Upstream: hostkey, Name: repoPath, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("helm:%s:index:%s", hostkey, sub)
	ptr, err := a.s.LivePointer(ctx, key)
	if err != nil {
		a.internalError(w, "pointer lookup", err)
		return
	}
	if ptr != nil && ptr.Fresh() {
		a.serveIndex(w, r, hostkey, repoPath, indexResult{dgst: digest.Digest(ptr.BlobDigest), cacheHit: true})
		return
	}
	v, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return a.fetchIndex(ctx, hostkey, sub, repoPath, key, ptr)
	})
	if err != nil {
		a.upstreamError(w, hostkey, sub, err)
		return
	}
	a.serveIndex(w, r, hostkey, repoPath, v.(indexResult))
}

func (a *Adapter) fetchIndex(ctx context.Context, hostkey, sub, repoPath, key string, prev *meta.Pointer) (indexResult, error) {
	up, err := a.s.Upstreams.Resolve("helm", hostkey)
	if err != nil {
		return indexResult{}, err
	}
	hdr := http.Header{}
	if prev != nil && prev.ETag != "" {
		hdr.Set("If-None-Match", prev.ETag)
	}
	res, err := up.Fetch(ctx, "/"+sub, core.FetchOptions{Header: hdr})
	if err != nil {
		return indexResult{}, err
	}
	defer res.Body.Close()
	switch {
	case res.Status == http.StatusNotModified && prev != nil:
		a.s.Meta.TouchPointer(ctx, key)
		return indexResult{dgst: digest.Digest(prev.BlobDigest), cacheHit: true}, nil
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
	name := repoPath
	if name == "" {
		name = "/"
	}
	if _, err := a.s.Meta.UpsertArtifact(ctx, "helm", hostkey, name); err != nil {
		return indexResult{}, err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), "application/x-yaml")
	if err := a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ETag: res.Header.Get("ETag"),
		LastModified: res.Header.Get("Last-Modified"), ContentType: "application/x-yaml",
		FetchedAt: time.Now().Unix(), TTLSeconds: int64(a.s.Config.TagTTL.Seconds()),
	}); err != nil {
		a.s.Log.Warn("put pointer failed", "key", key, "err", err)
	}
	return indexResult{dgst: dgst}, nil
}

// serveIndex rewrites every chart URL in the stored original to point at the
// farm, handling both absolute URLs (possibly on other hosts) and relative
// ones (resolved against the index location).
func (a *Adapter) serveIndex(w http.ResponseWriter, r *http.Request, hostkey, repoPath string, ir indexResult) {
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
	rewritten, err := rewriteIndex(raw, a.s.BaseURL(r), hostkey, repoPath)
	if err != nil {
		a.s.Log.Warn("index rewrite failed; serving original", "host", hostkey, "err", err)
		rewritten = raw
	}
	w.Header().Set("Content-Type", "application/x-yaml")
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

func rewriteIndex(raw []byte, base, hostkey, repoPath string) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	entries, _ := doc["entries"].(map[string]any)
	for _, chartVersions := range entries {
		list, _ := chartVersions.([]any)
		for _, cv := range list {
			cvm, _ := cv.(map[string]any)
			urls, _ := cvm["urls"].([]any)
			for i, u := range urls {
				s, _ := u.(string)
				if s == "" {
					continue
				}
				urls[i] = rewriteChartURL(base, hostkey, repoPath, s)
			}
		}
	}
	return yaml.Marshal(doc)
}

func rewriteChartURL(base, hostkey, repoPath, raw string) string {
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return base + "/helm/" + u.Host + u.Path
	}
	// Relative to the index's directory.
	return base + "/helm/" + hostkey + path.Clean("/"+repoPath+"/"+raw)
}

// --- chart tarballs ---

func (a *Adapter) chart(w http.ResponseWriter, r *http.Request, hostkey, sub string) {
	ctx := r.Context()
	ci := core.ClientFromContext(ctx)
	chartName, version := chartFromFile(path.Base(strings.TrimSuffix(sub, ".prov")))
	preq := core.PolicyRequest{ArtifactType: "helm", Upstream: hostkey, Name: chartName, Version: version, Client: ci}
	dec := a.s.Policy.Evaluate(ctx, preq)
	a.s.Inventory.RecordDecision(core.DecisionEvent{Request: preq, Result: dec})
	if !dec.Allow {
		a.writeError(w, http.StatusForbidden,
			fmt.Sprintf("denied by policy rule %q: %s", dec.RuleID, dec.Reason))
		return
	}

	key := fmt.Sprintf("helm:%s:chart:%s", hostkey, sub)
	if ptr, _ := a.s.LivePointer(ctx, key); ptr != nil {
		a.serveChart(w, r, ptr, true)
		return
	}
	_, err, _ := a.s.Flight.Do(key, func() (any, error) {
		return nil, a.fetchChart(ctx, hostkey, sub, chartName, version, key)
	})
	if err != nil {
		a.upstreamError(w, hostkey, sub, err)
		return
	}
	if ptr, _ := a.s.Meta.GetPointer(ctx, key); ptr != nil {
		a.serveChart(w, r, ptr, false)
		return
	}
	a.writeError(w, http.StatusBadGateway, "chart not cached after fetch")
}

func (a *Adapter) serveChart(w http.ResponseWriter, r *http.Request, ptr *meta.Pointer, hit bool) {
	ctx := r.Context()
	rc, _, err := a.s.Store.Get(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		a.internalError(w, "chart read", err)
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

func (a *Adapter) fetchChart(ctx context.Context, hostkey, sub, chartName, version, key string) error {
	up, err := a.s.Upstreams.Resolve("helm", hostkey)
	if err != nil {
		return err
	}
	res, err := up.Fetch(ctx, "/"+sub, core.FetchOptions{})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.Status {
	case http.StatusOK:
	case http.StatusNotFound:
		return errNotFound
	default:
		return fmt.Errorf("upstream returned %d", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxChartSize+1))
	if err != nil {
		return fmt.Errorf("read chart: %w", err)
	}
	if len(body) > maxChartSize {
		return fmt.Errorf("chart exceeds %d bytes", maxChartSize)
	}
	dgst := digest.FromBytes(body)
	// The body is fully fetched; the commit and metadata writes must not die
	// with the client (see the npm adapter's cold tarball path).
	ctx = context.WithoutCancel(ctx)
	if _, _, err := a.s.Store.Put(ctx, bytes.NewReader(body), dgst); err != nil {
		return err
	}
	artID, err := a.s.Meta.UpsertArtifact(ctx, "helm", hostkey, chartName)
	if err != nil {
		return err
	}
	verID, err := a.s.Meta.UpsertVersion(ctx, artID, version, dgst.String(), int64(len(body)))
	if err != nil {
		return err
	}
	a.s.Meta.RecordBlob(ctx, dgst.String(), int64(len(body)), "application/gzip")
	a.s.Meta.LinkVersionBlob(ctx, verID, dgst.String())
	return a.s.Meta.PutPointer(ctx, meta.Pointer{
		CacheKey: key, BlobDigest: dgst.String(), ContentType: "application/gzip",
		VersionID: verID, FetchedAt: time.Now().Unix(), TTLSeconds: chartTTL,
	})
}

// chartFromFile splits "redis-17.3.2.tgz" into ("redis", "17.3.2"): the
// version starts at the last dash followed by a digit or a v-digit prefix
// (jetstack-style "cert-manager-v1.14.0.tgz").
func chartFromFile(file string) (name, version string) {
	stem := strings.TrimSuffix(file, ".tgz")
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	for i := len(stem) - 1; i > 0; i-- {
		if stem[i] != '-' {
			continue
		}
		rest := stem[i+1:]
		if len(rest) > 0 && (isDigit(rest[0]) || (rest[0] == 'v' && len(rest) > 1 && isDigit(rest[1]))) {
			return stem[:i], rest
		}
	}
	return stem, ""
}

// --- errors ---

var errNotFound = fmt.Errorf("not found upstream")

func (a *Adapter) upstreamError(w http.ResponseWriter, hostkey, what string, err error) {
	if err == errNotFound {
		a.writeError(w, http.StatusNotFound, fmt.Sprintf("%s not found on %s", what, hostkey))
		return
	}
	a.s.Log.Error("helm upstream error", "host", hostkey, "what", what, "err", err)
	a.writeError(w, http.StatusBadGateway, fmt.Sprintf("upstream %s unavailable", hostkey))
}

func (a *Adapter) internalError(w http.ResponseWriter, what string, err error) {
	a.s.Log.Error("helm internal error", "what", what, "err", err)
	a.writeError(w, http.StatusInternalServerError, "internal error")
}

func (a *Adapter) writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
