// Package upstream provides the shared outbound HTTP layer: per-protocol
// upstream resolution, retries, and (for OCI) the registry token-auth dance,
// reusing go-containerregistry's battle-tested transport rather than
// reimplementing challenge parsing.
package upstream

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/metrics"
)

// Resolver implements core.UpstreamResolver. Host keys come straight from
// request paths (e.g. /v2/docker.io/...); per-host config maps a host key to
// a base URL override (private mirrors, tests) and optional credentials
// (Docker Hub rate limits, private registries).
type Resolver struct {
	hosts map[string]config.UpstreamConfig
	log   *slog.Logger

	mu      sync.Mutex
	offline bool
	guard   http.RoundTripper // non-nil: dials for unconfigured hosts must be public
	oci     map[string]*ociUpstream
	http    map[string]*httpUpstream
}

// NewResolver builds a resolver. hosts may be nil.
func NewResolver(hosts map[string]config.UpstreamConfig, log *slog.Logger) *Resolver {
	return &Resolver{
		hosts: hosts,
		log:   log,
		oci:   map[string]*ociUpstream{},
		http:  map[string]*httpUpstream{},
	}
}

// SetOffline makes every Resolve fail immediately with a clear error: on an
// air-gapped farm a cache miss is final, and callers should not burn retries
// dialing upstreams that cannot exist.
func (r *Resolver) SetOffline() {
	r.mu.Lock()
	r.offline = true
	r.mu.Unlock()
}

// BlockPrivate makes upstreams without an upstreams: entry refuse to dial
// non-public addresses (production mode). Call it before serving.
func (r *Resolver) BlockPrivate() {
	r.mu.Lock()
	r.guard = guardedTransport()
	r.mu.Unlock()
}

// transport picks the base round-tripper for a host key. Call with r.mu held.
func (r *Resolver) transport(hostKey string) http.RoundTripper {
	if _, configured := r.hosts[hostKey]; configured || r.guard == nil {
		return http.DefaultTransport
	}
	return r.guard
}

// ErrOffline is returned by Resolve on an offline farm.
var ErrOffline = fmt.Errorf("farm is offline (offline: true); content not in the imported cache")

// Overrides is a convenience (used widely in tests) building a host config
// map out of plain base-URL overrides.
func Overrides(m map[string]string) map[string]config.UpstreamConfig {
	out := make(map[string]config.UpstreamConfig, len(m))
	for k, v := range m {
		out[k] = config.UpstreamConfig{URL: v}
	}
	return out
}

// Resolve returns the upstream for an artifact type and host key.
func (r *Resolver) Resolve(artifactType, hostKey string) (core.Upstream, error) {
	if strings.ContainsAny(hostKey, "/\\@ ") || hostKey == "" {
		return nil, fmt.Errorf("invalid upstream host %q", hostKey)
	}
	r.mu.Lock()
	offline := r.offline
	r.mu.Unlock()
	if offline {
		return nil, ErrOffline
	}
	switch artifactType {
	case "oci":
		return r.resolveOCI(hostKey)
	case "npm", "helm", "pypi", "gomod", "crates", "generic":
		return r.resolveHTTP(hostKey)
	default:
		return nil, fmt.Errorf("artifact type %q not yet supported", artifactType)
	}
}

func (r *Resolver) resolveHTTP(hostKey string) (*httpUpstream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.http[hostKey]; ok {
		return u, nil
	}
	cfg := r.hosts[hostKey]
	base := "https://" + hostKey
	if cfg.URL != "" {
		base = strings.TrimSuffix(cfg.URL, "/")
	}
	u := &httpUpstream{hostKey: hostKey, baseURL: base, user: cfg.Username, pass: cfg.Password, rt: r.transport(hostKey), log: r.log}
	r.http[hostKey] = u
	return u, nil
}

// httpUpstream is a plain HTTPS upstream (npm registries, Helm repos, generic
// artifact hosts): optional basic auth, shared retry semantics.
type httpUpstream struct {
	hostKey    string
	baseURL    string
	user, pass string
	rt         http.RoundTripper
	log        *slog.Logger
}

// Host returns the host key clients used.
func (u *httpUpstream) Host() string { return u.hostKey }

// Fetch implements core.Upstream. Credentials are attached per request; Go's
// http.Client drops Authorization on cross-host redirects (CDN handoffs).
func (u *httpUpstream) Fetch(ctx context.Context, path string, opts core.FetchOptions) (*core.FetchResult, error) {
	client := &http.Client{Transport: u.rt}
	return fetchWithRetry(ctx, client, u.baseURL, u.hostKey, path, opts, u.user, u.pass, u.log)
}

func (r *Resolver) resolveOCI(hostKey string) (*ociUpstream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.oci[hostKey]; ok {
		return u, nil
	}
	cfg := r.hosts[hostKey]
	registryHost := hostKey
	var opts []name.Option
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil {
			return nil, fmt.Errorf("upstream override for %s: %w", hostKey, err)
		}
		registryHost = u.Host
		if u.Scheme == "http" {
			opts = append(opts, name.Insecure)
		}
	}
	reg, err := name.NewRegistry(registryHost, opts...)
	if err != nil {
		return nil, fmt.Errorf("upstream registry %s: %w", hostKey, err)
	}
	auth := authn.Authenticator(authn.Anonymous)
	if cfg.Username != "" || cfg.Password != "" {
		auth = authn.FromConfig(authn.AuthConfig{Username: cfg.Username, Password: cfg.Password})
		r.log.Info("upstream credentials configured", "host", hostKey, "user", cfg.Username)
	}
	u := &ociUpstream{
		hostKey: hostKey,
		reg:     reg,
		auth:    auth,
		base:    r.transport(hostKey),
		log:     r.log,
		rts:     map[string]http.RoundTripper{},
	}
	r.oci[hostKey] = u
	return u, nil
}

// ociUpstream fetches from one OCI registry. Authenticated round-trippers are
// cached per repository (token scope); go-containerregistry's transport
// handles the 401 challenge, token fetch, and token refresh internally.
type ociUpstream struct {
	hostKey string
	reg     name.Registry
	auth    authn.Authenticator
	base    http.RoundTripper
	log     *slog.Logger

	mu  sync.Mutex
	rts map[string]http.RoundTripper
}

// Host returns the host key clients used (e.g. "docker.io").
func (u *ociUpstream) Host() string { return u.hostKey }

func (u *ociUpstream) roundTripper(ctx context.Context, repo string) (http.RoundTripper, error) {
	if repo == "" {
		return u.base, nil
	}
	u.mu.Lock()
	if rt, ok := u.rts[repo]; ok {
		u.mu.Unlock()
		return rt, nil
	}
	u.mu.Unlock()

	scope := "repository:" + repo + ":" + transport.PullScope
	rt, err := transport.NewWithContext(ctx, u.reg, u.auth, u.base, []string{scope})
	if err != nil {
		return nil, fmt.Errorf("auth to %s for %s: %w", u.hostKey, repo, err)
	}
	u.mu.Lock()
	u.rts[repo] = rt
	u.mu.Unlock()
	return rt, nil
}

// Fetch issues the request against the registry with retries on transient
// failures. Redirects are followed; Go's http.Client already strips
// Authorization on cross-host redirects (blob CDNs).
func (u *ociUpstream) Fetch(ctx context.Context, path string, opts core.FetchOptions) (*core.FetchResult, error) {
	rt, err := u.roundTripper(ctx, opts.Scope)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: rt}
	base := u.reg.Scheme() + "://" + u.reg.RegistryStr()
	// The round-tripper injects the registry token; no basic auth here.
	return fetchWithRetry(ctx, client, base, u.hostKey, path, opts, "", "", u.log)
}

// fetchWithRetry issues the request with backoff on transient failures.
func fetchWithRetry(ctx context.Context, client *http.Client, baseURL, hostKey, path string, opts core.FetchOptions, user, pass string, log *slog.Logger) (*core.FetchResult, error) {
	method := opts.Method
	if method == "" {
		method = http.MethodGet
	}
	fullURL := baseURL + path
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 300 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, nil)
		if err != nil {
			return nil, err
		}
		for k, vs := range opts.Header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		if user != "" || pass != "" {
			req.SetBasicAuth(user, pass)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			metrics.UpstreamErrors.WithLabelValues(hostKey).Inc()
			log.Warn("upstream fetch failed", "host", hostKey, "path", path, "attempt", attempt, "err", err)
			continue
		}
		metrics.UpstreamRequests.WithLabelValues(hostKey, strconv.Itoa(resp.StatusCode)).Inc()
		if retryableStatus(resp.StatusCode) && attempt < 2 {
			resp.Body.Close()
			lastErr = fmt.Errorf("upstream %s returned %d", hostKey, resp.StatusCode)
			continue
		}
		return &core.FetchResult{Status: resp.StatusCode, Header: resp.Header, Body: resp.Body}, nil
	}
	return nil, fmt.Errorf("upstream %s%s: %w", hostKey, path, lastErr)
}

func retryableStatus(code int) bool {
	switch code {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}
