// Package core defines the shared domain types and interfaces that every
// protocol adapter in thefarm builds on: the content-addressed blob store,
// upstream fetching, policy evaluation, and inventory recording.
package core

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/opencontainers/go-digest"
	"golang.org/x/sync/singleflight"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core/meta"
)

// ErrNotFound is returned by Store.Get for digests not in the store.
var ErrNotFound = errors.New("cas: not found")

// Store is the content-addressed blob store. Keys are digests.
type Store interface {
	// Put streams r into the store. If expected is non-empty the content is
	// verified against it and nothing is committed on mismatch. Returns the
	// digest stored and the number of bytes consumed.
	Put(ctx context.Context, r io.Reader, expected digest.Digest) (digest.Digest, int64, error)

	// Get returns the content and its size. Seek must work without I/O so the
	// result can back http.ServeContent (Range/HEAD support).
	Get(ctx context.Context, d digest.Digest) (io.ReadSeekCloser, int64, error)

	Has(ctx context.Context, d digest.Digest) (bool, error)
	Delete(ctx context.Context, d digest.Digest) error
}

// FetchOptions carries per-request options for an upstream fetch.
type FetchOptions struct {
	Method string      // GET (default) or HEAD
	Header http.Header // Accept, conditional validators, etc.
	Scope  string      // protocol-specific auth scope; for OCI, the repository name
}

// FetchResult is the response from an upstream fetch. Body is nil for HEAD.
type FetchResult struct {
	Status int
	Header http.Header
	Body   io.ReadCloser
}

// Upstream is a configured remote. Adapters never build their own HTTP
// clients; this layer provides retries, auth, and redirect handling.
type Upstream interface {
	Host() string
	Fetch(ctx context.Context, path string, opts FetchOptions) (*FetchResult, error)
}

// UpstreamResolver maps a request's host key (e.g. "docker.io") to an Upstream.
type UpstreamResolver interface {
	Resolve(artifactType, hostKey string) (Upstream, error)
}

// ClientIdentity describes who is pulling. Pod/Namespace are set only when
// the identity resolver can map the client IP to a pod (in-cluster).
type ClientIdentity struct {
	IP        string `json:"ip,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}

// PolicyRequest is one serve-time policy question.
type PolicyRequest struct {
	ArtifactType string // "oci", "npm", "pypi", "gomod", "crates", "helm", "generic"
	Upstream     string // host key, e.g. "docker.io"
	Name         string // normalized artifact name, e.g. "library/nginx"
	Version      string // tag/version; empty when unknown (by-digest requests)
	Digest       string
	Client       ClientIdentity
}

// Decision is a policy verdict. RuleID is empty when the default applied.
type Decision struct {
	Allow  bool
	RuleID string
	Reason string
}

// PolicyEngine evaluates serve-time allow/deny rules.
type PolicyEngine interface {
	Evaluate(ctx context.Context, req PolicyRequest) Decision
	Reload() error
}

// VulnLookup answers "what is the worst known vulnerability of this version?"
// for policy rules that gate on findings. severity is "" when there are no
// findings; scanned is false when the version was never checked against the
// advisory database. Findings whose OSV id or alias appears in ignore (the
// policy's exemptions, case-insensitive) do not count. *meta.DB implements it.
type VulnLookup interface {
	WorstVuln(ctx context.Context, typ, upstream, name, version string, ignore []string) (severity, vulnID string, scanned bool, err error)
}

// PullEvent records one served artifact or blob.
type PullEvent struct {
	At         time.Time
	VersionID  int64 // 0 when not tied to a known version
	BlobDigest string
	CacheHit   bool
	Client     ClientIdentity
	UserAgent  string
}

// DecisionEvent records one policy evaluation.
type DecisionEvent struct {
	At      time.Time
	Request PolicyRequest
	Result  Decision
}

// InventoryRecorder is asynchronous: implementations must never block the
// serve path. Losing events on crash is acceptable.
type InventoryRecorder interface {
	RecordPull(ev PullEvent)
	RecordDecision(ev DecisionEvent)
}

// ProtocolAdapter is one protocol front-end (OCI, npm, ...). Adapters are
// pure HTTP handlers over the shared Services.
type ProtocolAdapter interface {
	Name() string
	// MountPath is the URL prefix the adapter's routes live under, e.g. "/v2".
	MountPath() string
	Routes(s *Services) chi.Router
}

// Services is the dependency bundle handed to every adapter.
type Services struct {
	Store     Store
	Meta      *meta.DB
	Policy    PolicyEngine
	Inventory InventoryRecorder
	Upstreams UpstreamResolver
	Flight    *singleflight.Group
	Log       *slog.Logger
	Config    *config.Config
	Gate      ContentGate // cached AllowContent answers; zero value ready
}

// LivePointer returns the pointer for key only when its blob is still present
// in the CAS. A dangling pointer — the store lost state (a dev emulator
// restart) or GC evicted the blob — is deleted and nil is returned, so the
// caller takes its cold path with no stale conditional headers.
func (s *Services) LivePointer(ctx context.Context, key string) (*meta.Pointer, error) {
	ptr, err := s.Meta.GetPointer(ctx, key)
	if err != nil || ptr == nil {
		return ptr, err
	}
	if s.Config.Offline {
		// Nothing can be revalidated across an air gap: what the farm has
		// (typically an imported bundle) is final, so pointers never expire.
		ptr.FetchedAt = 0
		ptr.TTLSeconds = math.MaxInt64
	}
	has, err := s.Store.Has(ctx, digest.Digest(ptr.BlobDigest))
	if err != nil {
		// Can't tell; let the caller try to serve and surface the store error.
		return ptr, nil
	}
	if !has {
		s.Log.Warn("cached blob missing from store; refetching", "key", key, "digest", ptr.BlobDigest)
		if derr := s.Meta.DeletePointer(ctx, key); derr != nil {
			s.Log.Warn("delete dangling pointer failed", "key", key, "err", derr)
		}
		return nil, nil
	}
	return ptr, nil
}

// BaseURL returns the externally reachable base URL used when rewriting index
// documents (npm packuments, helm indexes): the configured external_url when
// set, else derived from the incoming request. Rewrites always happen at
// serve time from stored originals, so a changed base never poisons the cache.
func (s *Services) BaseURL(r *http.Request) string {
	if s.Config.ExternalURL != "" {
		return strings.TrimSuffix(s.Config.ExternalURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

type ctxKey int

const clientCtxKey ctxKey = iota

// WithClient attaches the resolved client identity to the request context.
func WithClient(ctx context.Context, ci ClientIdentity) context.Context {
	return context.WithValue(ctx, clientCtxKey, ci)
}

// ClientFromContext returns the client identity, zero-valued if absent.
func ClientFromContext(ctx context.Context) ClientIdentity {
	ci, _ := ctx.Value(clientCtxKey).(ClientIdentity)
	return ci
}
