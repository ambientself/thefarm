package core

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// The CAS is shared by every protocol and keyed only by digest, so holding a
// digest says nothing about who may read it. Every by-digest or by-hash serve
// goes through AllowContent: the content must be referenced by a version of
// the very artifact the request names (an OCI repository, an npm package, a
// PyPI project, ...), and policy must allow that version for this client now.
// That keeps a denied image's layers, or a cached npm tarball, from being
// read through some other, allowed name.

const (
	// allowTTL bounds how long an allowed (artifact, digest, client) answer
	// is reused. Policy reloads clear it at once; new vulnerability findings
	// take effect within this window.
	allowTTL = 30 * time.Second
	// allowCacheMax resets the cache rather than letting it grow without
	// bound; a reset only costs a re-check per entry.
	allowCacheMax = 1 << 16
	// maxRefsChecked caps how many referencing versions one check evaluates
	// (newest first). A shared base layer can be linked to thousands of tags.
	maxRefsChecked = 32
)

// ContentGate answers AllowContent. The zero value is ready to use.
type ContentGate struct {
	mu sync.Mutex
	m  map[string]allowEntry
}

type allowEntry struct {
	versionID int64
	expires   time.Time
}

// Forget drops every cached answer; call it after a policy reload.
func (g *ContentGate) Forget() {
	g.mu.Lock()
	g.m = nil
	g.mu.Unlock()
}

// AllowContent decides whether content digest dgst may be served for the
// (typ, upstream, name) artifact to the client in ctx. found is false when no
// version of that artifact references the digest; otherwise dec is the
// verdict and versionID the allowing version (when dec.Allow).
func (s *Services) AllowContent(ctx context.Context, typ, upstream, name, dgst string) (versionID int64, dec Decision, found bool, err error) {
	ci := ClientFromContext(ctx)
	key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", typ, upstream, name, dgst, ci.IP, ci.Pod, ci.Namespace)
	g := &s.Gate
	g.mu.Lock()
	if e, ok := g.m[key]; ok && time.Now().Before(e.expires) {
		g.mu.Unlock()
		return e.versionID, Decision{Allow: true}, true, nil
	}
	g.mu.Unlock()

	refs, err := s.Meta.ReferencingVersions(ctx, typ, upstream, name, dgst, maxRefsChecked)
	if err != nil || len(refs) == 0 {
		return 0, Decision{}, false, err
	}
	var preq PolicyRequest
	for _, v := range refs {
		preq = PolicyRequest{
			ArtifactType: typ, Upstream: upstream, Name: name,
			Version: v.Version, Digest: v.Digest, Client: ci,
		}
		dec = s.Policy.Evaluate(ctx, preq)
		if dec.Allow {
			g.mu.Lock()
			if g.m == nil || len(g.m) >= allowCacheMax {
				g.m = map[string]allowEntry{}
			}
			g.m[key] = allowEntry{versionID: v.VersionID, expires: time.Now().Add(allowTTL)}
			g.mu.Unlock()
			return v.VersionID, dec, true, nil
		}
	}
	// Allows were recorded when the referencing versions were served;
	// a denial here is news, so it goes in the decision log.
	s.Inventory.RecordDecision(DecisionEvent{Request: preq, Result: dec})
	return 0, dec, true, nil
}
