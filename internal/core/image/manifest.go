// Package image extracts an installed-package inventory (an SBOM, informally)
// from the layers of OCI images already sitting in the CAS. Nothing is ever
// written to disk and no network is touched: the farm only looks inside bytes
// it has already been asked to cache.
//
// Coverage: OS package databases (Alpine/Wolfi/Chainguard apk, Debian/Ubuntu
// dpkg including distroless status.d, rpm in all three of its on-disk formats
// for the Red Hat/SUSE/Azure Linux families), language package metadata
// (Python dist-info/egg-info, node_modules package.json), and the module
// lists embedded in Go binaries.
package image

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core"
)

// Layer is one layer reference from an image manifest, in application order.
type Layer struct {
	Digest    digest.Digest
	MediaType string
}

// Platform is one platform image manifest and its ordered layers.
type Platform struct {
	ManifestDigest digest.Digest
	Layers         []Layer
}

// maxManifestBytes caps how much of a manifest blob Resolve will read; real
// manifests are a few KB.
const maxManifestBytes = 4 << 20

// maxIndexDepth caps nested index recursion.
const maxIndexDepth = 3

type manifestDoc struct {
	MediaType string     `json:"mediaType"`
	Manifests []childRef `json:"manifests"`
	Layers    []childRef `json:"layers"`
}

type childRef struct {
	Digest      string            `json:"digest"`
	MediaType   string            `json:"mediaType"`
	Annotations map[string]string `json:"annotations"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

// Resolve reads the manifest stored under d and returns every platform image
// manifest reachable from it that is present in the CAS, with its ordered
// layer list. missing counts referenced platform manifests that are not
// cached (platforms no client has pulled through the farm).
func Resolve(ctx context.Context, store core.Store, d digest.Digest) (platforms []Platform, missing int, err error) {
	return resolve(ctx, store, d, 0, map[digest.Digest]bool{})
}

// maxPlatforms caps the platform manifests one image resolves to; real
// multi-arch indexes list a handful.
const maxPlatforms = 64

func resolve(ctx context.Context, store core.Store, d digest.Digest, depth int, seen map[digest.Digest]bool) ([]Platform, int, error) {
	// An index may name the same child any number of times, at every level;
	// without this, a crafted index costs (entries)^depth manifest reads.
	if seen[d] {
		return nil, 0, nil
	}
	seen[d] = true
	if len(seen) > maxPlatforms*2 {
		return nil, 0, fmt.Errorf("image references more than %d manifests", maxPlatforms*2)
	}
	if depth > maxIndexDepth {
		return nil, 0, fmt.Errorf("manifest index nesting exceeds %d", maxIndexDepth)
	}
	body, err := readBlob(ctx, store, d, maxManifestBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("read manifest %s: %w", d, err)
	}
	var m manifestDoc
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, 0, fmt.Errorf("parse manifest %s: %w", d, err)
	}
	if len(m.Manifests) == 0 {
		// A plain image manifest (or something manifest-shaped with no
		// layers, which yields an empty platform and no packages).
		p := Platform{ManifestDigest: d}
		for _, l := range m.Layers {
			ld, err := digest.Parse(l.Digest)
			if err != nil {
				return nil, 0, fmt.Errorf("manifest %s: bad layer digest %q", d, l.Digest)
			}
			p.Layers = append(p.Layers, Layer{Digest: ld, MediaType: l.MediaType})
		}
		return []Platform{p}, 0, nil
	}
	var out []Platform
	missing := 0
	for _, c := range m.Manifests {
		if !platformImage(c) {
			continue // attestation / unknown-platform entries
		}
		cd, err := digest.Parse(c.Digest)
		if err != nil {
			continue
		}
		ok, err := store.Has(ctx, cd)
		if err != nil {
			return nil, 0, err
		}
		if !ok {
			missing++
			continue
		}
		sub, subMissing, err := resolve(ctx, store, cd, depth+1, seen)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, sub...)
		if len(out) > maxPlatforms {
			return nil, 0, fmt.Errorf("image has more than %d platforms", maxPlatforms)
		}
		missing += subMissing
	}
	return out, missing, nil
}

// platformImage reports whether an index entry refers to a runnable platform
// image rather than a buildx attestation or an unknown-platform artifact.
func platformImage(c childRef) bool {
	if _, ok := c.Annotations["vnd.docker.reference.type"]; ok {
		return false
	}
	if c.Platform != nil && c.Platform.OS == "unknown" {
		return false
	}
	return true
}

func readBlob(ctx context.Context, store core.Store, d digest.Digest, limit int64) ([]byte, error) {
	rc, size, err := store.Get(ctx, d)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	if size > limit {
		return nil, fmt.Errorf("blob is %d bytes (limit %d)", size, limit)
	}
	return io.ReadAll(io.LimitReader(rc, limit))
}
