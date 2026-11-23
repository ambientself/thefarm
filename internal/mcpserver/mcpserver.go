// Package mcpserver exposes thefarm's inventory and policy surface to AI
// agents over the Model Context Protocol. It is mounted at /mcp (streamable
// HTTP, stateless) on the same listener as everything else:
//
//	claude mcp add --transport http thefarm http://farm:5050/mcp
//
// The tools are read-only views over the same data as /api/v1, plus a policy
// dry-run — an agent can ask "would this dependency be allowed?" before
// adding it, and see what the cluster actually pulls.
package mcpserver

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

const version = "0.1.0"

const instructions = `thefarm is a pull-through cache, inventory, and policy
gate for every dependency a cluster consumes (container images, npm, PyPI, Go
modules, crates, Helm charts, generic artifacts). These tools are read-only.
Artifact types: oci, npm, helm, pypi, gomod, crates, generic. Names are
normalized per ecosystem (docker.io images carry the library/ prefix, PyPI
names are PEP 503-canonical). check_policy is a dry run: it evaluates the
live policy without recording anything or touching upstreams.
The inventory is history and is never evicted, while the blob cache is
garbage-collected under a size cap, so cached bytes can be far smaller than
the inventory suggests — evicted content transparently refetches on its next
pull; a small cache is not an error. artifacts_by_type counts every artifact
name the farm has ever seen, including index-only entries no file was served
for, so it can exceed the version rows list_artifacts returns.
Package versions in the inventory (npm, pypi, gomod, crates) are scanned
against the OSV.dev vulnerability database on a cadence and rescanned
periodically; list_vulnerabilities reports the findings. Container images are
scanned too: the farm extracts the packages inside cached image layers (OS
packages from apk and dpkg databases, Python and Node packages from installed
metadata; rpm-based distros and Go binaries are not yet read) and scans those
— list_image_packages shows what was found in an image, and image findings in
list_vulnerabilities carry the affected package. Only layers clients actually
pulled through the farm can be read, so an image's scan may be pending or
partial right after its first pull. Versions pulled very recently may not be
scanned yet, and helm and generic artifacts are not scanned at all, so an
empty result is not a clean bill of health for those.
Policy rules can gate on findings (vulns: <min severity> in a match block);
check_policy consults them, so its answer can change as scans land. Unscanned
versions pass such rules (fail open), so the first pull of a brand-new
version may succeed and later pulls be denied. The policy file can waive
specific advisories (a top-level exemptions list, visible via get_policy):
exempted findings still appear in list_vulnerabilities but never gate, so a
finding in a report does not always mean pulls are blocked.
A farm may run offline (air-gapped), serving a bundle imported from a
connected farm: its inventory, findings, and image SBOMs came with the
bundle, "not in cache" is final rather than transient, and findings update
only when a newer bundle is imported.`

// Handler returns the /mcp HTTP handler over the shared services.
func Handler(s *core.Services) http.Handler {
	srv := New(s)
	return mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true},
	)
}

// New builds the MCP server with thefarm's tools.
func New(s *core.Services) *mcp.Server {
	srv := mcp.NewServer(
		&mcp.Implementation{Name: "thefarm", Title: "thefarm dependency farm", Version: version},
		&mcp.ServerOptions{Instructions: instructions},
	)

	type listArtifactsIn struct {
		Type  string `json:"type,omitempty" jsonschema:"artifact type filter: oci, npm, helm, pypi, gomod, crates or generic; empty = all"`
		Query string `json:"query,omitempty" jsonschema:"substring match on name, upstream host, or version"`
		Limit int    `json:"limit,omitempty" jsonschema:"max rows (default 50, cap 500)"`
	}
	type listArtifactsOut struct {
		Items []meta.VersionSummary `json:"items"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_artifacts",
		Description: "List the artifact versions the cluster has actually pulled through the farm: " +
			"type, upstream, normalized name, version, digest, size, pull count, timestamps (unix seconds).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listArtifactsIn) (*mcp.CallToolResult, listArtifactsOut, error) {
		items, err := s.Meta.ListVersions(ctx, in.Type, in.Query, clampLimit(in.Limit, 50, 500))
		return nil, listArtifactsOut{Items: items}, err
	})

	type listPullsIn struct {
		Limit int `json:"limit,omitempty" jsonschema:"max rows (default 50, cap 500)"`
	}
	type listPullsOut struct {
		Items []meta.PullRow `json:"items"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_pulls",
		Description: "Recent pull events, newest first: what was served, cache hit or miss, and which " +
			"client pulled it (IP, and pod/namespace when the farm runs in-cluster; node-level " +
			"containerd pulls appear as pod \"node/<name>\").",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listPullsIn) (*mcp.CallToolResult, listPullsOut, error) {
		items, err := s.Meta.ListPulls(ctx, clampLimit(in.Limit, 50, 500))
		return nil, listPullsOut{Items: items}, err
	})

	type listDecisionsIn struct {
		DeniedOnly bool `json:"denied_only,omitempty" jsonschema:"return only denied requests"`
		Limit      int  `json:"limit,omitempty" jsonschema:"max rows (default 50, cap 500)"`
	}
	type listDecisionsOut struct {
		Items []meta.DecisionRow `json:"items"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_policy_decisions",
		Description: "Recent policy evaluations, newest first: verdict, the matching rule id (empty = " +
			"the default applied), reason, and the artifact and client involved.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listDecisionsIn) (*mcp.CallToolResult, listDecisionsOut, error) {
		limit := clampLimit(in.Limit, 50, 500)
		fetch := limit
		if in.DeniedOnly {
			fetch = 500 // filter below; denies are usually sparse
		}
		rows, err := s.Meta.ListDecisions(ctx, fetch)
		if err != nil {
			return nil, listDecisionsOut{}, err
		}
		if in.DeniedOnly {
			kept := rows[:0]
			for _, r := range rows {
				if !r.Allowed {
					kept = append(kept, r)
				}
				if len(kept) == limit {
					break
				}
			}
			rows = kept
		}
		return nil, listDecisionsOut{Items: rows}, nil
	})

	type checkPolicyIn struct {
		Type     string `json:"type" jsonschema:"artifact type: oci, npm, helm, pypi, gomod, crates or generic"`
		Upstream string `json:"upstream" jsonschema:"upstream host key, e.g. docker.io or registry.npmjs.org"`
		Name     string `json:"name" jsonschema:"artifact name as the farm normalizes it, e.g. library/nginx or lodash"`
		Version  string `json:"version,omitempty" jsonschema:"tag or version, e.g. 1.25 or 4.17.21"`
	}
	type checkPolicyOut struct {
		Allow  bool   `json:"allow"`
		RuleID string `json:"rule_id,omitempty"`
		Reason string `json:"reason,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "check_policy",
		Description: "Dry-run the farm's live policy against a hypothetical pull. Nothing is fetched or " +
			"recorded — use this before adding a dependency to see whether the cluster would be " +
			"allowed to pull it, and which rule decides.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in checkPolicyIn) (*mcp.CallToolResult, checkPolicyOut, error) {
		if in.Type == "" || in.Upstream == "" || in.Name == "" {
			return nil, checkPolicyOut{}, fmt.Errorf("type, upstream, and name are required")
		}
		dec := s.Policy.Evaluate(ctx, core.PolicyRequest{
			ArtifactType: in.Type, Upstream: in.Upstream, Name: in.Name, Version: in.Version,
		})
		return nil, checkPolicyOut{Allow: dec.Allow, RuleID: dec.RuleID, Reason: dec.Reason}, nil
	})

	type listVulnsIn struct {
		Type        string `json:"type,omitempty" jsonschema:"artifact type filter: oci, npm, pypi, gomod or crates; empty = all scanned types"`
		MinSeverity string `json:"min_severity,omitempty" jsonschema:"drop findings below this bucket: critical, high, medium or low; empty = all"`
		Query       string `json:"query,omitempty" jsonschema:"substring match on name, upstream, version, advisory id, or aliases"`
		Limit       int    `json:"limit,omitempty" jsonschema:"max rows (default 50, cap 500)"`
	}
	type listVulnsOut struct {
		Items []meta.VulnFinding `json:"items"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_vulnerabilities",
		Description: "Known vulnerabilities (from OSV.dev) affecting versions the cluster has pulled, " +
			"most severe first: advisory id, CVE aliases, severity, CVSS score, and the fixed version " +
			"to upgrade to. Covers npm, pypi, gomod, crates, and oci images (findings on an image name " +
			"the affected package inside it); helm/generic artifacts are not scanned, and very recent " +
			"pulls may not be scanned yet.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listVulnsIn) (*mcp.CallToolResult, listVulnsOut, error) {
		items, err := s.Meta.ListVulnFindings(ctx, in.Type, in.MinSeverity, in.Query, clampLimit(in.Limit, 50, 500))
		return nil, listVulnsOut{Items: items}, err
	})

	type imagePackagesIn struct {
		Upstream string `json:"upstream" jsonschema:"upstream registry host key, e.g. docker.io"`
		Name     string `json:"name" jsonschema:"image name as the farm normalizes it, e.g. library/alpine"`
		Version  string `json:"version" jsonschema:"tag, or an index/manifest digest (sha256:...)"`
	}
	type imagePackagesOut struct {
		Extract meta.ImageExtract   `json:"extract"`
		Items   []meta.ImagePackage `json:"items"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_image_packages",
		Description: "The package inventory (SBOM) extracted from a cached container image's layers: OS " +
			"packages (apk/dpkg) and Python/Node packages, with the OSV ecosystem each was matched " +
			"under. extract.status says how complete it is: complete, partial or missing-layers " +
			"(not every layer was pulled through the farm), pending (not yet scanned), or error.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in imagePackagesIn) (*mcp.CallToolResult, imagePackagesOut, error) {
		if in.Upstream == "" || in.Name == "" || in.Version == "" {
			return nil, imagePackagesOut{}, fmt.Errorf("upstream, name, and version are required")
		}
		id, found, err := s.Meta.ImageVersionID(ctx, in.Upstream, in.Name, in.Version)
		if err != nil {
			return nil, imagePackagesOut{}, err
		}
		if !found {
			return nil, imagePackagesOut{}, fmt.Errorf("image not in inventory (has the cluster pulled it through the farm?)")
		}
		ext, extracted, err := s.Meta.ImageExtractState(ctx, id)
		if err != nil {
			return nil, imagePackagesOut{}, err
		}
		if !extracted {
			ext.Status = "pending"
		}
		items, err := s.Meta.ImagePackages(ctx, id)
		return nil, imagePackagesOut{Extract: ext, Items: items}, err
	})

	type getPolicyOut struct {
		Path   string `json:"path"`
		Policy string `json:"policy"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "get_policy",
		Description: "Return the farm's current policy file (ordered YAML rules, first match wins, then " +
			"the default). Rules match on type, upstream, name globs, versions (semver: constraints), " +
			"and client namespace.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ any) (*mcp.CallToolResult, getPolicyOut, error) {
		path := s.Config.PolicyPath
		if path == "" {
			return nil, getPolicyOut{Policy: "# no policy file configured; default allow"}, nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, getPolicyOut{}, fmt.Errorf("read policy: %w", err)
		}
		return nil, getPolicyOut{Path: path, Policy: string(b)}, nil
	})

	type usageOut struct {
		BlobBytes       int64            `json:"blob_bytes"`
		BlobCount       int64            `json:"blob_count"`
		ArtifactsByType map[string]int64 `json:"artifacts_by_type"`
		VulnsBySeverity map[string]int64 `json:"vulns_by_severity"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "store_usage",
		Description: "Cache and inventory totals: tracked blob bytes and count in the content store, " +
			"and how many distinct artifact names the inventory has ever seen per type (including " +
			"index-only entries, so counts can exceed list_artifacts rows). The cache is " +
			"garbage-collected and the inventory is not, so blob totals can be far smaller than " +
			"the inventory suggests.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ any) (*mcp.CallToolResult, usageOut, error) {
		bytes, count, err := s.Meta.BlobUsage(ctx)
		if err != nil {
			return nil, usageOut{}, err
		}
		byType, err := s.Meta.ArtifactCounts(ctx)
		if err != nil {
			return nil, usageOut{}, err
		}
		bySev, err := s.Meta.VulnSeverityCounts(ctx)
		if err != nil {
			return nil, usageOut{}, err
		}
		return nil, usageOut{BlobBytes: bytes, BlobCount: count, ArtifactsByType: byType, VulnsBySeverity: bySev}, nil
	})

	return srv
}

func clampLimit(n, def, max int) int {
	if n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}
