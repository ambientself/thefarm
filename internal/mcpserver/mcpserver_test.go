package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/singleflight"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/core/policy"
)

const testPolicy = `
version: 1
default: allow
rules:
  - id: block-floating-latest
    action: deny
    reason: "Pin image tags"
    match: { type: oci, version: latest }
`

type noopInventory struct{}

func (noopInventory) RecordPull(core.PullEvent)         {}
func (noopInventory) RecordDecision(core.DecisionEvent) {}

func newSession(t *testing.T) (*mcp.ClientSession, *meta.DB) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := meta.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	policyPath := filepath.Join(dir, "policy.yaml")
	os.WriteFile(policyPath, []byte(testPolicy), 0o644)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	engine, err := policy.New(policyPath, log)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.PolicyPath = policyPath
	services := &core.Services{
		Store: cas.NewMem(), Meta: db, Policy: engine, Inventory: noopInventory{},
		Flight: &singleflight.Group{}, Log: log, Config: cfg,
	}

	srv := New(services)
	st, ct := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	session, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session, db
}

func call(t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) map[string]any {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if res.IsError {
		t.Fatalf("%s returned tool error: %+v", tool, res.Content)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s structured content: %v", tool, err)
	}
	return out
}

func TestTools(t *testing.T) {
	ctx := context.Background()
	session, db := newSession(t)

	// Seed inventory: one npm artifact with a version and a pull.
	artID, _ := db.UpsertArtifact(ctx, "npm", "registry.npmjs.org", "left-pad")
	verID, _ := db.UpsertVersion(ctx, artID, "1.3.0", "sha256:abc", 3500)
	db.RecordBlob(ctx, "sha256:abc", 3500, "application/octet-stream")
	db.InsertEvents(ctx,
		[]meta.PullRow{{At: 1000, VersionID: verID, BlobDigest: "sha256:abc", CacheHit: true, ClientNS: "ci", ClientPod: "build-1"}},
		[]meta.DecisionRow{
			{At: 1000, Allowed: true, ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "left-pad"},
			{At: 1001, Allowed: false, RuleID: "block-floating-latest", ArtifactType: "oci", Upstream: "docker.io", Name: "library/nginx", Version: "latest"},
		})

	// Tool listing.
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools.Tools {
		names[tl.Name] = true
	}
	for _, want := range []string{"list_artifacts", "list_pulls", "list_policy_decisions", "check_policy", "get_policy", "store_usage", "list_vulnerabilities"} {
		if !names[want] {
			t.Fatalf("tool %s missing (have %v)", want, names)
		}
	}

	// list_artifacts with query filter.
	out := call(t, session, "list_artifacts", map[string]any{"type": "npm", "query": "left"})
	items := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("list_artifacts: %v", out)
	}
	first := items[0].(map[string]any)
	if first["name"] != "left-pad" || first["version"] != "1.3.0" {
		t.Fatalf("unexpected artifact: %v", first)
	}
	if out := call(t, session, "list_artifacts", map[string]any{"query": "no-such-thing"}); len(out["items"].([]any)) != 0 {
		t.Fatal("query filter did not filter")
	}

	// list_pulls carries client identity.
	out = call(t, session, "list_pulls", nil)
	pull := out["items"].([]any)[0].(map[string]any)
	if pull["client_ns"] != "ci" || pull["client_pod"] != "build-1" || pull["cache_hit"] != true {
		t.Fatalf("pull row: %v", pull)
	}

	// list_policy_decisions denied_only.
	out = call(t, session, "list_policy_decisions", map[string]any{"denied_only": true})
	decs := out["items"].([]any)
	if len(decs) != 1 || decs[0].(map[string]any)["rule_id"] != "block-floating-latest" {
		t.Fatalf("denied_only: %v", decs)
	}

	// check_policy dry run: deny and allow.
	out = call(t, session, "check_policy", map[string]any{
		"type": "oci", "upstream": "docker.io", "name": "library/nginx", "version": "latest"})
	if out["allow"] != false || out["rule_id"] != "block-floating-latest" {
		t.Fatalf("check_policy deny: %v", out)
	}
	out = call(t, session, "check_policy", map[string]any{
		"type": "oci", "upstream": "docker.io", "name": "library/nginx", "version": "1.25"})
	if out["allow"] != true {
		t.Fatalf("check_policy allow: %v", out)
	}

	// get_policy returns the live file.
	out = call(t, session, "get_policy", nil)
	if !strings.Contains(out["policy"].(string), "block-floating-latest") {
		t.Fatalf("get_policy: %v", out)
	}

	// list_vulnerabilities over a seeded finding.
	db.UpsertVuln(ctx, meta.VulnRecord{
		ID: "GHSA-TEST", Aliases: "CVE-2024-0001", Summary: "bad", Severity: "critical", CVSSScore: 9.8, Modified: "m1"})
	db.SetVersionVulns(ctx, verID, []meta.VersionVuln{{VulnID: "GHSA-TEST", FixedVersion: "1.3.1"}})
	out = call(t, session, "list_vulnerabilities", map[string]any{"min_severity": "high"})
	vulns := out["items"].([]any)
	if len(vulns) != 1 {
		t.Fatalf("list_vulnerabilities: %v", out)
	}
	vf := vulns[0].(map[string]any)
	if vf["vuln_id"] != "GHSA-TEST" || vf["name"] != "left-pad" || vf["fixed_version"] != "1.3.1" {
		t.Fatalf("vuln finding: %v", vf)
	}
	if out := call(t, session, "list_vulnerabilities", map[string]any{"query": "no-such-cve"}); len(out["items"].([]any)) != 0 {
		t.Fatal("vuln query filter did not filter")
	}

	// store_usage totals.
	out = call(t, session, "store_usage", nil)
	if out["blob_bytes"] != float64(3500) || out["blob_count"] != float64(1) {
		t.Fatalf("store_usage: %v", out)
	}
	if byType := out["artifacts_by_type"].(map[string]any); byType["npm"] != float64(1) {
		t.Fatalf("artifacts_by_type: %v", byType)
	}
	if bySev := out["vulns_by_severity"].(map[string]any); bySev["critical"] != float64(1) {
		t.Fatalf("vulns_by_severity: %v", bySev)
	}
}

func TestCheckPolicyValidation(t *testing.T) {
	session, _ := newSession(t)
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "check_policy", Arguments: map[string]any{"type": "oci"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("missing required fields should be a tool error")
	}
}
