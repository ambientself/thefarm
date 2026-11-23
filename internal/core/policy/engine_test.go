package policy

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ambientself/thefarm/internal/core"
)

const testPolicy = `
version: 1
default: allow
rules:
  - id: block-floating-latest
    action: deny
    reason: "pin your tags"
    match: { type: oci, version: latest }
  - id: only-approved-registries
    action: deny
    match:
      type: oci
      upstream: { not: ["docker.io", "ghcr.io"] }
  - id: internal-scope-only-from-ci
    action: deny
    match:
      type: npm
      name: "@acme/**"
      client: { namespace: { not: "ci" } }
  - id: kill-bad-lodash
    action: deny
    match:
      type: npm
      name: lodash
      version: "semver:<4.17.21"
  - id: sandbox-glob
    action: deny
    match:
      type: pypi
      client: { namespace: "sandbox-*" }
`

func newTestEngine(t *testing.T, body string) *Engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	e, err := New(path, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	return e
}

func TestEvaluate(t *testing.T) {
	e := newTestEngine(t, testPolicy)
	cases := []struct {
		name   string
		req    core.PolicyRequest
		allow  bool
		ruleID string
	}{
		{"latest denied", core.PolicyRequest{ArtifactType: "oci", Upstream: "docker.io", Name: "library/nginx", Version: "latest"}, false, "block-floating-latest"},
		{"pinned tag allowed", core.PolicyRequest{ArtifactType: "oci", Upstream: "docker.io", Name: "library/nginx", Version: "1.25"}, true, ""},
		{"unapproved registry", core.PolicyRequest{ArtifactType: "oci", Upstream: "quay.io", Name: "foo/bar", Version: "1.0"}, false, "only-approved-registries"},
		{"ghcr allowed", core.PolicyRequest{ArtifactType: "oci", Upstream: "ghcr.io", Name: "fluxcd/flux-cli", Version: "v2.3.0"}, true, ""},
		{"scoped npm from other ns", core.PolicyRequest{ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "@acme/thing", Client: core.ClientIdentity{Namespace: "prod"}}, false, "internal-scope-only-from-ci"},
		{"scoped npm from ci", core.PolicyRequest{ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "@acme/thing", Client: core.ClientIdentity{Namespace: "ci"}}, true, ""},
		{"old lodash denied", core.PolicyRequest{ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "lodash", Version: "4.17.20"}, false, "kill-bad-lodash"},
		{"fixed lodash allowed", core.PolicyRequest{ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "lodash", Version: "4.17.21"}, true, ""},
		{"non-semver version never matches semver rule", core.PolicyRequest{ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "lodash", Version: "weird-build"}, true, ""},
		{"namespace glob", core.PolicyRequest{ArtifactType: "pypi", Upstream: "pypi.org", Name: "requests", Client: core.ClientIdentity{Namespace: "sandbox-7"}}, false, "sandbox-glob"},
		{"default allow", core.PolicyRequest{ArtifactType: "gomod", Upstream: "proxy.golang.org", Name: "golang.org/x/text", Version: "v0.17.0"}, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := e.Evaluate(context.Background(), tc.req)
			if dec.Allow != tc.allow {
				t.Fatalf("allow = %v, want %v (rule %q, reason %q)", dec.Allow, tc.allow, dec.RuleID, dec.Reason)
			}
			if dec.RuleID != tc.ruleID {
				t.Fatalf("rule = %q, want %q", dec.RuleID, tc.ruleID)
			}
		})
	}
}

func TestDefaultDeny(t *testing.T) {
	e := newTestEngine(t, "version: 1\ndefault: deny\nrules: []\n")
	dec := e.Evaluate(context.Background(), core.PolicyRequest{ArtifactType: "oci", Upstream: "docker.io", Name: "library/nginx", Version: "1.25"})
	if dec.Allow {
		t.Fatal("expected default deny")
	}
}

func TestLoadErrors(t *testing.T) {
	bad := []struct{ name, body string }{
		{"bad version", "version: 2\nrules: []\n"},
		{"bad default", "version: 1\ndefault: maybe\nrules: []\n"},
		{"missing id", "version: 1\nrules: [{action: deny, match: {type: oci}}]\n"},
		{"dup id", "version: 1\nrules: [{id: a, action: deny, match: {type: oci}}, {id: a, action: deny, match: {type: oci}}]\n"},
		{"bad action", "version: 1\nrules: [{id: a, action: block, match: {type: oci}}]\n"},
		{"empty match", "version: 1\nrules: [{id: a, action: deny, match: {}}]\n"},
		{"unknown field", "version: 1\nrules: [{id: a, action: deny, match: {flavor: vanilla}}]\n"},
		{"bad semver", "version: 1\nrules: [{id: a, action: deny, match: {version: 'semver:<<1'}}]\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := compile([]byte(tc.body)); err == nil {
				t.Fatal("expected compile error")
			}
		})
	}
}

func TestReloadKeepsOldPolicyOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("version: 1\ndefault: deny\nrules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e, err := New(path, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("version: 9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(); err == nil {
		t.Fatal("expected reload error")
	}
	dec := e.Evaluate(context.Background(), core.PolicyRequest{ArtifactType: "oci", Upstream: "x", Name: "y"})
	if dec.Allow {
		t.Fatal("previous default-deny policy should still be active")
	}
}

// fakeVulns maps "name@version" -> worst severity/id, counting lookups and
// honoring the ignore list the way the real lookup does (id match only).
type fakeVulns struct {
	findings   map[string][2]string
	calls      int
	lastIgnore []string
}

func (f *fakeVulns) WorstVuln(_ context.Context, _, _, name, version string, ignore []string) (string, string, bool, error) {
	f.calls++
	f.lastIgnore = ignore
	hit, ok := f.findings[name+"@"+version]
	if !ok {
		return "", "", false, nil
	}
	for _, ig := range ignore {
		if strings.EqualFold(ig, hit[1]) {
			return "", "", true, nil
		}
	}
	return hit[0], hit[1], true, nil
}

const vulnPolicy = `
version: 1
default: allow
rules:
  - id: block-vulnerable
    action: deny
    reason: "Known vulnerability"
    match: { type: [npm, pypi, gomod, crates], vulns: high }
  - id: block-any-finding-in-prod
    action: deny
    match: { type: npm, client: { namespace: prod }, vulns: any }
`

func TestVulnRules(t *testing.T) {
	ctx := context.Background()
	e := newTestEngine(t, vulnPolicy)
	vdb := &fakeVulns{findings: map[string][2]string{
		"minimist@1.2.5":  {"critical", "GHSA-XVCH"},
		"left-pad@1.3.0":  {"medium", "GHSA-MED"},
		"weird-pkg@0.0.1": {"unknown", "OSV-UNK"},
	}}
	e.SetVulnLookup(vdb)

	req := func(typ, name, version, ns string) core.PolicyRequest {
		return core.PolicyRequest{ArtifactType: typ, Upstream: "registry.npmjs.org", Name: name,
			Version: version, Client: core.ClientIdentity{Namespace: ns}}
	}

	// Critical finding >= high: denied, reason names the advisory.
	dec := e.Evaluate(ctx, req("npm", "minimist", "1.2.5", ""))
	if dec.Allow || dec.RuleID != "block-vulnerable" {
		t.Fatalf("critical not denied: %+v", dec)
	}
	if want := "Known vulnerability (GHSA-XVCH, critical)"; dec.Reason != want {
		t.Fatalf("reason %q, want %q", dec.Reason, want)
	}

	// Medium finding: below high, not matched by rule 1; rule 2 needs ns=prod.
	if dec := e.Evaluate(ctx, req("npm", "left-pad", "1.3.0", "ci")); !dec.Allow {
		t.Fatalf("medium denied: %+v", dec)
	}
	// ...but any finding from prod is denied, unknown severity included.
	if dec := e.Evaluate(ctx, req("npm", "left-pad", "1.3.0", "prod")); dec.Allow || dec.RuleID != "block-any-finding-in-prod" {
		t.Fatalf("prod medium not denied: %+v", dec)
	}
	if dec := e.Evaluate(ctx, req("npm", "weird-pkg", "0.0.1", "prod")); dec.Allow {
		t.Fatalf("prod unknown-severity not denied: %+v", dec)
	}

	// Clean/unscanned versions pass (fail open).
	if dec := e.Evaluate(ctx, req("npm", "express", "4.19.0", "prod")); !dec.Allow {
		t.Fatalf("clean denied: %+v", dec)
	}

	// Lazy: a non-matching artifact type never triggers a lookup, and one
	// Evaluate makes at most one lookup even with two vulns rules.
	vdb.calls = 0
	e.Evaluate(ctx, req("oci", "library/nginx", "1.25", "prod"))
	if vdb.calls != 0 {
		t.Fatalf("oci request hit the vuln lookup %d times", vdb.calls)
	}
	e.Evaluate(ctx, req("npm", "express", "4.19.0", "prod"))
	if vdb.calls != 1 {
		t.Fatalf("one evaluate made %d lookups, want 1 (memoized)", vdb.calls)
	}
}

func TestVulnExemptions(t *testing.T) {
	const policy = `
version: 1
default: allow
exemptions:
  - id: GHSA-XVCH
    reason: "Disputed upstream; not reachable in our usage"
rules:
  - id: block-vulnerable
    action: deny
    reason: "Known vulnerability"
    match: { type: npm, vulns: high }
`
	ctx := context.Background()
	e := newTestEngine(t, policy)
	vdb := &fakeVulns{findings: map[string][2]string{
		"minimist@1.2.5": {"critical", "GHSA-XVCH"},
		"left-pad@1.3.0": {"critical", "GHSA-OTHER"},
	}}
	e.SetVulnLookup(vdb)
	req := func(name, version string) core.PolicyRequest {
		return core.PolicyRequest{ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: name, Version: version}
	}

	// The exempted advisory no longer gates; the exemption list reaches the
	// lookup so the real store can fall through to the next-worst finding.
	if dec := e.Evaluate(ctx, req("minimist", "1.2.5")); !dec.Allow {
		t.Fatalf("exempted advisory still denied: %+v", dec)
	}
	if len(vdb.lastIgnore) != 1 || vdb.lastIgnore[0] != "GHSA-XVCH" {
		t.Fatalf("ignore list not passed to lookup: %v", vdb.lastIgnore)
	}
	// A non-exempted advisory still denies.
	if dec := e.Evaluate(ctx, req("left-pad", "1.3.0")); dec.Allow || dec.RuleID != "block-vulnerable" {
		t.Fatalf("non-exempted advisory not denied: %+v", dec)
	}
}

func TestExemptionValidation(t *testing.T) {
	for name, policy := range map[string]string{
		"missing reason": "version: 1\nexemptions:\n  - id: CVE-2024-1\n",
		"missing id":     "version: 1\nexemptions:\n  - reason: why\n",
		"duplicate":      "version: 1\nexemptions:\n  - {id: CVE-2024-1, reason: a}\n  - {id: cve-2024-1, reason: b}\n",
	} {
		if _, _, _, err := compile([]byte(policy)); err == nil {
			t.Errorf("%s: compile succeeded, want error", name)
		}
	}
}

func TestVulnRuleByDigest(t *testing.T) {
	// A by-digest OCI request carries no version; the digest stands in for it
	// in the lookup, so image findings gate digest pulls too.
	const policy = `
version: 1
default: allow
rules:
  - id: block-vulnerable
    action: deny
    reason: "Known vulnerability"
    match: { type: oci, vulns: high }
`
	e := newTestEngine(t, policy)
	e.SetVulnLookup(&fakeVulns{findings: map[string][2]string{
		"library/alpine@sha256:feedfeed": {"critical", "CVE-TEST"},
	}})
	dec := e.Evaluate(context.Background(), core.PolicyRequest{
		ArtifactType: "oci", Upstream: "docker.io", Name: "library/alpine", Digest: "sha256:feedfeed"})
	if dec.Allow || dec.RuleID != "block-vulnerable" {
		t.Fatalf("by-digest pull not denied: %+v", dec)
	}
	if want := "Known vulnerability (CVE-TEST, critical)"; dec.Reason != want {
		t.Fatalf("reason %q, want %q", dec.Reason, want)
	}
}

func TestVulnRuleWithoutLookup(t *testing.T) {
	e := newTestEngine(t, vulnPolicy) // no SetVulnLookup
	dec := e.Evaluate(context.Background(), core.PolicyRequest{
		ArtifactType: "npm", Upstream: "registry.npmjs.org", Name: "minimist", Version: "1.2.5"})
	if !dec.Allow {
		t.Fatalf("vulns rule matched without a lookup: %+v", dec)
	}
}

func TestVulnRuleBadSeverity(t *testing.T) {
	_, err := New("", nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "p.yaml")
	os.WriteFile(path, []byte(`
version: 1
rules:
  - id: bad
    action: deny
    match: { vulns: catastrophic }
`), 0o644)
	if _, err := New(path, slog.New(slog.NewTextHandler(os.Stderr, nil))); err == nil {
		t.Fatal("bad vulns bucket accepted")
	}
}
