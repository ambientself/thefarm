// Package policy implements thefarm's serve-time allow/deny engine: ordered
// YAML rules, first match wins, with glob and semver matching. The rule file
// is reloadable; a bad file never replaces a working policy (fail-safe).
package policy

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/ambientself/thefarm/internal/core"
)

// Engine implements core.PolicyEngine.
type Engine struct {
	path string
	log  *slog.Logger

	mu           sync.RWMutex
	rules        []compiledRule
	defaultAllow bool
	exempt       []string // advisory ids/aliases waived for vulns: gating
	vulns        core.VulnLookup
}

type compiledRule struct {
	id        string
	deny      bool
	reason    string
	usesVulns bool
	match     func(*evalCtx) bool
}

// evalCtx carries one Evaluate call's request plus a memoized vulnerability
// lookup, so several vulns rules cost at most one query — and rules whose
// static fields don't match cost none (the vuln predicate is ordered last).
type evalCtx struct {
	ctx    context.Context
	req    core.PolicyRequest
	lookup core.VulnLookup
	exempt []string
	log    *slog.Logger

	looked      bool
	sev, vulnID string
}

// worstVuln returns the version's worst finding ("" severity = none known).
// A nil lookup or a lookup error yields none: vuln rules fail open.
func (ec *evalCtx) worstVuln() (severity, vulnID string) {
	if !ec.looked {
		ec.looked = true
		if ec.lookup != nil {
			// By-digest OCI requests carry no version; the lookup matches
			// the digest against version rows and their linked blobs.
			ver := ec.req.Version
			if ver == "" {
				ver = ec.req.Digest
			}
			sev, id, _, err := ec.lookup.WorstVuln(ec.ctx, ec.req.ArtifactType, ec.req.Upstream, ec.req.Name, ver, ec.exempt)
			if err != nil {
				ec.log.Warn("vuln lookup failed; vuln rules fail open", "name", ec.req.Name, "err", err)
			} else {
				ec.sev, ec.vulnID = sev, id
			}
		}
	}
	return ec.sev, ec.vulnID
}

// SetVulnLookup wires the findings store into vulns: rules. Call once at
// startup, before serving; without it those rules never match.
func (e *Engine) SetVulnLookup(l core.VulnLookup) {
	e.mu.Lock()
	e.vulns = l
	e.mu.Unlock()
}

// New loads the policy file at path. An empty path yields a static
// default-allow engine with no rules.
func New(path string, log *slog.Logger) (*Engine, error) {
	e := &Engine{path: path, log: log, defaultAllow: true}
	if path == "" {
		return e, nil
	}
	if err := e.Reload(); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload re-reads the policy file. On error the previous policy stays active.
func (e *Engine) Reload() error {
	if e.path == "" {
		return nil
	}
	b, err := os.ReadFile(e.path)
	if err != nil {
		return fmt.Errorf("read policy: %w", err)
	}
	rules, defaultAllow, exempt, err := compile(b)
	if err != nil {
		return fmt.Errorf("policy %s: %w", e.path, err)
	}
	e.mu.Lock()
	e.rules, e.defaultAllow, e.exempt = rules, defaultAllow, exempt
	e.mu.Unlock()
	e.log.Info("policy loaded", "path", e.path, "rules", len(rules),
		"default_allow", defaultAllow, "exemptions", len(exempt))
	return nil
}

// Evaluate walks the rules top to bottom; the first match decides. A deny
// from a vulns: rule names the advisory that triggered it.
func (e *Engine) Evaluate(ctx context.Context, req core.PolicyRequest) core.Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ec := &evalCtx{ctx: ctx, req: req, lookup: e.vulns, exempt: e.exempt, log: e.log}
	for _, r := range e.rules {
		if r.match(ec) {
			reason := r.reason
			if reason == "" {
				reason = "matched rule " + r.id
			}
			if r.usesVulns && r.deny {
				if sev, id := ec.worstVuln(); id != "" {
					reason = fmt.Sprintf("%s (%s, %s)", reason, id, sev)
				}
			}
			return core.Decision{Allow: !r.deny, RuleID: r.id, Reason: reason}
		}
	}
	return core.Decision{Allow: e.defaultAllow, Reason: "default"}
}

type fileYAML struct {
	Version    int             `yaml:"version"`
	Default    string          `yaml:"default"`
	Exemptions []exemptionYAML `yaml:"exemptions"`
	Rules      []ruleYAML      `yaml:"rules"`
}

// exemptionYAML waives one advisory for vulns: gating, farm-wide. The reason
// is required: an accepted risk with no written rationale is a future
// mystery. Findings stay visible in reports; only the gate skips them.
type exemptionYAML struct {
	ID     string `yaml:"id"`     // OSV id or CVE alias, case-insensitive
	Reason string `yaml:"reason"` // why this advisory is waived
}

type ruleYAML struct {
	ID     string         `yaml:"id"`
	Action string         `yaml:"action"`
	Reason string         `yaml:"reason"`
	Match  map[string]any `yaml:"match"`
}

func compile(b []byte) ([]compiledRule, bool, []string, error) {
	var f fileYAML
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, false, nil, err
	}
	if f.Version != 1 {
		return nil, false, nil, fmt.Errorf("unsupported policy version %d (want 1)", f.Version)
	}
	defaultAllow := true
	switch f.Default {
	case "", "allow":
	case "deny":
		defaultAllow = false
	default:
		return nil, false, nil, fmt.Errorf("default must be allow or deny, got %q", f.Default)
	}
	exempt := make([]string, 0, len(f.Exemptions))
	seenEx := map[string]bool{}
	for i, x := range f.Exemptions {
		if x.ID == "" {
			return nil, false, nil, fmt.Errorf("exemption %d: missing id", i)
		}
		if x.Reason == "" {
			return nil, false, nil, fmt.Errorf("exemption %s: missing reason (say why the risk is accepted)", x.ID)
		}
		key := strings.ToUpper(x.ID)
		if seenEx[key] {
			return nil, false, nil, fmt.Errorf("duplicate exemption id %q", x.ID)
		}
		seenEx[key] = true
		exempt = append(exempt, x.ID)
	}
	seen := map[string]bool{}
	rules := make([]compiledRule, 0, len(f.Rules))
	for i, r := range f.Rules {
		if r.ID == "" {
			return nil, false, nil, fmt.Errorf("rule %d: missing id", i)
		}
		if seen[r.ID] {
			return nil, false, nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		var deny bool
		switch r.Action {
		case "deny":
			deny = true
		case "allow":
		default:
			return nil, false, nil, fmt.Errorf("rule %s: action must be allow or deny, got %q", r.ID, r.Action)
		}
		m, usesVulns, err := compileMatch(r.Match)
		if err != nil {
			return nil, false, nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		rules = append(rules, compiledRule{id: r.ID, deny: deny, reason: r.Reason, usesVulns: usesVulns, match: m})
	}
	return rules, defaultAllow, exempt, nil
}
