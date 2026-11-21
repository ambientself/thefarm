// Package policy implements thefarm's serve-time allow/deny engine: ordered
// YAML rules, first match wins, with glob and semver matching. The rule file
// is reloadable; a bad file never replaces a working policy (fail-safe).
package policy

import (
	"context"
	"fmt"
	"log/slog"
	"os"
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
}

type compiledRule struct {
	id     string
	deny   bool
	reason string
	match  func(core.PolicyRequest) bool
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
	rules, defaultAllow, err := compile(b)
	if err != nil {
		return fmt.Errorf("policy %s: %w", e.path, err)
	}
	e.mu.Lock()
	e.rules, e.defaultAllow = rules, defaultAllow
	e.mu.Unlock()
	e.log.Info("policy loaded", "path", e.path, "rules", len(rules), "default_allow", defaultAllow)
	return nil
}

// Evaluate walks the rules top to bottom; the first match decides.
func (e *Engine) Evaluate(_ context.Context, req core.PolicyRequest) core.Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.rules {
		if r.match(req) {
			reason := r.reason
			if reason == "" {
				reason = "matched rule " + r.id
			}
			return core.Decision{Allow: !r.deny, RuleID: r.id, Reason: reason}
		}
	}
	return core.Decision{Allow: e.defaultAllow, Reason: "default"}
}

type fileYAML struct {
	Version int        `yaml:"version"`
	Default string     `yaml:"default"`
	Rules   []ruleYAML `yaml:"rules"`
}

type ruleYAML struct {
	ID     string         `yaml:"id"`
	Action string         `yaml:"action"`
	Reason string         `yaml:"reason"`
	Match  map[string]any `yaml:"match"`
}

func compile(b []byte) ([]compiledRule, bool, error) {
	var f fileYAML
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, false, err
	}
	if f.Version != 1 {
		return nil, false, fmt.Errorf("unsupported policy version %d (want 1)", f.Version)
	}
	defaultAllow := true
	switch f.Default {
	case "", "allow":
	case "deny":
		defaultAllow = false
	default:
		return nil, false, fmt.Errorf("default must be allow or deny, got %q", f.Default)
	}
	seen := map[string]bool{}
	rules := make([]compiledRule, 0, len(f.Rules))
	for i, r := range f.Rules {
		if r.ID == "" {
			return nil, false, fmt.Errorf("rule %d: missing id", i)
		}
		if seen[r.ID] {
			return nil, false, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		var deny bool
		switch r.Action {
		case "deny":
			deny = true
		case "allow":
		default:
			return nil, false, fmt.Errorf("rule %s: action must be allow or deny, got %q", r.ID, r.Action)
		}
		m, err := compileMatch(r.Match)
		if err != nil {
			return nil, false, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		rules = append(rules, compiledRule{id: r.ID, deny: deny, reason: r.Reason, match: m})
	}
	return rules, defaultAllow, nil
}
