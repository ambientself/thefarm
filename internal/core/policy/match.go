package policy

import (
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/bmatcuk/doublestar/v4"

	"github.com/ambientself/thefarm/internal/core"
)

// severityOrder ranks vuln severity buckets for vulns: rules ("any" = 0
// matches every finding, unknown-severity ones included).
var severityOrder = map[string]int{"any": 0, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// A match block is a map of field -> value. Every present field must match
// (absent field = wildcard). String-ish values accept: an exact string, a
// doublestar glob, a list (OR), or {not: <any of those>}. The version field
// additionally accepts "semver:<constraint>". The vulns field takes a minimum
// severity bucket (critical/high/medium/low/any) and matches when the version
// has a known finding at or above it.
func compileMatch(m map[string]any) (func(*evalCtx) bool, bool, error) {
	if len(m) == 0 {
		return nil, false, fmt.Errorf("match block is empty (a rule matching everything must say so with a wildcard)")
	}
	var preds []func(*evalCtx) bool
	var vulnPred func(*evalCtx) bool // appended last: static fields gate the lookup
	for field, raw := range m {
		switch field {
		case "type", "upstream", "name", "digest":
			sm, err := compileString(raw)
			if err != nil {
				return nil, false, fmt.Errorf("%s: %w", field, err)
			}
			f := field
			preds = append(preds, func(ec *evalCtx) bool { return sm(fieldValue(ec.req, f)) })
		case "version":
			vm, err := compileVersion(raw)
			if err != nil {
				return nil, false, fmt.Errorf("version: %w", err)
			}
			preds = append(preds, func(ec *evalCtx) bool { return vm(ec.req.Version) })
		case "vulns":
			s, ok := raw.(string)
			min, known := severityOrder[s]
			if !ok || !known || s == "unknown" {
				return nil, false, fmt.Errorf("vulns: want a minimum severity (critical, high, medium, low, or any), got %v", raw)
			}
			vulnPred = func(ec *evalCtx) bool {
				sev, _ := ec.worstVuln()
				return sev != "" && severityOrder[sev] >= min
			}
		case "client":
			cm, ok := raw.(map[string]any)
			if !ok {
				return nil, false, fmt.Errorf("client: expected a map with namespace/pod/ip")
			}
			for cf, craw := range cm {
				switch cf {
				case "namespace", "pod", "ip":
				default:
					return nil, false, fmt.Errorf("client: unknown field %q", cf)
				}
				sm, err := compileString(craw)
				if err != nil {
					return nil, false, fmt.Errorf("client.%s: %w", cf, err)
				}
				cf := cf
				preds = append(preds, func(ec *evalCtx) bool {
					switch cf {
					case "namespace":
						return sm(ec.req.Client.Namespace)
					case "pod":
						return sm(ec.req.Client.Pod)
					default:
						return sm(ec.req.Client.IP)
					}
				})
			}
		default:
			return nil, false, fmt.Errorf("unknown match field %q", field)
		}
	}
	if vulnPred != nil {
		preds = append(preds, vulnPred)
	}
	return func(ec *evalCtx) bool {
		for _, p := range preds {
			if !p(ec) {
				return false
			}
		}
		return true
	}, vulnPred != nil, nil
}

func fieldValue(r core.PolicyRequest, field string) string {
	switch field {
	case "type":
		return r.ArtifactType
	case "upstream":
		return r.Upstream
	case "name":
		return r.Name
	default:
		return r.Digest
	}
}

type stringMatcher func(string) bool

func compileString(raw any) (stringMatcher, error) {
	switch v := raw.(type) {
	case string:
		pat := v
		if _, err := doublestar.Match(pat, "x"); err != nil {
			return nil, fmt.Errorf("bad pattern %q: %w", pat, err)
		}
		return func(s string) bool {
			ok, _ := doublestar.Match(pat, s)
			return ok
		}, nil
	case []any:
		var ms []stringMatcher
		for _, item := range v {
			m, err := compileString(item)
			if err != nil {
				return nil, err
			}
			ms = append(ms, m)
		}
		return func(s string) bool {
			for _, m := range ms {
				if m(s) {
					return true
				}
			}
			return false
		}, nil
	case map[string]any:
		inner, ok := v["not"]
		if !ok || len(v) != 1 {
			return nil, fmt.Errorf("maps may only contain {not: ...}")
		}
		m, err := compileString(inner)
		if err != nil {
			return nil, err
		}
		return func(s string) bool { return !m(s) }, nil
	case int, int64, float64, bool:
		return compileString(fmt.Sprintf("%v", v))
	default:
		return nil, fmt.Errorf("unsupported value %T", raw)
	}
}

func compileVersion(raw any) (stringMatcher, error) {
	if s, ok := raw.(string); ok && strings.HasPrefix(s, "semver:") {
		c, err := semver.NewConstraint(strings.TrimPrefix(s, "semver:"))
		if err != nil {
			return nil, fmt.Errorf("bad semver constraint %q: %w", s, err)
		}
		return func(ver string) bool {
			v, err := semver.NewVersion(strings.TrimPrefix(ver, "v"))
			if err != nil {
				return false // non-semver versions never match a semver constraint
			}
			return c.Check(v)
		}, nil
	}
	return compileString(raw)
}
