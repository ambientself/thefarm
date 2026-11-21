package policy

import (
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/bmatcuk/doublestar/v4"

	"github.com/ambientself/thefarm/internal/core"
)

// A match block is a map of field -> value. Every present field must match
// (absent field = wildcard). String-ish values accept: an exact string, a
// doublestar glob, a list (OR), or {not: <any of those>}. The version field
// additionally accepts "semver:<constraint>".
func compileMatch(m map[string]any) (func(core.PolicyRequest) bool, error) {
	if len(m) == 0 {
		return nil, fmt.Errorf("match block is empty (a rule matching everything must say so with a wildcard)")
	}
	var preds []func(core.PolicyRequest) bool
	for field, raw := range m {
		switch field {
		case "type", "upstream", "name", "digest":
			sm, err := compileString(raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", field, err)
			}
			f := field
			preds = append(preds, func(r core.PolicyRequest) bool { return sm(fieldValue(r, f)) })
		case "version":
			vm, err := compileVersion(raw)
			if err != nil {
				return nil, fmt.Errorf("version: %w", err)
			}
			preds = append(preds, func(r core.PolicyRequest) bool { return vm(r.Version) })
		case "client":
			cm, ok := raw.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("client: expected a map with namespace/pod/ip")
			}
			for cf, craw := range cm {
				switch cf {
				case "namespace", "pod", "ip":
				default:
					return nil, fmt.Errorf("client: unknown field %q", cf)
				}
				sm, err := compileString(craw)
				if err != nil {
					return nil, fmt.Errorf("client.%s: %w", cf, err)
				}
				cf := cf
				preds = append(preds, func(r core.PolicyRequest) bool {
					switch cf {
					case "namespace":
						return sm(r.Client.Namespace)
					case "pod":
						return sm(r.Client.Pod)
					default:
						return sm(r.Client.IP)
					}
				})
			}
		default:
			return nil, fmt.Errorf("unknown match field %q", field)
		}
	}
	return func(r core.PolicyRequest) bool {
		for _, p := range preds {
			if !p(r) {
				return false
			}
		}
		return true
	}, nil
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
