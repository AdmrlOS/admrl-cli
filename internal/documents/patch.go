package documents

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// OverridePatch builds the merge-patch for `admrl override`:
//
//	{"spec":{"workload":{"override":{...},"expiresAt":"<RFC3339>"}}}
//
// sets are "k=v" with dotted keys into spec.workload.override; "env.X" and
// "environment.X" write override.environment.X (always a string), and for a
// multi-service workload "services.<name>.env.X" / "services.<name>.environment.X"
// write override.services.<name>.environment.X (a string as well; other
// service fields such as services.<name>.image take the generic path);
// other values are parsed as JSON scalars (true, 3, null) or kept as
// strings. Only supplied keys are stored, including each options field.
// A blank environment string empties the variable; unsets (--reset and the
// legacy --unset alias) null paths to inherit from the configuration. clear nulls the
// whole override and its expiry.
func OverridePatch(sets, unsets []string, expires time.Duration, clear bool, now time.Time) (map[string]any, error) {
	workload := map[string]any{}
	if clear {
		if len(sets) > 0 || len(unsets) > 0 || expires != 0 {
			return nil, fmt.Errorf("--clear cannot be combined with --set, --reset/--unset or --expires")
		}
		workload["override"] = nil
		workload["expiresAt"] = nil
		return wrapWorkload(workload), nil
	}
	if len(sets) == 0 && len(unsets) == 0 && expires == 0 {
		return nil, fmt.Errorf("nothing to change: pass --set k=v, --reset path, --expires or --clear")
	}
	override := map[string]any{}
	for _, s := range sets {
		k, v, ok := strings.Cut(s, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("--set %q: want key=value", s)
		}
		path, isEnv := overridePath(k)
		var val any = v
		if !isEnv {
			val = scalar(v)
		}
		if err := setPath(override, path, val); err != nil {
			return nil, fmt.Errorf("--set %q: %w", s, err)
		}
	}
	for _, k := range unsets {
		if strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("--unset: empty key")
		}
		path, _ := overridePath(k)
		if err := setPath(override, path, nil); err != nil {
			return nil, fmt.Errorf("--unset %q: %w", k, err)
		}
	}
	if len(override) > 0 {
		workload["override"] = override
	}
	if expires < 0 {
		return nil, fmt.Errorf("--expires must be positive")
	}
	if expires > 0 {
		workload["expiresAt"] = now.Add(expires).UTC().Format(time.RFC3339)
	}
	return wrapWorkload(workload), nil
}

func wrapWorkload(w map[string]any) map[string]any {
	return map[string]any{"spec": map[string]any{"workload": w}}
}

func overridePath(k string) ([]string, bool) {
	k = strings.TrimSpace(k)
	for _, p := range []string{"env.", "environment."} {
		if rest, ok := strings.CutPrefix(k, p); ok && rest != "" {
			return []string{"environment", rest}, true // env var names may contain dots
		}
	}
	if rest, ok := strings.CutPrefix(k, "services."); ok {
		if name, tail, ok := strings.Cut(rest, "."); ok && name != "" {
			for _, p := range []string{"env.", "environment."} {
				if v, ok := strings.CutPrefix(tail, p); ok && v != "" {
					return []string{"services", name, "environment", v}, true
				}
			}
		}
	}
	return strings.Split(k, "."), false
}

func scalar(v string) any {
	switch v {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	var n json.Number
	if json.Unmarshal([]byte(v), &n) == nil && !strings.ContainsAny(v, " \t") {
		return n
	}
	return v
}

func setPath(m map[string]any, path []string, v any) error {
	for i, p := range path {
		if p == "" {
			return fmt.Errorf("empty path segment")
		}
		if i == len(path)-1 {
			m[p] = v
			return nil
		}
		next, ok := m[p].(map[string]any)
		if !ok {
			if _, exists := m[p]; exists {
				return fmt.Errorf("%s is set to a value and also used as an object", strings.Join(path[:i+1], "."))
			}
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	return nil
}

// MovePatch is the merge-patch for `admrl move`.
func MovePatch(fleetID string) map[string]any {
	return map[string]any{"spec": map[string]any{"fleet": fleetID}}
}
