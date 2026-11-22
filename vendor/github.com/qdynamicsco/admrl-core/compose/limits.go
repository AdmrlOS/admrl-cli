package compose

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Size limits of a set, enforced before any per-service or graph work
// (Validate, WireSet before TopoOrder, and the compose parse before
// decoding), so a large document is refused in time linear in its size.
const (
	// MaxSetServices bounds the services of one set.
	MaxSetServices = 100
	// MaxSetVolumes and MaxSetConfigs bound the set-level volumes and
	// config files.
	MaxSetVolumes = 256
	MaxSetConfigs = 256
	// MaxComposeNetworks bounds the top-level compose networks (flattened).
	MaxComposeNetworks = 256
	// MaxMapKeys bounds the keys of any one map or list in a service
	// (environment, labels, ports, mounts, ...) and of any compose mapping,
	// merge keys included.
	MaxMapKeys = 1000
	// MaxComposeNodes bounds the YAML nodes of a compose document with its
	// aliases and merge keys expanded.
	MaxComposeNodes = 200000
)

// validateCounts checks the size limits of s (the first step of Validate).
func (s *ConfigurationSpec) validateCounts() error {
	if n := len(s.Services); n > MaxSetServices {
		return fieldErrorf("spec.services", "%d services exceeds the limit of %d", n, MaxSetServices)
	}
	if n := len(s.Volumes); n > MaxSetVolumes {
		return fieldErrorf("spec.volumes", "%d volumes exceeds the limit of %d", n, MaxSetVolumes)
	}
	if n := len(s.Configs); n > MaxSetConfigs {
		return fieldErrorf("spec.configs", "%d configs exceeds the limit of %d", n, MaxSetConfigs)
	}
	for name, svc := range s.Services {
		f := "spec.services." + name
		for field, n := range map[string]int{
			"environment": len(svc.Environment), "labels": len(svc.Labels), "ports": len(svc.Ports),
			"mounts": len(svc.Mounts), "volumes": len(svc.Volumes), "dependsOn": len(svc.DependsOn),
			"secrets": len(svc.Secrets), "command": len(svc.Command), "args": len(svc.Args),
			"groupAdd": len(svc.GroupAdd), "aliases": len(svc.Aliases), "extraHosts": len(svc.ExtraHosts),
			"capAdd": len(svc.CapAdd), "capDrop": len(svc.CapDrop), "devices": len(svc.Devices),
			"ulimits": len(svc.Ulimits), "sysctls": len(svc.Sysctls), "configs": len(svc.Configs),
		} {
			if n > MaxMapKeys {
				return fieldErrorf(f+"."+field, "%d entries exceeds the limit of %d", n, MaxMapKeys)
			}
		}
	}
	return nil
}

// composeLimitError is a compose document over a size limit.
type composeLimitError struct{ path, msg string }

func (e *composeLimitError) Error() string { return e.msg }

// checkComposeLimits walks the parsed document without decoding it:
// expanded size (aliases and merge keys counted at their target's size,
// each node measured once), keys per mapping (merged keys included), and
// the top-level services, volumes, configs, secrets and networks counts.
// Recursive aliases are refused.
func checkComposeLimits(doc *yaml.Node) error {
	w := &composeWalker{size: map[*yaml.Node]int{}, active: map[*yaml.Node]bool{}}
	if _, err := w.measure(doc, ""); err != nil {
		return err
	}
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	root = resolveAlias(root)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil // the decode reports the shape
	}
	limits := map[string]int{"services": MaxSetServices, "volumes": MaxSetVolumes, "configs": MaxSetConfigs,
		"secrets": MaxSetConfigs, "networks": MaxComposeNetworks}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i].Value, resolveAlias(root.Content[i+1])
		max, ok := limits[k]
		if !ok || v == nil || v.Kind != yaml.MappingNode {
			continue
		}
		if n := mappingKeys(v, 0); n > max {
			return &composeLimitError{path: k, msg: fmt.Sprintf("%d %s exceeds the limit of %d", n, k, max)}
		}
	}
	return nil
}

type composeWalker struct {
	size   map[*yaml.Node]int
	active map[*yaml.Node]bool
	total  int
}

func (w *composeWalker) measure(n *yaml.Node, path string) (int, error) {
	if n == nil {
		return 0, nil
	}
	if s, ok := w.size[n]; ok {
		w.total += s
		if w.total > MaxComposeNodes {
			return 0, &composeLimitError{msg: fmt.Sprintf("the compose file expands to more than %d YAML nodes (aliases and merge keys included)", MaxComposeNodes)}
		}
		return s, nil
	}
	if w.active[n] {
		return 0, &composeLimitError{path: path, msg: "recursive YAML alias"}
	}
	w.active[n] = true
	defer delete(w.active, n)
	if n.Kind == yaml.AliasNode {
		start := w.total
		s, err := w.measure(n.Alias, path)
		if err != nil {
			return 0, err
		}
		w.total = start + s
		w.size[n] = s
		return s, nil
	}
	start := w.total
	w.total++
	if w.total > MaxComposeNodes {
		return 0, &composeLimitError{msg: fmt.Sprintf("the compose file expands to more than %d YAML nodes (aliases and merge keys included)", MaxComposeNodes)}
	}
	switch n.Kind {
	case yaml.MappingNode:
		if k := mappingKeys(n, 0); k > MaxMapKeys {
			return 0, &composeLimitError{path: path, msg: fmt.Sprintf("a mapping with %d keys exceeds the limit of %d (merge keys included)", k, MaxMapKeys)}
		}
	case yaml.SequenceNode:
		if len(n.Content) > MaxMapKeys {
			return 0, &composeLimitError{path: path, msg: fmt.Sprintf("a list with %d items exceeds the limit of %d", len(n.Content), MaxMapKeys)}
		}
	}
	for i, c := range n.Content {
		p := path
		if n.Kind == yaml.MappingNode && i%2 == 1 {
			p = joinComposePath(path, n.Content[i-1].Value)
		}
		if _, err := w.measure(c, p); err != nil {
			return 0, err
		}
	}
	s := w.total - start
	w.size[n] = s
	return s, nil
}

// mappingKeys counts the keys of a mapping, the keys of merged mappings
// (<<) included; depth bounds the merge chain.
func mappingKeys(n *yaml.Node, depth int) int {
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.MappingNode || depth > 32 {
		return 0
	}
	keys := 0
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i]; k.Value != "<<" || k.ShortTag() != "!!merge" {
			keys++
			continue
		}
		v := resolveAlias(n.Content[i+1])
		switch {
		case v == nil:
		case v.Kind == yaml.MappingNode:
			keys += mappingKeys(v, depth+1)
		case v.Kind == yaml.SequenceNode:
			for _, m := range v.Content {
				keys += mappingKeys(m, depth+1)
				if keys > MaxMapKeys {
					return keys
				}
			}
		}
		if keys > MaxMapKeys {
			return keys
		}
	}
	return keys
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 32; i++ {
		n = n.Alias
	}
	if n != nil && n.Kind == yaml.AliasNode {
		return nil
	}
	return n
}

func joinComposePath(base, key string) string {
	if base == "" {
		return key
	}
	if strings.ContainsAny(key, ".[]") {
		return base + "[" + fmt.Sprintf("%q", key) + "]"
	}
	return base + "." + key
}
