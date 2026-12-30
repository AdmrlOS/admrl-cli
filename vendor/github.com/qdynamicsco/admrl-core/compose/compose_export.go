package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
	"go.yaml.in/yaml/v3"
)

// Canonical compose export (specs/compose-roundtrip.md section 3). Built
// from yaml.v3 Nodes, never by marshalling maps, so the bytes are a pure
// function of the spec: byte-stable across runs and through
// export(import(export(s))).

// ComposeExporterRev versions the export format; it is part of the ETag.
const ComposeExporterRev = 1

// ErrComposeExportUnsupported: the spec cannot be expressed as compose
// (API 409 compose_export_unsupported).
var ErrComposeExportUnsupported = errors.New("compose_export_unsupported")

// ComposeExportMeta identifies the exported configuration (all optional).
type ComposeExportMeta struct {
	ID      string
	Name    string
	Version int
}

// ComposeExportError lists why a spec cannot be exported.
type ComposeExportError struct {
	Issues []ComposeIssue
}

func (e *ComposeExportError) Error() string {
	parts := make([]string, len(e.Issues))
	for i, is := range e.Issues {
		parts[i] = is.Path + ": " + is.Message
	}
	return ErrComposeExportUnsupported.Error() + ": " + strings.Join(parts, "; ")
}

func (e *ComposeExportError) Unwrap() error { return ErrComposeExportUnsupported }

// credentialKeyRe matches environment keys that look like credentials (D13).
var credentialKeyRe = regexp.MustCompile(`(?i)(pass(word)?|secret|token|api_?key|private_?key|credential)`)

// credentialLineRe matches config content lines assigning a credential.
var credentialLineRe = regexp.MustCompile(`(?im)^\s*[A-Za-z0-9_.-]*(pass(word)?|secret|token|api_?key|private_?key|credential)[A-Za-z0-9_.-]*\s*[:=]\s*\S`)

// SpecToCompose renders the canonical compose file of spec. Warnings are
// credential-looking values (export never redacts them, D13). A spec that
// compose cannot express returns a *ComposeExportError.
func SpecToCompose(spec *ConfigurationSpec, meta ComposeExportMeta) ([]byte, []ComposeIssue, error) {
	if spec == nil {
		return nil, nil, &ComposeExportError{Issues: []ComposeIssue{{Path: "", Message: "no spec"}}}
	}
	e := &composeExporter{warnings: []ComposeIssue{}}
	if spec.HasLegacyResidue() {
		e.unsupported("x-admrl.options", "version-1 host namespaces (%s) have no version-2 form", strings.Join(spec.legacy.HostNamespaces, ", "))
	}
	s := Canonical(spec)
	root := e.document(s, meta)
	if len(e.errors) > 0 {
		return nil, nil, &ComposeExportError{Issues: e.errors}
	}
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, fmt.Errorf("compose export: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, nil, fmt.Errorf("compose export: %w", err)
	}
	header := "# Admiral configuration"
	if meta.Name != "" {
		header += " " + strings.ReplaceAll(meta.Name, "\n", " ")
	}
	if meta.ID != "" {
		header += " (" + meta.ID + ")"
	}
	if meta.Version > 0 {
		header += " version " + strconv.Itoa(meta.Version)
	}
	header += ".\n# x-admrl keys carry Admiral-only settings; docker compose ignores them.\n"
	out := append([]byte(header), buf.Bytes()...)
	return out, e.warnings, nil
}

type composeExporter struct {
	warnings []ComposeIssue
	errors   []ComposeIssue
}

func (e *composeExporter) unsupported(p, format string, args ...any) {
	e.errors = append(e.errors, ComposeIssue{Path: p, Message: fmt.Sprintf(format, args...)})
}

func (e *composeExporter) warn(p, format string, args ...any) {
	e.warnings = append(e.warnings, ComposeIssue{Path: p, Message: fmt.Sprintf(format, args...)})
}

// ---- node builders ----

var (
	yamlNumberRe = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9][0-9_]*(\.[0-9_]*)?)([eE][-+]?[0-9]+)?$|^[-+]?0[xX][0-9a-fA-F_]+$|^[-+]?0[oO]?[0-7_]+$|^[-+]?0[bB][01_]+$|^[-+]?\.(inf|Inf|INF)$|^\.(nan|NaN|NAN)$`)
	yamlSexaRe   = regexp.MustCompile(`^[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?$`)
	yamlDateRe   = regexp.MustCompile(`^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}`)
	yaml11Words  = map[string]bool{}
)

func init() {
	for _, w := range []string{"y", "yes", "n", "no", "true", "false", "on", "off", "null", "~"} {
		yaml11Words[w] = true
	}
}

// needsQuote reports whether a plain scalar would be read by a YAML 1.1 or
// 1.2 parser as anything but this string.
func needsQuote(s string) bool {
	switch {
	case s == "", strings.TrimSpace(s) != s, yaml11Words[strings.ToLower(s)], s == "<<", s == "=":
		return true
	case yamlNumberRe.MatchString(s), yamlSexaRe.MatchString(s), yamlDateRe.MatchString(s):
		return true
	case strings.ContainsAny(s[:1], "*&!|>%@`'\"#,[]{}?:-"):
		return true
	case strings.Contains(s, ": "), strings.Contains(s, " #"), strings.HasSuffix(s, ":"):
		return true
	case strings.ContainsAny(s, "\n\r\t\x00\\") || !printable(s):
		return true
	}
	n := &yaml.Node{Kind: yaml.ScalarNode, Value: s}
	return n.ShortTag() != "!!str"
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfeff {
			return false
		}
	}
	return true
}

// escapeDollar escapes compose interpolation.
func escapeDollar(s string) string { return strings.ReplaceAll(s, "$", "$$") }

// strNode is an interpolated string value: $ escaped, quoted when needed.
func strNode(s string) *yaml.Node {
	v := escapeDollar(s)
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
	if needsQuote(v) {
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

// quoted is always double-quoted (environment, labels, ports, user).
func quoted(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: escapeDollar(s), Style: yaml.DoubleQuotedStyle}
}

// keyNode is a map key (not interpolated by compose).
func keyNode(k string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}
	if needsQuote(k) {
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

func intNode(n int64) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatInt(n, 10)}
}

func boolNode(b bool) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(b)}
}

type mapBuilder struct{ n *yaml.Node }

func newMap() *mapBuilder { return &mapBuilder{n: &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}} }

func (m *mapBuilder) add(k string, v *yaml.Node) *mapBuilder {
	if v != nil {
		m.n.Content = append(m.n.Content, keyNode(k), v)
	}
	return m
}

func (m *mapBuilder) empty() bool { return len(m.n.Content) == 0 }

func flowSeq(items []string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
	for _, s := range items {
		v := strNode(s)
		// Flow context also reserves , [ ] { } and :.
		if strings.ContainsAny(v.Value, ",[]{}:#") {
			v.Style = yaml.DoubleQuotedStyle
		}
		n.Content = append(n.Content, v)
	}
	return n
}

func blockSeq(items ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: items}
}

// genericNode renders a JSON-decoded value (x-admrl blocks): maps sorted,
// lists in order, strings interpolation-escaped.
func genericNode(v any) *yaml.Node {
	switch x := v.(type) {
	case map[string]any:
		m := newMap()
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			m.add(k, genericNode(x[k]))
		}
		if m.empty() {
			m.n.Style = yaml.FlowStyle
		}
		return m.n
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		for _, e := range x {
			c := genericNode(e)
			if c.Kind == yaml.ScalarNode && c.Tag == "!!str" && strings.ContainsAny(c.Value, ",[]{}:#") {
				c.Style = yaml.DoubleQuotedStyle
			}
			if c.Kind != yaml.ScalarNode {
				n.Style = 0
			}
			n.Content = append(n.Content, c)
		}
		return n
	case string:
		return strNode(x)
	case bool:
		return boolNode(x)
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return intNode(i)
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: x.String()}
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
	}
	return strNode(fmt.Sprint(v))
}

// jsonGeneric marshals v and decodes it generically (numbers kept exact).
func jsonGeneric(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out any
	if d.Decode(&out) != nil {
		return nil
	}
	return out
}

// pruneZero drops the top-level keys of a generic map whose value is zero
// (false, "", 0, null, empty list or map); nested values are kept as they
// are (an imageCleaning {enabled: false} is not the same as none). nil
// when nothing remains.
func pruneZero(v any) any {
	x, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := map[string]any{}
	for k, e := range x {
		if !isZeroGeneric(e) {
			out[k] = e
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isZeroGeneric(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case map[string]any:
		return len(x) == 0
	case []any:
		return len(x) == 0
	case string:
		return x == ""
	case bool:
		return !x
	case json.Number:
		return x.String() == "0"
	}
	return false
}

// ---- units ----

// composeQuantity is a byte count in the largest exact compose binary unit.
func composeQuantity(n int64) string {
	switch {
	case n > 0 && n%(1<<30) == 0:
		return strconv.FormatInt(n>>30, 10) + "g"
	case n > 0 && n%(1<<20) == 0:
		return strconv.FormatInt(n>>20, 10) + "m"
	case n > 0 && n%(1<<10) == 0:
		return strconv.FormatInt(n>>10, 10) + "k"
	}
	return strconv.FormatInt(n, 10) + "b"
}

func quantityNode(canonical string) *yaml.Node {
	n, err := strconv.ParseInt(canonical, 10, 64)
	if err != nil {
		return strNode(canonical)
	}
	return strNode(composeQuantity(n))
}

// ---- document ----

func (e *composeExporter) document(s *ConfigurationSpec, meta ComposeExportMeta) *yaml.Node {
	root := newMap()
	if meta.Name != "" {
		root.add("name", strNode(meta.Name))
	}
	root.add("x-admrl", e.topX(s, meta))
	services := newMap()
	secretKeys := e.secretKeys(s)
	for _, name := range s.ServiceNames() {
		services.add(name, e.service(s, name, s.Services[name], secretKeys))
	}
	root.add("services", services.n)
	if len(s.Volumes) > 0 {
		vols := newMap()
		for _, n := range sortedKeys(s.Volumes) {
			v := s.Volumes[n]
			vm := newMap()
			x := pruneZero(jsonGeneric(composeVolumeXAdmrl{Backup: v.Backup, Options: v.Options, Source: v.Source}))
			if x != nil {
				vm.add("x-admrl", genericNode(x))
			}
			if vm.empty() {
				vm.n.Style = yaml.FlowStyle
			}
			vols.add(n, vm.n)
		}
		root.add("volumes", vols.n)
	}
	if len(s.Configs) > 0 {
		cfgs := newMap()
		for _, n := range sortedKeys(s.Configs) {
			content := s.Configs[n].Content
			cn := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: escapeDollar(content), Style: yaml.LiteralStyle}
			if content == "" || !literalSafe(content) {
				cn = quoted(content)
			}
			cfgs.add(n, newMap().add("content", cn).n)
			if credentialLineRe.MatchString(content) || credentialKeyRe.MatchString(n) {
				e.warn("configs."+n, "config %s looks like it holds a credential: move it to a secret file", n)
			}
		}
		root.add("configs", cfgs.n)
	}
	if len(secretKeys) > 0 {
		secs := newMap()
		keys := make([]string, 0, len(secretKeys))
		rel := map[string]string{}
		for p, k := range secretKeys {
			keys = append(keys, k)
			rel[k] = secretRel(p)
		}
		sort.Strings(keys)
		for _, k := range keys {
			secs.add(k, newMap().add("file", strNode("./secrets/"+rel[k])).n)
		}
		root.add("secrets", secs.n)
	}
	return root.n
}

// literalSafe reports content a literal block scalar holds verbatim.
func literalSafe(s string) bool {
	if strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\n") || strings.Contains(s, "\r") || strings.Contains(s, "\t") || !printableML(s) {
		return false
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasSuffix(line, " ") {
			return false
		}
	}
	return true
}

func printableML(s string) bool {
	for _, r := range s {
		if (r < 0x20 && r != '\n') || r == 0x7f || r == 0xfeff || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

func (e *composeExporter) topX(s *ConfigurationSpec, meta ComposeExportMeta) *yaml.Node {
	x := newMap().add("version", intNode(ComposeXAdmrlVersion))
	if meta.ID != "" || meta.Name != "" || meta.Version > 0 {
		cm := newMap()
		if meta.ID != "" {
			cm.add("id", strNode(meta.ID))
		}
		if meta.Name != "" {
			cm.add("name", strNode(meta.Name))
		}
		if meta.Version > 0 {
			cm.add("version", intNode(int64(meta.Version)))
		}
		x.add("configuration", cm.n)
	}
	if s.DesiredState != DesiredStateRunning {
		x.add("desiredState", strNode(s.DesiredState))
	}
	if s.EdgeWire != nil {
		x.add("edgewire", genericNode(jsonGeneric(s.EdgeWire)))
	}
	if s.SignaturePolicy != nil {
		x.add("signaturePolicy", genericNode(jsonGeneric(s.SignaturePolicy)))
	}
	if o := pruneZero(jsonGeneric(s.Options)); o != nil {
		x.add("options", genericNode(o))
	}
	return x.n
}

// secretRel is the secret-file path relative to ComposeSecretsDir (or to /).
func secretRel(p string) string {
	if r, ok := strings.CutPrefix(p, ComposeSecretsDir+"/"); ok {
		return r
	}
	return strings.TrimPrefix(p, "/")
}

// secretKeys names each secret path (<rel> with / and . mapped to _, -2 on
// collision), in path order.
func (e *composeExporter) secretKeys(s *ConfigurationSpec) map[string]string {
	var paths []string
	seen := map[string]bool{}
	for _, n := range s.ServiceNames() {
		for _, p := range s.Services[n].Secrets {
			if p != SecretsAll && !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	sort.Strings(paths)
	out := map[string]string{}
	taken := map[string]bool{}
	for _, p := range paths {
		base := strings.NewReplacer("/", "_", ".", "_").Replace(secretRel(p))
		if base == "" {
			base = "secret"
		}
		k := uniqueName(base, func(n string) bool { return taken[n] })
		taken[k] = true
		out[p] = k
	}
	return out
}

func (e *composeExporter) service(s *ConfigurationSpec, name string, svc Service, secretKeys map[string]string) *yaml.Node {
	p := "services." + name
	m := newMap()
	m.add("image", strNode(svc.Image))
	if len(svc.Command) > 0 {
		m.add("entrypoint", flowSeq(svc.Command))
	}
	if len(svc.Args) > 0 {
		m.add("command", flowSeq(svc.Args))
	}
	if svc.User != "" {
		m.add("user", quoted(svc.User))
	}
	if len(svc.GroupAdd) > 0 {
		m.add("group_add", flowSeq(svc.GroupAdd))
	}
	if svc.WorkingDir != "" {
		m.add("working_dir", strNode(svc.WorkingDir))
	}
	if svc.Hostname != "" {
		m.add("hostname", strNode(svc.Hostname))
	}
	if len(svc.Environment) > 0 {
		env := newMap()
		for _, k := range sortedKeys(svc.Environment) {
			env.add(k, quoted(svc.Environment[k]))
			if svc.Environment[k] != "" && credentialKeyRe.MatchString(k) {
				e.warn(p+".environment."+k, "%s looks like a credential: move it to a secret file", k)
			}
		}
		m.add("environment", env.n)
	}
	if len(svc.Ports) > 0 {
		var ports []*yaml.Node
		for _, pt := range svc.Ports {
			hp := pt.HostPort
			if hp == 0 {
				hp = pt.Port
			}
			v := hp.String() + ":" + pt.Port.String()
			if pt.Protocol == "udp" {
				v += "/udp"
			}
			ports = append(ports, quoted(v))
		}
		m.add("ports", blockSeq(ports...))
	}

	// volumes: named attachments, then bind-like mounts (long form).
	var vols []*yaml.Node
	for _, v := range svc.Volumes {
		s := v.Name + ":" + v.Destination
		if v.ReadOnly {
			s += ":ro"
		}
		vols = append(vols, strNode(s))
	}
	mountOptions := map[string]any{}
	var tmpfs []*yaml.Node
	for i, mt := range svc.Mounts {
		mp := fmt.Sprintf("%s.mounts[%d]", p, i)
		if isTmpfsMount(mt) {
			v := mt.Destination
			if len(mt.Options) > 0 {
				v += ":" + strings.Join(mt.Options, ",")
				for _, o := range mt.Options {
					if strings.Contains(o, ",") {
						e.unsupported(mp, "tmpfs option %q contains a comma", o)
					}
				}
			}
			tmpfs = append(tmpfs, strNode(v))
			continue
		}
		if mt.Type != "bind" {
			e.unsupported(mp, "mount type %q has no compose form", mt.Type)
			continue
		}
		if mt.Source != "/dev" && !strings.HasPrefix(mt.Source, "/dev/") {
			e.unsupported(mp, "bind source %q is outside /dev (compose import refuses host paths)", mt.Source)
			continue
		}
		ro := slices.Contains(mt.Options, "ro")
		bm := newMap().add("type", strNode("bind")).add("source", strNode(mt.Source)).add("target", strNode(mt.Destination))
		if ro {
			bm.add("read_only", boolNode(true))
		}
		vols = append(vols, bm.n)
		implied := []string{"rbind"}
		if ro {
			implied = append(implied, "ro")
		}
		if !slices.Equal(mt.Options, implied) {
			opts := make([]any, len(mt.Options))
			for j, o := range mt.Options {
				opts[j] = o
			}
			mountOptions[mt.Destination] = opts
		}
	}
	if len(vols) > 0 {
		m.add("volumes", blockSeq(vols...))
	}
	if len(tmpfs) > 0 {
		m.add("tmpfs", blockSeq(tmpfs...))
	}
	if len(svc.Devices) > 0 {
		var devs []*yaml.Node
		for _, d := range svc.Devices {
			t := d.Target
			if t == "" {
				t = d.Source
			}
			v := d.Source + ":" + t
			if d.Permissions != "" {
				v += ":" + d.Permissions
			}
			devs = append(devs, strNode(v))
		}
		m.add("devices", blockSeq(devs...))
	}
	if len(svc.DependsOn) > 0 {
		deps := newMap()
		for _, d := range sortedKeys(svc.DependsOn) {
			deps.add(d, newMap().add("condition", strNode(svc.DependsOn[d].Condition)).n)
		}
		m.add("depends_on", deps.n)
	}
	restart := svc.Restart
	if restart == container.RestartOnFailure && svc.RestartMaxAttempts > 0 {
		restart += ":" + strconv.Itoa(svc.RestartMaxAttempts)
	}
	m.add("restart", strNode(restart))
	if hc := svc.Healthcheck; hc != nil {
		h := newMap().add("test", flowSeq(hc.Test)).add("interval", strNode(hc.Interval)).
			add("timeout", strNode(hc.Timeout)).add("retries", intNode(int64(hc.Retries)))
		if hc.StartPeriod != "" {
			h.add("start_period", strNode(hc.StartPeriod))
		}
		m.add("healthcheck", h.n)
	}
	if len(svc.Labels) > 0 {
		l := newMap()
		for _, k := range sortedKeys(svc.Labels) {
			l.add(k, quoted(svc.Labels[k]))
		}
		m.add("labels", l.n)
	}
	if s.EffectiveNetworkMode() == container.NetworkModeHost {
		m.add("network_mode", strNode("host"))
	}
	if len(svc.Aliases) > 0 {
		m.add("networks", newMap().add("default", newMap().add("aliases", flowSeq(svc.Aliases)).n).n)
	}
	if len(svc.ExtraHosts) > 0 {
		var hs []*yaml.Node
		for _, h := range svc.ExtraHosts {
			hs = append(hs, quoted(h.Host+":"+h.IP))
		}
		m.add("extra_hosts", blockSeq(hs...))
	}
	if d := svc.DNS; d != nil {
		if len(d.Servers) > 0 {
			m.add("dns", flowSeq(d.Servers))
		}
		if len(d.Search) > 0 {
			m.add("dns_search", flowSeq(d.Search))
		}
		if len(d.Options) > 0 {
			m.add("dns_opt", flowSeq(d.Options))
		}
	}
	if svc.Privileged {
		m.add("privileged", boolNode(true))
	}
	if len(svc.CapAdd) > 0 {
		m.add("cap_add", flowSeq(svc.CapAdd))
	}
	if len(svc.CapDrop) > 0 {
		m.add("cap_drop", flowSeq(svc.CapDrop))
	}
	if svc.NoNewPrivileges {
		m.add("security_opt", flowSeq([]string{"no-new-privileges:true"}))
	}
	if svc.ReadOnlyRoot {
		m.add("read_only", boolNode(true))
	}
	if svc.ShmSize != "" {
		m.add("shm_size", quantityNode(svc.ShmSize))
	}
	if svc.IPC != "" {
		m.add("ipc", strNode(svc.IPC))
	}
	if len(svc.Sysctls) > 0 {
		sc := newMap()
		for _, k := range sortedKeys(svc.Sysctls) {
			sc.add(k, strNode(svc.Sysctls[k]))
		}
		m.add("sysctls", sc.n)
	}
	if len(svc.Ulimits) > 0 {
		ul := newMap()
		for _, k := range sortedKeys(svc.Ulimits) {
			u := svc.Ulimits[k]
			if u.Soft == u.Hard {
				ul.add(k, intNode(u.Soft))
				continue
			}
			f := newMap().add("soft", intNode(u.Soft)).add("hard", intNode(u.Hard))
			f.n.Style = yaml.FlowStyle
			ul.add(k, f.n)
		}
		m.add("ulimits", ul.n)
	}
	if svc.Init {
		m.add("init", boolNode(true))
	}
	if svc.StopSignal != "" {
		m.add("stop_signal", strNode(svc.StopSignal))
	}
	if svc.StopGracePeriod != "" {
		m.add("stop_grace_period", strNode(svc.StopGracePeriod))
	}
	if r := svc.Resources; r != nil {
		limits := newMap()
		if r.CPUs != "" {
			limits.add("cpus", quoted(r.CPUs))
		}
		if r.Memory != "" {
			limits.add("memory", quantityNode(r.Memory))
		}
		if r.Pids > 0 {
			limits.add("pids", intNode(r.Pids))
		}
		res := newMap()
		if !limits.empty() {
			res.add("limits", limits.n)
		}
		if r.MemoryReservation != "" {
			res.add("reservations", newMap().add("memory", quantityNode(r.MemoryReservation)).n)
		}
		if !res.empty() {
			m.add("deploy", newMap().add("resources", res.n).n)
		}
	}
	if len(svc.Configs) > 0 {
		var cs []*yaml.Node
		for _, c := range svc.Configs {
			cm := newMap().add("source", strNode(c.Source)).add("target", strNode(c.Target))
			if c.Mode != 0 && c.Mode != container.DefaultConfigMode {
				cm.add("mode", quoted(fmt.Sprintf("%04o", c.Mode)))
			}
			if c.UID != nil {
				cm.add("uid", intNode(int64(*c.UID)))
			}
			if c.GID != nil {
				cm.add("gid", intNode(int64(*c.GID)))
			}
			cs = append(cs, cm.n)
		}
		m.add("configs", blockSeq(cs...))
	}
	var secrets []*yaml.Node
	all := false
	for _, sp := range svc.Secrets {
		if sp == SecretsAll {
			all = true
			continue
		}
		secrets = append(secrets, newMap().add("source", strNode(secretKeys[sp])).add("target", strNode(sp)).n)
	}
	if len(secrets) > 0 {
		m.add("secrets", blockSeq(secrets...))
	}

	x := newMap()
	if svc.RegistryCredentialID != "" {
		x.add("registryCredentialId", strNode(svc.RegistryCredentialID))
	}
	if all {
		x.add("secrets", strNode(composeSecretsAll))
	}
	if svc.TTY {
		x.add("tty", boolNode(true))
	}
	if svc.EphemeralRoot {
		x.add("ephemeralRoot", boolNode(true))
	}
	if svc.Systemd {
		x.add("systemd", boolNode(true))
	}
	if svc.Wifi != "" {
		x.add("wifi", strNode(svc.Wifi))
	}
	if svc.GPURuntime != "" {
		x.add("gpuRuntime", strNode(svc.GPURuntime))
	}
	if svc.UpdateHold {
		x.add("updateHold", boolNode(true))
	}
	if svc.ProcessDefaults == container.ProcessDefaultsRoot {
		x.add("processDefaults", strNode(container.ProcessDefaultsRoot))
	}
	if svc.Healthcheck != nil && svc.Healthcheck.OnUnhealthy == container.OnUnhealthyNone {
		x.add("onUnhealthy", strNode(container.OnUnhealthyNone))
	}
	if len(mountOptions) > 0 {
		x.add("mountOptions", genericNode(mountOptions))
	}
	if exp := exportMountOrder(svc.Mounts); !slices.EqualFunc(exp, svc.Mounts, mountEqual) {
		var order []string
		for _, mt := range svc.Mounts {
			order = append(order, mt.Destination)
		}
		x.add("mountOrder", flowSeq(order))
	}
	if !x.empty() {
		m.add("x-admrl", x.n)
	}
	return m.n
}

func mountEqual(a, b Mount) bool {
	return a.Type == b.Type && a.Source == b.Source && a.Destination == b.Destination && slices.Equal(a.Options, b.Options)
}
