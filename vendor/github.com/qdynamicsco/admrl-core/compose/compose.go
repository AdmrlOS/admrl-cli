package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
	"go.yaml.in/yaml/v3"
)

// Compose import (specs/compose-roundtrip.md, extending spec 4.2).
// ComposeToSpec translates a docker-compose file into a version-2 spec. It
// is the single implementation of the mapping: the dashboard, the CLI and
// MCP all call POST /v1/configurations:importCompose (translation only) or
// POST /v1/configurations/{id}:importCompose (update), which wrap it.
// SpecToCompose (compose_export.go) is its inverse.

// MaxComposeBytes bounds a compose document.
const MaxComposeBytes = 1 << 20

// ComposeSecretsDir is where a compose secret is mounted on Admiral: the
// operator uploads the secret file under this path.
const ComposeSecretsDir = "/admrl/secrets" // #nosec G101 -- a mount directory, not a credential

// ComposeIssue is one warning or error, located by its compose path
// (services.web.ports[0]).
type ComposeIssue struct {
	// Compose path of the key or list item, e.g. services.web.ports[0].
	Path string `json:"path" example:"services.web.build"`
	// What is wrong (errors) or what was changed or dropped (warnings).
	Message string `json:"message" example:"build is not supported: build the image and push it to a registry"`
}

// ComposeCarriedOver is one Admiral-only field an update without x-admrl
// kept from its base version (decision D8).
type ComposeCarriedOver struct {
	// Compose path of the carried field, e.g. x-admrl.edgewire or services.web.x-admrl.registryCredentialId.
	Path string `json:"path" example:"services.web.x-admrl.registryCredentialId"`
	// Where the value came from.
	From string `json:"from" example:"version 7"`
}

// ComposeResult is the translation of one compose file.
type ComposeResult struct {
	// The translated version-2 spec; null when there are errors.
	Spec *ConfigurationSpec `json:"spec"`
	// The compose name (or x-admrl.configuration.name), a default configuration name on create.
	Name string `json:"name,omitempty" example:"shop"`
	// Changes and dropped settings the operator should review; never null.
	Warnings []ComposeIssue `json:"warnings"`
	// Hard errors; the file cannot be imported until they are fixed. Never null.
	Errors []ComposeIssue `json:"errors"`
	// Admiral-only fields kept from the base version; always empty on the create path. Never null.
	CarriedOver []ComposeCarriedOver `json:"carriedOver"`

	// xadmrl is the parsed top-level x-admrl (nil when the file has none).
	xadmrl *composeXAdmrl
}

// OK reports whether the file translated without errors.
func (r *ComposeResult) OK() bool { return r != nil && len(r.Errors) == 0 }

// HasXAdmrl reports whether the file has a top-level x-admrl block (an
// update is then a full replace, decision D8).
func (r *ComposeResult) HasXAdmrl() bool { return r != nil && r.xadmrl != nil }

// Provenance returns x-admrl.configuration (written by export); ok is
// false when the file carries none.
func (r *ComposeResult) Provenance() (id string, version int, ok bool) {
	if r == nil || r.xadmrl == nil || r.xadmrl.Configuration == nil {
		return "", 0, false
	}
	return r.xadmrl.Configuration.ID, r.xadmrl.Configuration.Version, true
}

// ComposeImportOptions are the request options of an import.
type ComposeImportOptions struct {
	// Profiles enables services with these compose profiles (decision D15).
	Profiles []string
}

type composeConv struct {
	res  *ComposeResult
	opts ComposeImportOptions
	spec *ConfigurationSpec

	topVolumes  map[string]bool
	topSecrets  map[string]bool
	bindVolumes map[string]string // bind source -> derived volume name
	bindConfigs map[string]string // bind source -> derived config name
	usedConfigs map[string]bool
	exposeDBus  bool
}

func (c *composeConv) errorf(p, format string, args ...any) {
	c.res.Errors = append(c.res.Errors, ComposeIssue{Path: p, Message: fmt.Sprintf(format, args...)})
}

func (c *composeConv) warnf(p, format string, args ...any) {
	c.res.Warnings = append(c.res.Warnings, ComposeIssue{Path: p, Message: fmt.Sprintf(format, args...)})
}

// ComposeToSpec translates a compose file with default options.
func ComposeToSpec(src []byte) *ComposeResult {
	return ComposeToSpecWith(src, ComposeImportOptions{})
}

// ComposeToSpecWith translates a compose file. It never returns a nil
// result; Spec is nil whenever Errors is not empty.
func ComposeToSpecWith(src []byte, opts ComposeImportOptions) *ComposeResult {
	res := &ComposeResult{Warnings: []ComposeIssue{}, Errors: []ComposeIssue{}, CarriedOver: []ComposeCarriedOver{}}
	c := &composeConv{res: res, opts: opts}
	if len(src) > MaxComposeBytes {
		c.errorf("", "the compose file is larger than %d bytes", MaxComposeBytes)
		return res
	}
	if len(bytes.TrimSpace(src)) == 0 {
		c.errorf("", "the compose file is empty")
		return res
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		c.errorf("", "not a compose YAML mapping: %v", err)
		return res
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		c.errorf("", "the compose file must contain exactly one YAML document")
		return res
	}
	// Size limits before decoding: aliases and merge keys are counted at
	// their expanded size, so a small file cannot expand into a large one.
	if err := checkComposeLimits(&node); err != nil {
		var le *composeLimitError
		if errors.As(err, &le) {
			c.errorf(le.path, "%s", le.msg)
		} else {
			c.errorf("", "%v", err)
		}
		return res
	}
	var doc map[string]any
	if err := node.Decode(&doc); err != nil {
		c.errorf("", "not a compose YAML mapping: %v", err)
		return res
	}
	spec := c.convert(doc)
	if len(res.Errors) > 0 {
		return res
	}
	if err := spec.Validate(); err != nil {
		var fe *FieldError
		if errors.As(err, &fe) {
			c.errorf(composePathOf(fe.Field), "%s", fe.Message)
		} else {
			c.errorf("", "%v", err)
		}
		return res
	}
	spec.NormalizeForResponse()
	res.Spec = spec
	return res
}

// composePathOf maps a spec field (spec.services.web.ports[0]) back to the
// compose path it came from where the shapes match.
func composePathOf(field string) string {
	f := strings.TrimPrefix(field, "spec.")
	return strings.Replace(f, ".dependsOn.", ".depends_on.", 1)
}

func (c *composeConv) convert(doc map[string]any) *ConfigurationSpec {
	spec := &ConfigurationSpec{
		Version:      SpecVersion2,
		DesiredState: DesiredStateRunning,
		Services:     map[string]Service{},
		Network:      &SetNetwork{Mode: container.NetworkModeBridge},
	}
	c.spec = spec
	c.bindVolumes, c.bindConfigs, c.usedConfigs = map[string]string{}, map[string]string{}, map[string]bool{}
	var dropped []string
	for _, k := range sortedAnyKeys(doc) {
		switch {
		case k == "services", k == "volumes", k == "secrets", k == "configs", k == "x-admrl":
		case k == "name":
			if s, ok := c.scalar(k, doc[k]); ok {
				c.res.Name = s
			}
		case k == "networks":
			if doc[k] != nil {
				c.warnf("networks", "custom networks are flattened: every service joins the one set network and reaches the others by service name")
			}
		case k == "version":
			c.warnf(k, "the version key is obsolete and was ignored")
		case k == "include":
			c.errorf(k, "include is not supported on the server: merge the files, or use admrl apply --compose --resolve")
		case strings.HasPrefix(k, "x-"):
			dropped = append(dropped, k)
		default:
			c.errorf(k, "unknown top-level key %q", k)
		}
	}
	c.warnDroppedX("", dropped)
	if raw, ok := doc["x-admrl"]; ok {
		c.res.xadmrl = c.topXAdmrl(raw)
		if x := c.res.xadmrl; x != nil {
			if c.res.Name == "" && x.Configuration != nil {
				c.res.Name = x.Configuration.Name
			}
			if x.DesiredState != "" {
				spec.DesiredState = x.DesiredState
			}
			spec.EdgeWire = x.EdgeWire
			spec.SignaturePolicy = x.SignaturePolicy
			if x.Options != nil {
				if !container.ValidGPURuntime(x.Options.GPURuntime) {
					c.errorf("x-admrl.options.gpuRuntime", "must be %q or %q", container.GPURuntimeAdmiral, container.GPURuntimeCUDA)
				}
				spec.Options = *x.Options
			}
		}
	}
	c.topVolumes = c.volumesTop(doc["volumes"])
	c.topSecrets = c.secretsTop(doc["secrets"])
	c.configsTop(doc["configs"])

	services, ok := doc["services"].(map[string]any)
	if !ok || len(services) == 0 {
		c.errorf("services", "at least one service is required")
		return spec
	}
	hostNet := map[string]bool{}
	for _, name := range sortedAnyKeys(services) {
		p := "services." + name
		raw, ok := services[name].(map[string]any)
		if !ok {
			c.errorf(p, "must be a mapping")
			continue
		}
		if !c.profileSelected(p, raw) {
			continue
		}
		if err := container.ValidateServiceName(name); err != nil {
			c.errorf(p, "service name %q: %v", name, err)
		}
		svc, host := c.service(p, raw)
		if host {
			hostNet[name] = true
		}
		spec.Services[name] = svc
	}
	if len(spec.Services) == 0 && len(c.res.Errors) == 0 {
		c.errorf("services", "every service is excluded by profiles: request a profile")
	}
	if len(hostNet) > 0 {
		spec.Network.Mode = container.NetworkModeHost
		if len(hostNet) < len(spec.Services) {
			for _, n := range spec.ServiceNames() {
				if hostNet[n] {
					c.warnf("services."+n+".network_mode", "network_mode: host applies to the whole set: every service shares the host network and names resolve to 127.0.0.1")
				} else {
					c.warnf("services."+n, "runs in the host network because another service uses network_mode: host")
				}
			}
		}
	}
	if c.exposeDBus {
		spec.Options.ExposeDBus = true
	}
	for _, n := range sortedKeys(spec.Configs) {
		if !c.usedConfigs[n] {
			c.warnf("configs."+n, "config %s is not mounted by any service; it is kept", n)
		}
	}
	return spec
}

func (c *composeConv) warnDroppedX(p string, keys []string) {
	if len(keys) == 0 {
		return
	}
	at := "x-*"
	if p != "" {
		at = p + ".x-*"
	}
	c.warnf(at, "extension keys are not kept: %s", strings.Join(keys, ", "))
}

// profileSelected applies compose profiles (D15): a service with profiles
// runs only when one of them is requested.
func (c *composeConv) profileSelected(p string, raw map[string]any) bool {
	v, ok := raw["profiles"]
	if !ok || v == nil {
		return true
	}
	list, ok := v.([]any)
	if !ok {
		c.errorf(p+".profiles", "must be a list of profile names")
		return false
	}
	if len(list) == 0 {
		return true
	}
	var names []string
	for i, e := range list {
		s, ok := c.scalar(fmt.Sprintf("%s.profiles[%d]", p, i), e)
		if !ok {
			return false
		}
		names = append(names, s)
		for _, want := range c.opts.Profiles {
			if s == want {
				return true
			}
		}
	}
	c.warnf(p, "dropped: its profiles (%s) are not requested", strings.Join(names, ", "))
	return false
}

func (c *composeConv) volumesTop(v any) map[string]bool {
	out := map[string]bool{}
	if v == nil {
		return out
	}
	m, ok := v.(map[string]any)
	if !ok {
		c.errorf("volumes", "must be a mapping of volume names")
		return out
	}
	for _, name := range sortedAnyKeys(m) {
		p := "volumes." + name
		out[name] = true
		vol := SetVolume{}
		def, _ := m[name].(map[string]any)
		var dropped []string
		for _, k := range sortedAnyKeys(def) {
			switch {
			case k == "external":
				if b, _ := def[k].(bool); b {
					c.errorf(p+".external", "external volumes are not supported: volumes are created on the device")
				}
			case k == "driver", k == "driver_opts", k == "labels", k == "name":
				c.warnf(p+"."+k, "ignored: volumes are device-local and named after the compose volume")
			case k == "x-admrl":
				var x composeVolumeXAdmrl
				if c.decodeX(p+".x-admrl", def[k], &x) {
					vol.Backup, vol.Options, vol.Source = x.Backup, x.Options, x.Source
				}
			case strings.HasPrefix(k, "x-"):
				dropped = append(dropped, k)
			default:
				c.errorf(p+"."+k, "unknown volume key %q", k)
			}
		}
		c.warnDroppedX(p, dropped)
		if c.spec.Volumes == nil {
			c.spec.Volumes = map[string]SetVolume{}
		}
		c.spec.Volumes[name] = vol
	}
	return out
}

func (c *composeConv) secretsTop(v any) map[string]bool {
	out := map[string]bool{}
	if v == nil {
		return out
	}
	m, ok := v.(map[string]any)
	if !ok {
		c.errorf("secrets", "must be a mapping of secret names")
		return out
	}
	var unread []string
	for _, name := range sortedAnyKeys(m) {
		out[name] = true
		def, _ := m[name].(map[string]any)
		switch {
		case def["file"] != nil:
			// Export writes a ./secrets/<rel> placeholder so docker compose
			// config validates; it carries no content to read.
			if f, _ := def["file"].(string); !strings.HasPrefix(f, "./secrets/") {
				unread = append(unread, name)
			}
		case def["environment"] != nil, def["external"] != nil:
			unread = append(unread, name)
		}
	}
	if len(unread) > 0 {
		c.warnf("secrets", "the secret sources (file, environment, external) are not read: upload %s as secret files (the paths are in each service's secrets)", strings.Join(unread, ", "))
	}
	return out
}

// configsTop reads top-level configs (amended D6).
func (c *composeConv) configsTop(v any) {
	if v == nil {
		return
	}
	m, ok := v.(map[string]any)
	if !ok {
		c.errorf("configs", "must be a mapping of config names")
		return
	}
	for _, name := range sortedAnyKeys(m) {
		p := "configs." + name
		if !configNameOK(name) {
			c.errorf(p, "config name %q must match %s", name, container.ConfigNamePattern)
			continue
		}
		def, ok := m[name].(map[string]any)
		if !ok {
			c.errorf(p, "must be a mapping with content")
			continue
		}
		cfg := SetConfig{}
		have := false
		for _, k := range sortedAnyKeys(def) {
			kp := p + "." + k
			switch k {
			case "content":
				if s, ok := c.scalarOrEmpty(kp, def[k]); ok {
					cfg.Content, have = s, true
				}
			case "file":
				src, _ := c.scalar(kp, def[k])
				c.warnf(kp, "config %s was created empty from file %s; fill it in the dashboard (Configs) or with `admrl apply --compose --resolve`", name, src)
				have = true
			case "environment", "external", "name", "template_driver":
				c.errorf(kp, "configs.%s.%s is not supported: inline the content", name, k)
			default:
				if !strings.HasPrefix(k, "x-") {
					c.errorf(kp, "unknown config key %q", k)
				}
			}
		}
		if !have {
			c.errorf(p+".content", "is required")
			continue
		}
		if c.spec.Configs == nil {
			c.spec.Configs = map[string]SetConfig{}
		}
		c.spec.Configs[name] = cfg
	}
}

func configNameOK(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		ch := n[i]
		alnum := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
		if !alnum && (i == 0 || (ch != '.' && ch != '_' && ch != '-')) {
			return false
		}
	}
	return true
}

// scalar returns a string, number or bool value as a string, interpolated.
func (c *composeConv) scalar(p string, v any) (string, bool) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case int:
		s = strconv.Itoa(x)
	case int64:
		s = strconv.FormatInt(x, 10)
	case uint64:
		s = strconv.FormatUint(x, 10)
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		s = strconv.FormatBool(x)
	case nil:
		return "", false
	default:
		c.errorf(p, "must be a scalar value")
		return "", false
	}
	return c.interpolate(p, s)
}

// scalarOrEmpty is scalar with null read as "".
func (c *composeConv) scalarOrEmpty(p string, v any) (string, bool) {
	if v == nil {
		return "", true
	}
	return c.scalar(p, v)
}

// interpolate resolves compose variable syntax. The server has no shell
// environment: $$ is a literal $, ${VAR:-default} and ${VAR-default} take
// the default (warned), anything else needing a variable is an error.
func (c *composeConv) interpolate(p, s string) (string, bool) {
	if !strings.Contains(s, "$") {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch != '$' {
			b.WriteByte(ch)
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				c.errorf(p, "unterminated variable in %q", s)
				return "", false
			}
			expr := s[i+2 : i+2+end]
			if name, def, ok := cutDefault(expr); ok {
				c.warnf(p, "variable %s is not available on the server: used its default %q", name, def)
				b.WriteString(def)
				i += 2 + end
				continue
			}
			c.errorf(p, "variable ${%s} cannot be resolved on the server: substitute the value", expr)
			return "", false
		}
		if i+1 < len(s) && (isVarStart(s[i+1])) {
			j := i + 1
			for j < len(s) && isVarChar(s[j]) {
				j++
			}
			c.errorf(p, "variable $%s cannot be resolved on the server: substitute the value", s[i+1:j])
			return "", false
		}
		b.WriteByte('$')
	}
	return b.String(), true
}

// interpolateTree interpolates every string of a decoded YAML value (the
// x-admrl blocks: docker compose interpolates the whole file).
func (c *composeConv) interpolateTree(p string, v any) (any, bool) {
	switch x := v.(type) {
	case string:
		return c.interpolate(p, x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for _, k := range sortedAnyKeys(x) {
			nv, ok := c.interpolateTree(p+"."+k, x[k])
			if !ok {
				return nil, false
			}
			out[k] = nv
		}
		return out, true
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			nv, ok := c.interpolateTree(fmt.Sprintf("%s[%d]", p, i), e)
			if !ok {
				return nil, false
			}
			out[i] = nv
		}
		return out, true
	}
	return v, true
}

func cutDefault(expr string) (name, def string, ok bool) {
	for _, sep := range []string{":-", "-"} {
		if i := strings.Index(expr, sep); i > 0 {
			name := expr[:i]
			if validVarName(name) {
				return name, expr[i+len(sep):], true
			}
		}
	}
	return "", "", false
}

func isVarStart(b byte) bool { return b == '_' || (b|0x20 >= 'a' && b|0x20 <= 'z') }
func isVarChar(b byte) bool  { return isVarStart(b) || (b >= '0' && b <= '9') }
func validVarName(s string) bool {
	if s == "" || !isVarStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isVarChar(s[i]) {
			return false
		}
	}
	return true
}

// argv converts command/entrypoint: a list as is, a string split like a
// shell word list (quotes and backslashes, no expansion).
func (c *composeConv) argv(p string, v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		s, ok := c.interpolate(p, x)
		if !ok {
			return nil
		}
		words, err := splitWords(s)
		if err != nil {
			c.errorf(p, "%v", err)
			return nil
		}
		return words
	case []any:
		out := make([]string, 0, len(x))
		for i, e := range x {
			s, ok := c.scalar(fmt.Sprintf("%s[%d]", p, i), e)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	default:
		c.errorf(p, "must be a string or a list of strings")
		return nil
	}
}

// stringList reads a string or a list of strings.
func (c *composeConv) stringList(p string, v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		var out []string
		for i, e := range x {
			if s, ok := c.scalar(fmt.Sprintf("%s[%d]", p, i), e); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		if s, ok := c.scalar(p, v); ok {
			return []string{s}
		}
		return nil
	}
}

// keyValues reads a map or a KEY=value list (labels, sysctls).
func (c *composeConv) keyValues(p string, v any) map[string]string {
	out := map[string]string{}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedAnyKeys(x) {
			s, ok := c.scalarOrEmpty(p+"."+k, x[k])
			if ok {
				out[k] = s
			}
		}
	case []any:
		for i, e := range x {
			ip := fmt.Sprintf("%s[%d]", p, i)
			s, ok := c.scalar(ip, e)
			if !ok {
				continue
			}
			k, val, _ := strings.Cut(s, "=")
			if k == "" {
				c.errorf(ip, "must be KEY=value")
				continue
			}
			out[k] = val
		}
	case nil:
	default:
		c.errorf(p, "must be a mapping or a list of KEY=value")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// splitWords splits a command string the way compose does (shell quoting,
// no variable expansion).
func splitWords(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case quote == '\'':
			if ch == '\'' {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
		case quote == '"':
			switch {
			case ch == '"':
				quote = 0
			case ch == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0:
				i++
				cur.WriteByte(s[i])
			default:
				cur.WriteByte(ch)
			}
		case ch == '\'' || ch == '"':
			quote, inWord = ch, true
		case ch == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inWord = true
		case ch == ' ' || ch == '\t' || ch == '\n':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(ch)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", s)
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out, nil
}

// seconds converts a compose duration (1m30s, 10s, 500ms) to the spec's
// whole seconds, rounding a fraction up with a warning. 0 is allowed when
// zeroOK (start_period: 0s).
func (c *composeConv) seconds(p string, v any, zeroOK bool) (int, bool) {
	s, ok := c.scalar(p, v)
	if !ok || s == "" {
		return 0, false
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		if n, nerr := strconv.Atoi(s); nerr == nil {
			d = time.Duration(n) * time.Second
		} else {
			c.errorf(p, "%q is not a duration such as 30s", s)
			return 0, false
		}
	}
	if d < 0 || (d == 0 && !zeroOK) {
		c.errorf(p, "must be positive")
		return 0, false
	}
	sec := int64(math.Ceil(d.Seconds()))
	if time.Duration(sec)*time.Second != d {
		c.warnf(p, "rounded up to whole seconds: %ds", sec)
	}
	return int(sec), true
}

// ParseComposeQuantity parses a docker memory quantity: plain bytes, or a
// number with a b, k, m, g or t unit and an optional trailing b, case
// insensitive and always binary (decision D5: 1G = 2^30). Ki/Mi/Gi/Ti are
// accepted as well.
func ParseComposeQuantity(s string) (int64, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" {
		return 0, fmt.Errorf("is empty")
	}
	v = strings.TrimSuffix(v, "i")
	mult := float64(1)
	num := v
	if n := len(v); n > 0 {
		last := v[n-1]
		if last == 'b' {
			num = v[:n-1]
			if n >= 2 && strings.IndexByte("kmgt", v[n-2]) >= 0 {
				mult = float64(composeUnit(v[n-2]))
				num = v[:n-2]
			}
		} else if strings.IndexByte("kmgt", last) >= 0 {
			mult = float64(composeUnit(last))
			num = v[:n-1]
		}
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
	if err != nil || f <= 0 || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, fmt.Errorf("%q is not a memory quantity such as 512m or 1g", s)
	}
	b := f * mult
	if b > float64(math.MaxInt64/2) {
		return 0, fmt.Errorf("%q overflows", s)
	}
	n := int64(math.Ceil(b))
	return n, nil
}

// FormatQuantity is the stored form of a byte count: <n>Gi, <n>Mi or <n>Ki
// when exact, else plain bytes.
func FormatQuantity(n int64) string {
	switch {
	case n > 0 && n%(1<<30) == 0:
		return strconv.FormatInt(n>>30, 10) + "Gi"
	case n > 0 && n%(1<<20) == 0:
		return strconv.FormatInt(n>>20, 10) + "Mi"
	case n > 0 && n%(1<<10) == 0:
		return strconv.FormatInt(n>>10, 10) + "Ki"
	}
	return strconv.FormatInt(n, 10)
}

// quantity reads a compose memory quantity into the stored form.
func (c *composeConv) quantity(p string, v any) (string, bool) {
	s, ok := c.scalar(p, v)
	if !ok || s == "" {
		return "", false
	}
	n, err := ParseComposeQuantity(s)
	if err != nil {
		c.errorf(p, "%v", err)
		return "", false
	}
	return FormatQuantity(n), true
}

func composeBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(x)
		return b
	}
	return false
}

func composeEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	}
	return false
}

func sortedAnyKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
