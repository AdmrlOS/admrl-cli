package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v2"
)

// `admrl apply --compose --resolve` prepares a compose file the server
// cannot read on its own (contract compose-roundtrip.md, D6 and D15):
//
//   - ${VAR} interpolation from the shell and the .env file next to the file
//   - top-level include: and service extends:
//   - service env_file: inlined into environment (environment wins)
//   - relative file binds and top-level configs.<n>.file inlined as configs
//
// and uploads the result. Everything else (compose keys, warnings, errors)
// stays the server's job. The output is a plain YAML re-serialisation: a
// "$" that is left in a value is written as "$$" so the server's own
// interpolation hands it back unchanged.

const (
	maxConfigFileBytes   = 256 << 10 // per file, configuration.MaxConfigFileBytes
	maxConfigTotalBytes  = 1 << 20   // per set
	maxResolveDepth      = 8
	maxComposeUploadSize = 1 << 20
)

type resolver struct {
	lookup func(string) (string, bool) // the shell environment
	notes  []string
	unset  map[string]bool

	// Config names handed out for local files, shared by every included
	// file so that two files cannot take the same name.
	cfgByPath map[string]string
	cfgUsed   map[string]bool
	cfgBytes  int
}

// resolveCompose resolves src, the content of the compose file in baseDir.
func resolveCompose(src []byte, baseDir string, lookup func(string) (string, bool)) ([]byte, []string, error) {
	r := &resolver{lookup: lookup, unset: map[string]bool{}, cfgByPath: map[string]string{}, cfgUsed: map[string]bool{}}
	model, err := r.load(src, baseDir, nil)
	if err != nil {
		return nil, r.notes, err
	}
	out, err := yaml.Marshal(escapeDollars(model))
	if err != nil {
		return nil, r.notes, fmt.Errorf("write the resolved compose file: %w", err)
	}
	if len(out) > maxComposeUploadSize {
		return nil, r.notes, fmt.Errorf("the resolved compose file is %d KiB; the limit is 1 MiB (inlined files are counted)", len(out)>>10)
	}
	return out, r.notes, nil
}

func (r *resolver) note(format string, a ...any) {
	r.notes = append(r.notes, fmt.Sprintf(format, a...))
}

// load parses one file and resolves everything that depends on its own
// directory. stack holds the files being included, to stop cycles.
func (r *resolver) load(src []byte, baseDir string, stack []string) (map[string]any, error) {
	if len(stack) > maxResolveDepth {
		return nil, errors.New("include nesting is too deep (cycle?)")
	}
	look, err := r.envFor(baseDir, nil)
	if err != nil {
		return nil, err
	}
	return r.loadWith(src, baseDir, stack, look)
}

// envFor builds the variable lookup for a project directory: the shell
// wins over the .env file (or over the explicit env files of an include).
func (r *resolver) envFor(dir string, envFiles []string) (func(string) (string, bool), error) {
	file := map[string]string{}
	if len(envFiles) == 0 {
		p := filepath.Join(dir, ".env")
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // the operator's own project file
			kv, err := parseDotenv(b, r.lookup)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			for _, e := range kv {
				file[e.k] = e.v
			}
			r.note(".env loaded from %s (%d variables)", relPath(p), len(kv))
		}
	}
	for _, f := range envFiles {
		p := resolvePath(dir, f)
		b, err := os.ReadFile(p) //nolint:gosec // the operator's own project file
		if err != nil {
			return nil, fmt.Errorf("env_file %s: %w", f, err)
		}
		kv, err := parseDotenv(b, r.lookup)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, e := range kv {
			file[e.k] = e.v
		}
	}
	return func(k string) (string, bool) {
		if v, ok := r.lookup(k); ok {
			return v, true
		}
		v, ok := file[k]
		return v, ok
	}, nil
}

func (r *resolver) parseInterpolated(src []byte, look func(string) (string, bool)) (map[string]any, error) {
	tree, err := parseTree(src)
	if err != nil {
		return nil, err
	}
	v, err := r.interpolateTree(tree, "", look)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]any)
	if m == nil {
		return nil, errors.New("the compose file has no top-level mapping")
	}
	return m, nil
}

func (r *resolver) interpolateTree(v any, path string, look func(string) (string, bool)) (any, error) {
	switch x := v.(type) {
	case string:
		s, err := interpolate(x, look, func(name string) {
			if !r.unset[name] {
				r.unset[name] = true
				r.note("variable %s is not set; using an empty string", name)
			}
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", orDash(path), err)
		}
		return s, nil
	case map[string]any:
		for k, c := range x {
			n, err := r.interpolateTree(c, joinPath(path, k), look)
			if err != nil {
				return nil, err
			}
			x[k] = n
		}
	case []any:
		for i, c := range x {
			n, err := r.interpolateTree(c, fmt.Sprintf("%s[%d]", path, i), look)
			if err != nil {
				return nil, err
			}
			x[i] = n
		}
	}
	return v, nil
}

func joinPath(p, k string) string {
	if p == "" {
		return k
	}
	return p + "." + k
}

// ---- YAML reading ----

// tnode is a document node read once, with both views of each scalar: the
// text as written and the value the decoder resolved. That lets the YAML
// 1.1 resolutions of the decoder (no -> false, 2024-01-02 -> a time) be
// undone: compose reads YAML 1.2, where those stay strings. Keys are
// always the text, so a variable called YES or ON survives.
type tnode struct {
	kind byte // 'n' null, 'm' mapping, 'l' list, 's' scalar
	m    map[string]*tnode
	l    []*tnode
	s    string // scalar text
	v    any    // scalar value as the decoder resolved it
}

func (n *tnode) UnmarshalYAML(unmarshal func(any) error) error {
	var v any
	if err := unmarshal(&v); err != nil {
		return err
	}
	switch v.(type) {
	case nil:
		n.kind = 'n'
	case map[any]any:
		n.kind = 'm'
		return unmarshal(&n.m)
	case []any:
		n.kind = 'l'
		return unmarshal(&n.l)
	default:
		n.kind, n.v = 's', v
		return unmarshal(&n.s)
	}
	return nil
}

func isYAML12Bool(s string) bool {
	switch s {
	case "true", "True", "TRUE", "false", "False", "FALSE":
		return true
	}
	return false
}

// value converts the node to maps, lists and scalars.
func (n *tnode) value() any {
	if n == nil {
		return nil
	}
	switch n.kind {
	case 'm':
		out := make(map[string]any, len(n.m))
		for k, c := range n.m {
			out[k] = c.value()
		}
		return out
	case 'l':
		out := make([]any, len(n.l))
		for i, c := range n.l {
			out[i] = c.value()
		}
		return out
	case 's':
		switch n.v.(type) {
		case bool:
			if !isYAML12Bool(n.s) {
				return n.s
			}
		case time.Time:
			return n.s
		}
		return n.v
	}
	return nil
}

// parseTree reads src into maps, lists and scalars.
func parseTree(src []byte) (map[string]any, error) {
	var root tnode
	if err := yaml.Unmarshal(src, &root); err != nil {
		return nil, fmt.Errorf("not valid YAML: %w", err)
	}
	m, _ := root.value().(map[string]any)
	if m == nil {
		return nil, errors.New("the compose file has no top-level mapping")
	}
	return m, nil
}

// escapeDollars writes every "$" of a value as "$$": the server
// interpolates, and the values here are already final.
func escapeDollars(v any) any {
	switch x := v.(type) {
	case string:
		return strings.ReplaceAll(x, "$", "$$")
	case map[string]any:
		for k, c := range x {
			x[k] = escapeDollars(c)
		}
	case []any:
		for i, c := range x {
			x[i] = escapeDollars(c)
		}
	}
	return v
}

// ---- interpolation ----

// interpolate expands $$, $VAR, ${VAR}, ${VAR:-d}, ${VAR-d}, ${VAR:?e},
// ${VAR?e}, ${VAR:+a} and ${VAR+a} as compose does. A "$" that starts
// nothing is kept.
func interpolate(s string, look func(string) (string, bool), unset func(string)) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '$' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		switch n := s[i+1]; {
		case n == '$':
			b.WriteByte('$')
			i++
		case n == '{':
			end := matchBrace(s, i+1)
			if end < 0 {
				return "", fmt.Errorf("invalid interpolation format in %q: missing }", s)
			}
			v, err := expandBraced(s[i+2:end], look, unset)
			if err != nil {
				return "", err
			}
			b.WriteString(v)
			i = end
		case n == '_' || n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z':
			j := i + 1
			for j < len(s) && isVarChar(s[j]) {
				j++
			}
			name := s[i+1 : j]
			v, ok := look(name)
			if !ok {
				unset(name)
			}
			b.WriteString(v)
			i = j - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

func isVarChar(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// matchBrace returns the index of the } closing the { at open.
func matchBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch {
		case s[i] == '{':
			depth++
		case s[i] == '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func expandBraced(inner string, look func(string) (string, bool), unset func(string)) (string, error) {
	j := 0
	for j < len(inner) && isVarChar(inner[j]) {
		j++
	}
	name, rest := inner[:j], inner[j:]
	if name == "" || name[0] >= '0' && name[0] <= '9' {
		return "", fmt.Errorf("invalid interpolation format for ${%s}", inner)
	}
	val, set := look(name)
	empty := !set || val == ""
	arg := func() (string, error) {
		return interpolate(rest[strings.IndexAny(rest, "-?+")+1:], look, unset)
	}
	switch {
	case rest == "":
		if !set {
			unset(name)
		}
		return val, nil
	case strings.HasPrefix(rest, ":-"), strings.HasPrefix(rest, "-"):
		if strings.HasPrefix(rest, ":") && empty || strings.HasPrefix(rest, "-") && !set {
			return arg()
		}
		return val, nil
	case strings.HasPrefix(rest, ":?"), strings.HasPrefix(rest, "?"):
		if strings.HasPrefix(rest, ":") && empty || strings.HasPrefix(rest, "?") && !set {
			msg, _ := arg()
			return "", fmt.Errorf("required variable %s is missing a value: %s", name, msg)
		}
		return val, nil
	case strings.HasPrefix(rest, ":+"), strings.HasPrefix(rest, "+"):
		if strings.HasPrefix(rest, ":") && !empty || strings.HasPrefix(rest, "+") && set {
			return arg()
		}
		return "", nil
	}
	return "", fmt.Errorf("invalid interpolation format for ${%s}", inner)
}

// ---- .env files ----

type kv struct{ k, v string }

// parseDotenv reads the .env / env_file format: KEY=value, "double" and
// 'single' quotes, export prefixes, # comments, ${VAR} interpolation (not
// in single quotes) against earlier entries and look. A bare KEY takes its
// value from look, or is skipped when that has none.
func parseDotenv(b []byte, look func(string) (string, bool)) ([]kv, error) {
	text := strings.ReplaceAll(string(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))), "\r\n", "\n")
	var out []kv
	have := map[string]string{}
	lookup := func(k string) (string, bool) {
		if v, ok := have[k]; ok {
			return v, true
		}
		return look(k)
	}
	set := func(k, v string) {
		have[k] = v
		for i := range out {
			if out[i].k == k {
				out[i].v = v
				return
			}
		}
		out = append(out, kv{k, v})
	}
	lines := strings.Split(text, "\n")
	for n := 0; n < len(lines); n++ {
		line := strings.TrimSpace(lines[n])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, val, hasEq := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if key == "" || strings.ContainsAny(key, " \t") {
			return nil, fmt.Errorf("line %d: %q is not KEY=value", n+1, line)
		}
		if !hasEq {
			if v, ok := look(key); ok {
				set(key, v)
			}
			continue
		}
		val = strings.TrimLeft(val, " \t")
		switch {
		case strings.HasPrefix(val, `"`):
			body, ok := closingQuote(val[1:], '"')
			for !ok && n+1 < len(lines) { // a value that spans lines
				n++
				val += "\n" + lines[n]
				body, ok = closingQuote(val[1:], '"')
			}
			if !ok {
				return nil, fmt.Errorf("line %d: unterminated quote", n+1)
			}
			body = unescapeDouble(body)
			v, err := interpolate(body, lookup, func(string) {})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			set(key, v)
		case strings.HasPrefix(val, `'`):
			body, ok := closingQuote(val[1:], '\'')
			for !ok && n+1 < len(lines) {
				n++
				val += "\n" + lines[n]
				body, ok = closingQuote(val[1:], '\'')
			}
			if !ok {
				return nil, fmt.Errorf("line %d: unterminated quote", n+1)
			}
			set(key, body)
		default:
			if i := strings.Index(val, " #"); i >= 0 {
				val = val[:i]
			}
			v, err := interpolate(strings.TrimSpace(val), lookup, func(string) {})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			set(key, v)
		}
	}
	return out, nil
}

// closingQuote returns the text of s before its first unescaped q.
func closingQuote(s string, q byte) (body string, ok bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && q == '"' {
			i++
			continue
		}
		if s[i] == q {
			return s[:i], true
		}
	}
	return "", false
}

func unescapeDouble(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '"', '\\', '$':
			b.WriteByte(s[i])
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ---- include ----

var composeSections = []string{"services", "volumes", "networks", "configs", "secrets"}

func (r *resolver) mergeIncludes(model map[string]any, baseDir string, stack []string) error {
	raw, ok := model["include"]
	if !ok {
		return nil
	}
	delete(model, "include")
	list, ok := raw.([]any)
	if !ok {
		return errors.New("include must be a list")
	}
	for i, it := range list {
		var path, projDir string
		var envFiles []string
		switch x := it.(type) {
		case string:
			path = x
		case map[string]any:
			switch p := x["path"].(type) {
			case string:
				path = p
			case []any:
				if len(p) != 1 {
					return fmt.Errorf("include[%d]: several paths (override files) are not supported by --resolve; list the files as separate includes", i)
				}
				path, _ = p[0].(string)
			}
			projDir, _ = x["project_directory"].(string)
			envFiles = stringList1(x["env_file"])
		default:
			return fmt.Errorf("include[%d]: want a path or a mapping", i)
		}
		if path == "" {
			return fmt.Errorf("include[%d]: no path", i)
		}
		file := resolvePath(baseDir, path)
		abs, _ := filepath.Abs(file)
		for _, s := range stack {
			if s == abs {
				return fmt.Errorf("include[%d]: %s includes itself", i, path)
			}
		}
		b, err := os.ReadFile(file) //nolint:gosec // the operator's own project file
		if err != nil {
			return fmt.Errorf("include[%d]: %w", i, err)
		}
		dir := filepath.Dir(file)
		if projDir != "" {
			dir = resolvePath(baseDir, projDir)
		}
		// An include with env_file has exactly that environment; without
		// one it reads the .env of its project directory.
		look, err := r.envFor(dir, envFiles)
		if err != nil {
			return err
		}
		inc, err := r.loadWith(b, dir, append(append([]string{}, stack...), abs), look)
		if err != nil {
			return fmt.Errorf("include %s: %w", path, err)
		}
		if err := mergeModel(model, inc, path); err != nil {
			return err
		}
		r.note("include %s merged (%d services)", path, len(asMap(inc["services"])))
	}
	return nil
}

// loadWith is load with a given variable lookup.
func (r *resolver) loadWith(src []byte, baseDir string, stack []string, look func(string) (string, bool)) (map[string]any, error) {
	model, err := r.parseInterpolated(src, look)
	if err != nil {
		return nil, err
	}
	if err := r.mergeIncludes(model, baseDir, stack); err != nil {
		return nil, err
	}
	if err := r.applyExtends(model, baseDir, look); err != nil {
		return nil, err
	}
	if err := r.inlineFiles(model, baseDir, look); err != nil {
		return nil, err
	}
	return model, nil
}

func mergeModel(dst, inc map[string]any, path string) error {
	for _, sec := range composeSections {
		src := asMap(inc[sec])
		if len(src) == 0 {
			continue
		}
		d := asMap(dst[sec])
		if d == nil {
			d = map[string]any{}
			dst[sec] = d
		}
		for name, v := range src {
			if _, dup := d[name]; dup {
				return fmt.Errorf("include %s: %s %q is already defined", path, strings.TrimSuffix(sec, "s"), name)
			}
			d[name] = v
		}
	}
	return nil
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func stringList1(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			switch y := e.(type) {
			case string:
				out = append(out, y)
			case map[string]any:
				if p, _ := y["path"].(string); p != "" {
					out = append(out, p)
				}
			}
		}
		return out
	}
	return nil
}

// resolvePath joins a path from a compose file onto its directory.
func resolvePath(dir, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(dir, p)
}

func relPath(p string) string {
	if wd, err := os.Getwd(); err == nil {
		if r, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(r, "..") {
			return r
		}
	}
	return p
}

// ---- extends ----

func (r *resolver) applyExtends(model map[string]any, baseDir string, look func(string) (string, bool)) error {
	svcs := asMap(model["services"])
	done := map[string]bool{}
	var visit func(name string, chain []string) error
	visit = func(name string, chain []string) error {
		if done[name] {
			return nil
		}
		for _, c := range chain {
			if c == name {
				return fmt.Errorf("services.%s: extends forms a cycle (%s)", name, strings.Join(append(chain, name), " -> "))
			}
		}
		svc := asMap(svcs[name])
		ext, has := svc["extends"]
		if !has {
			done[name] = true
			return nil
		}
		delete(svc, "extends")
		var baseName, file string
		switch x := ext.(type) {
		case string:
			baseName = x
		case map[string]any:
			baseName, _ = x["service"].(string)
			file, _ = x["file"].(string)
		default:
			return fmt.Errorf("services.%s.extends: want a service name or {service, file}", name)
		}
		if baseName == "" {
			return fmt.Errorf("services.%s.extends: no service named", name)
		}
		var base map[string]any
		if file == "" {
			if _, ok := svcs[baseName]; !ok {
				return fmt.Errorf("services.%s.extends: service %q is not defined in this file", name, baseName)
			}
			if err := visit(baseName, append(chain, name)); err != nil {
				return err
			}
			base = deepCopy(asMap(svcs[baseName])).(map[string]any)
		} else {
			p := resolvePath(baseDir, file)
			b, err := os.ReadFile(p) //nolint:gosec // the operator's own project file
			if err != nil {
				return fmt.Errorf("services.%s.extends: %w", name, err)
			}
			otherDir := filepath.Dir(p)
			olook, err := r.envFor(otherDir, nil)
			if err != nil {
				return err
			}
			other, err := r.parseInterpolated(b, olook)
			if err != nil {
				return fmt.Errorf("services.%s.extends %s: %w", name, file, err)
			}
			if err := r.applyExtends(other, otherDir, olook); err != nil {
				return fmt.Errorf("services.%s.extends %s: %w", name, file, err)
			}
			bs := asMap(asMap(other["services"])[baseName])
			if bs == nil {
				return fmt.Errorf("services.%s.extends: %s has no service %q", name, file, baseName)
			}
			base = deepCopy(bs).(map[string]any)
			rebase(base, otherDir, baseDir)
			r.note("services.%s extends %s from %s", name, baseName, file)
		}
		svcs[name] = mergeService(base, svc)
		done[name] = true
		return nil
	}
	names := make([]string, 0, len(svcs))
	for n := range svcs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := visit(n, nil); err != nil {
			return err
		}
	}
	return nil
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, c := range x {
			out[k] = deepCopy(c)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, c := range x {
			out[i] = deepCopy(c)
		}
		return out
	}
	return v
}

// rebase rewrites the relative paths of a service taken from a file in
// from so that they are right relative to the directory to.
func rebase(svc map[string]any, from, to string) {
	re := func(p string) string {
		if !isRelSource(p) {
			return p
		}
		abs := filepath.Join(from, p)
		rel, err := filepath.Rel(to, abs)
		if err != nil {
			return abs
		}
		if !strings.HasPrefix(rel, ".") {
			rel = "./" + rel
		}
		return filepath.ToSlash(rel)
	}
	switch x := svc["env_file"].(type) {
	case string:
		svc["env_file"] = re(x)
	case []any:
		for i, e := range x {
			switch y := e.(type) {
			case string:
				x[i] = re(y)
			case map[string]any:
				if p, ok := y["path"].(string); ok {
					y["path"] = re(p)
				}
			}
		}
	}
	vols, _ := svc["volumes"].([]any)
	for i, v := range vols {
		switch x := v.(type) {
		case string:
			parts := strings.SplitN(x, ":", 2)
			if len(parts) == 2 {
				vols[i] = re(parts[0]) + ":" + parts[1]
			}
		case map[string]any:
			if src, ok := x["source"].(string); ok && x["type"] == "bind" {
				x["source"] = re(src)
			}
		}
	}
}

// mergeService overlays over onto base with compose's merge rules.
func mergeService(base, over map[string]any) map[string]any {
	return mergeMaps(base, over, "")
}

var (
	overrideKeys = map[string]bool{"command": true, "entrypoint": true, "test": true}
	appendKeys   = map[string]bool{"env_file": true, "ports": true, "expose": true, "external_links": true, "dns": true,
		"dns_search": true, "tmpfs": true, "cap_add": true, "cap_drop": true, "devices": true, "security_opt": true,
		"group_add": true, "extra_hosts": true, "profiles": true, "secrets": true, "configs": true}
	mapOrListKeys = map[string]bool{"environment": true, "labels": true}
)

func mergeMaps(base, over map[string]any, parent string) map[string]any {
	if base == nil {
		base = map[string]any{}
	}
	for k, ov := range over {
		bv, has := base[k]
		if !has {
			base[k] = ov
			continue
		}
		base[k] = mergeValue(k, bv, ov)
	}
	return base
}

func mergeValue(key string, bv, ov any) any {
	if mapOrListKeys[key] {
		return mergeMaps(listToMap(bv), listToMap(ov), key)
	}
	switch o := ov.(type) {
	case map[string]any:
		if b, ok := bv.(map[string]any); ok {
			return mergeMaps(b, o, key)
		}
	case []any:
		b, ok := bv.([]any)
		if !ok || overrideKeys[key] {
			return ov
		}
		switch {
		case key == "volumes":
			return mergeVolumes(b, o)
		case appendKeys[key]:
			return appendUnique(b, o)
		}
	}
	return ov
}

// listToMap turns the KEY=value list form of environment and labels into
// the map form.
func listToMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case []any:
		out := map[string]any{}
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				continue
			}
			k, val, has := strings.Cut(s, "=")
			if has {
				out[k] = val
			} else {
				out[k] = nil
			}
		}
		return out
	}
	return map[string]any{}
}

func appendUnique(a, b []any) []any {
	out := append([]any{}, a...)
	for _, x := range b {
		dup := false
		for _, y := range out {
			if reflect.DeepEqual(x, y) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, x)
		}
	}
	return out
}

func volumeTarget(v any) string {
	switch x := v.(type) {
	case string:
		parts := strings.Split(x, ":")
		if len(parts) >= 2 {
			return parts[1]
		}
		return parts[0]
	case map[string]any:
		t, _ := x["target"].(string)
		return t
	}
	return ""
}

// mergeVolumes keeps the base volumes, replaced by target when over
// mounts the same place.
func mergeVolumes(base, over []any) []any {
	out := append([]any{}, base...)
	for _, o := range over {
		t := volumeTarget(o)
		replaced := false
		for i, b := range out {
			if t != "" && volumeTarget(b) == t {
				out[i] = o
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, o)
		}
	}
	return out
}

// ---- env_file, binds and config files ----

func (r *resolver) inlineFiles(model map[string]any, baseDir string, look func(string) (string, bool)) error {
	cfgs := asMap(model["configs"])
	for name, c := range cfgs {
		cm := asMap(c)
		if cm == nil {
			continue
		}
		if c, ok := cm["content"].(string); ok {
			if err := r.countConfig("configs."+name, len(c)); err != nil {
				return err
			}
		}
		file, ok := cm["file"].(string)
		if !ok {
			continue
		}
		content, err := r.readConfigFile(resolvePath(baseDir, file), "configs."+name+".file", file)
		if err != nil {
			return err
		}
		delete(cm, "file")
		cm["content"] = content
		r.note("configs.%s: %s inlined (%d bytes)", name, file, len(content))
	}
	svcs := asMap(model["services"])
	names := make([]string, 0, len(svcs))
	for n := range svcs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := asMap(svcs[name])
		if svc == nil {
			continue
		}
		if err := r.inlineEnvFile(name, svc, baseDir, look); err != nil {
			return err
		}
		if err := r.inlineBinds(model, name, svc, baseDir); err != nil {
			return err
		}
	}
	return nil
}

func (r *resolver) inlineEnvFile(name string, svc map[string]any, baseDir string, look func(string) (string, bool)) error {
	raw, ok := svc["env_file"]
	if !ok {
		return nil
	}
	delete(svc, "env_file")
	type entry struct {
		path     string
		required bool
	}
	var files []entry
	switch x := raw.(type) {
	case string:
		files = append(files, entry{x, true})
	case []any:
		for _, e := range x {
			switch y := e.(type) {
			case string:
				files = append(files, entry{y, true})
			case map[string]any:
				p, _ := y["path"].(string)
				req := true
				if b, ok := y["required"].(bool); ok {
					req = b
				}
				files = append(files, entry{p, req})
			}
		}
	default:
		return fmt.Errorf("services.%s.env_file: want a path or a list", name)
	}
	env := map[string]any{}
	count := 0
	for _, f := range files {
		p := resolvePath(baseDir, f.path)
		b, err := os.ReadFile(p) //nolint:gosec // the operator's own project file
		if err != nil {
			if !f.required && errors.Is(err, os.ErrNotExist) {
				r.note("services.%s.env_file %s does not exist (required: false); skipped", name, f.path)
				continue
			}
			return fmt.Errorf("services.%s.env_file %s: %w", name, f.path, err)
		}
		pairs, err := parseDotenv(b, look)
		if err != nil {
			return fmt.Errorf("services.%s.env_file %s: %w", name, f.path, err)
		}
		for _, p := range pairs {
			env[p.k] = p.v
		}
		count += len(pairs)
		r.note("services.%s.env_file %s inlined into environment (%d variables)", name, f.path, len(pairs))
	}
	// The service's own environment wins over the files.
	own := listToMap(svc["environment"])
	for k, v := range own {
		if v == nil {
			if s, ok := look(k); ok {
				v = s
			} else {
				r.note("services.%s.environment %s has no value and is not set in the shell; dropped", name, k)
				continue
			}
		}
		env[k] = v
	}
	if len(env) > 0 || count > 0 {
		svc["environment"] = env
	}
	return nil
}

// isRelSource reports a bind source written as a path relative to the
// compose file ("./x", "../x"); a bare word is a named volume.
func isRelSource(p string) bool {
	return p == "." || p == ".." || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../")
}

func (r *resolver) inlineBinds(model map[string]any, name string, svc map[string]any, baseDir string) error {
	vols, ok := svc["volumes"].([]any)
	if !ok {
		return nil
	}
	var keep []any
	for i, v := range vols {
		src, target, readOnly, isBind := splitBind(v)
		if !isBind || !isRelSource(src) {
			keep = append(keep, v)
			continue
		}
		p := resolvePath(baseDir, src)
		fi, err := os.Stat(p)
		switch {
		case err != nil:
			r.note("services.%s.volumes[%d]: %s does not exist locally; left for the server", name, i, src)
			keep = append(keep, v)
			continue
		case !fi.Mode().IsRegular():
			keep = append(keep, v) // a directory: the server turns it into a named volume
			continue
		}
		path := fmt.Sprintf("services.%s.volumes[%d]", name, i)
		cfgName, err := r.configFor(model, p, path, src)
		if err != nil {
			return err
		}
		if !readOnly {
			r.note("%s: %s is mounted read-only as a config", path, src)
		}
		list, _ := svc["configs"].([]any)
		svc["configs"] = append(list, map[string]any{"source": cfgName, "target": target})
		r.note("%s: file %s inlined as config %s -> %s", path, src, cfgName, target)
	}
	if len(keep) == 0 {
		delete(svc, "volumes")
	} else {
		svc["volumes"] = keep
	}
	return nil
}

// splitBind reads a bind entry of the volumes list.
func splitBind(v any) (src, target string, readOnly, ok bool) {
	switch x := v.(type) {
	case string:
		parts := strings.Split(x, ":")
		if len(parts) < 2 {
			return "", "", false, false
		}
		ro := false
		if len(parts) > 2 {
			for _, o := range strings.Split(parts[2], ",") {
				if o == "ro" {
					ro = true
				}
			}
		}
		return parts[0], parts[1], ro, true
	case map[string]any:
		if x["type"] != "bind" {
			return "", "", false, false
		}
		s, _ := x["source"].(string)
		t, _ := x["target"].(string)
		ro, _ := x["read_only"].(bool)
		return s, t, ro, s != "" && t != ""
	}
	return "", "", false, false
}

func (r *resolver) countConfig(what string, n int) error {
	if n > maxConfigFileBytes {
		return fmt.Errorf("%s is %d KiB; a config file is at most 256 KiB (larger or binary content belongs in a secret file)", what, n>>10)
	}
	r.cfgBytes += n
	if r.cfgBytes > maxConfigTotalBytes {
		return errors.New("the config files add up to more than 1 MiB per configuration")
	}
	return nil
}

func (r *resolver) readConfigFile(p, what, shown string) (string, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	if fi.Size() > maxConfigFileBytes {
		return "", fmt.Errorf("%s (%s) is %d KiB; a config file is at most 256 KiB (larger or binary content belongs in a secret file)", what, shown, fi.Size()>>10)
	}
	b, err := os.ReadFile(p) //nolint:gosec // the operator's own project file
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	if !utf8.Valid(b) {
		return "", fmt.Errorf("%s (%s) is not UTF-8 text; use a secret file for binary content", what, shown)
	}
	if err := r.countConfig(what, len(b)); err != nil {
		return "", err
	}
	return string(b), nil
}

var configNameRe = strings.NewReplacer(" ", "-")

// configFor returns the name of the top-level config holding the file p,
// creating it on first use. Names come from the basename, with a -2, -3
// suffix on a collision.
func (r *resolver) configFor(model map[string]any, p, what, shown string) (string, error) {
	abs, _ := filepath.Abs(p)
	if n, ok := r.cfgByPath[abs]; ok {
		return n, nil
	}
	content, err := r.readConfigFile(p, what, shown)
	if err != nil {
		return "", err
	}
	cfgs := asMap(model["configs"])
	if cfgs == nil {
		cfgs = map[string]any{}
		model["configs"] = cfgs
	}
	base := configBaseName(filepath.Base(p))
	name := base
	for n := 2; ; n++ {
		if _, taken := cfgs[name]; !taken && !r.cfgUsed[name] {
			break
		}
		suffix := fmt.Sprintf("-%d", n)
		trim := base
		if len(trim)+len(suffix) > 64 {
			trim = trim[:64-len(suffix)]
		}
		name = trim + suffix
	}
	r.cfgUsed[name] = true
	r.cfgByPath[abs] = name
	cfgs[name] = map[string]any{"content": content}
	return name, nil
}

// configBaseName maps a file name to a valid config name
// (^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$).
func configBaseName(s string) string {
	var b strings.Builder
	for _, c := range configNameRe.Replace(s) {
		if c < 128 && (isVarChar(byte(c)) || c == '.' || c == '-') {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.TrimLeft(b.String(), "._-")
	if out == "" {
		out = "config"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
