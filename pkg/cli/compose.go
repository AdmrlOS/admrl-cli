package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"sigs.k8s.io/yaml"
)

// Compose, both ways (contract: compose-roundtrip.md section 4 and 7). The
// CLI does not map compose itself: the dashboard, the CLI and the MCP all
// call the backend.
//
//	POST /v1/configurations:importCompose              translate (create path)
//	POST /v1/configurations/{id}:importCompose         check (dryRun=true) or save
//	GET  /v1/configurations/{id}:exportCompose         export a version
const (
	importComposePath = "/v1/configurations:importCompose"
	composeVerbImport = ":importCompose"
	composeVerbExport = ":exportCompose"
)

// composeIssue is one warning or error of the import, with the compose path
// it concerns ("services.web.ports[0]").
type composeIssue struct{ Path, Message string }

func (i composeIssue) String() string {
	if i.Path == "" {
		return i.Message
	}
	return i.Path + ": " + i.Message
}

// composeResult is the answer of POST /v1/configurations:importCompose.
type composeResult struct {
	Spec     map[string]any
	Name     string
	Warnings []composeIssue
	Errors   []composeIssue
}

// parseComposeResult reads {spec, warnings, errors}. An issue is a string or
// an object {path, message}.
func parseComposeResult(raw []byte) (*composeResult, error) {
	m, err := documents.DecodeJSON(api.Unwrap(raw))
	if err != nil {
		return nil, fmt.Errorf("decode the compose import answer: %w", err)
	}
	r := &composeResult{Name: str(m, "name"), Warnings: composeIssues(m["warnings"]), Errors: composeIssues(m["errors"])}
	r.Spec, _ = m["spec"].(map[string]any)
	return r, nil
}

func composeIssues(v any) []composeIssue {
	list, _ := v.([]any)
	var out []composeIssue
	for _, it := range list {
		switch x := it.(type) {
		case string:
			out = append(out, composeIssue{Message: x})
		case map[string]any:
			out = append(out, composeIssue{
				Path:    firstStr(x, "path", "composePath", "compose_path", "field"),
				Message: firstStr(x, "message", "msg", "error", "reason"),
			})
		}
	}
	return out
}

func notFoundCompose() error {
	return errors.New("this server cannot import docker-compose files yet (POST " + importComposePath + " answered 404); write the configuration spec and use `admrl apply -f`")
}

// importCompose sends the compose file to the backend (translation only).
func importCompose(ctx context.Context, c *api.Client, src []byte, profiles []string) (*composeResult, error) {
	body, err := json.Marshal(composeBody{Compose: string(src), Profiles: profiles})
	if err != nil {
		return nil, err
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: importComposePath, Body: body})
	if err != nil {
		if api.IsStatus(err, http.StatusNotFound) {
			return nil, notFoundCompose()
		}
		return nil, docAPIError(err, "import compose file")
	}
	return parseComposeResult(resp.Body)
}

// composeBody is the JSON envelope of both import calls.
type composeBody struct {
	Compose      string   `json:"compose"`
	Profiles     []string `json:"profiles,omitempty"`
	ChangeReason string   `json:"changeReason,omitempty"`
}

// serviceNames lists the service names of a v2 spec, sorted.
func serviceNames(spec map[string]any) []string {
	svcs, _ := spec["services"].(map[string]any)
	names := make([]string, 0, len(svcs))
	for n := range svcs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ---- local reading of the file ----

// composeMeta is what apply reads from the file itself: its name and the
// provenance block an export writes (x-admrl.configuration).
type composeMeta struct {
	name       string
	cfgID      string
	cfgName    string
	cfgVersion int
}

func readComposeMeta(src []byte) (composeMeta, error) {
	var m map[string]any
	if err := yaml.Unmarshal(src, &m); err != nil {
		return composeMeta{}, fmt.Errorf("not valid YAML: %w", err)
	}
	meta := composeMeta{}
	meta.name, _ = m["name"].(string)
	xa, _ := m["x-admrl"].(map[string]any)
	cfg, _ := xa["configuration"].(map[string]any)
	meta.cfgID, _ = cfg["id"].(string)
	meta.cfgName, _ = cfg["name"].(string)
	if v, ok := cfg["version"].(float64); ok && v >= 1 && v == float64(int(v)) {
		meta.cfgVersion = int(v)
	}
	return meta, nil
}

// composeOpts are the flags of `apply --compose`.
type composeOpts struct {
	file, name, configuration, base, reason string
	profiles                                []string
	resolve, dry, yes                       bool
}

// parseBase reads --base: "", "latest" or a positive version.
func parseBase(s string) (n int, latest bool, err error) {
	switch s = strings.TrimSpace(s); {
	case s == "":
		return 0, false, nil
	case strings.EqualFold(s, "latest"):
		return 0, true, nil
	}
	n, err = strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, false, usageErr("--base wants a version number or \"latest\", not %q", s)
	}
	return n, false, nil
}

// applyCompose implements `admrl apply --compose -f <file>`.
//
// With a name that does not exist the configuration is created. With an
// existing one (--configuration, a --name that exists, the id in the file's
// x-admrl.configuration) the file is checked against its base version
// first (dry run: warnings, carried-over fields, diff), and saved as a new
// version only after a yes (or --yes). Exit 3 on a conflict.
func (e *Env) applyCompose(ctx context.Context, df *docFlags, o *composeOpts) error {
	o.name, o.configuration = strings.TrimSpace(o.name), strings.TrimSpace(o.configuration)
	if o.configuration != "" && o.name != "" {
		return usageErr("--configuration (update this configuration) and --name (create or update the one with this name) cannot be combined")
	}
	baseN, baseLatest, err := parseBase(o.base)
	if err != nil {
		return err
	}
	for _, p := range o.profiles {
		if strings.TrimSpace(p) == "" {
			return usageErr("--profiles wants profile names, e.g. --profiles debug,tools")
		}
	}
	src, err := e.readFile(o.file)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(src))) == 0 {
		return fmt.Errorf("%s is empty", o.file)
	}
	if o.resolve {
		dir := "."
		if o.file != "-" {
			dir = filepath.Dir(o.file)
		}
		out, notes, err := resolveCompose(src, dir, os.LookupEnv)
		for _, n := range notes {
			fmt.Fprintln(e.stderr, "note:", n)
		}
		if err != nil {
			return fmt.Errorf("%s: --resolve: %w", o.file, err)
		}
		src = out
	}
	if len(src) > maxComposeUploadSize {
		return fmt.Errorf("%s is %d KiB; the server accepts a compose file of at most 1 MiB", o.file, len(src)>>10)
	}
	meta, err := readComposeMeta(src)
	if err != nil {
		return fmt.Errorf("%s: %w", o.file, err)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}

	// Which configuration?
	var id, name string
	exists := false
	switch {
	case o.configuration != "":
		id, err = resolve(ctx, c, "configurations", o.configuration)
		var nf *notFoundError
		if errors.As(err, &nf) {
			return fmt.Errorf("no configuration named %q; to create it run: admrl apply --compose -f %s --name %s", o.configuration, shq(o.file), shq(o.configuration))
		}
		if err != nil {
			return err
		}
		exists = true
	case o.name == "" && uuidRe.MatchString(meta.cfgID):
		// An exported file knows which configuration it came from.
		id, exists = strings.ToLower(meta.cfgID), true
	default:
		name = firstNonEmpty(o.name, meta.name, meta.cfgName)
		if name == "" {
			return usageErr("--compose needs a configuration: --name <name> to create or update one, --configuration <id|name> to update one, or a top-level name: in the file")
		}
		id, err = resolve(ctx, c, "configurations", name)
		var nf *notFoundError
		switch {
		case errors.As(err, &nf):
		case err != nil:
			return err
		default:
			exists = true
		}
	}
	if !exists {
		return e.createFromCompose(ctx, c, name, src, o)
	}
	return e.updateFromCompose(ctx, c, id, src, meta, o, baseN, baseLatest)
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x = strings.TrimSpace(x); x != "" {
			return x
		}
	}
	return ""
}

func (e *Env) printIssues(warnings, errs []composeIssue) {
	es := ui.For(e.stderr, e.color)
	for _, w := range warnings {
		fmt.Fprintln(e.stderr, es.Yellow("warning:"), w)
	}
	for _, x := range errs {
		fmt.Fprintln(e.stderr, es.Red("error:"), x)
	}
}

// resolveHint says that --resolve reads what the server cannot, when the
// errors name one of those keys.
func (e *Env) resolveHint(errs []composeIssue, resolved bool) {
	if resolved {
		return
	}
	for _, x := range errs {
		s := strings.ToLower(x.Path + " " + x.Message)
		if strings.Contains(s, "env_file") || strings.Contains(s, "extends") || strings.Contains(s, "include") || strings.Contains(s, "--resolve") {
			fmt.Fprintln(e.stderr, "hint: env_file, extends, include and .env files are read from disk only with --resolve")
			return
		}
	}
}

func (e *Env) createFromCompose(ctx context.Context, c *api.Client, name string, src []byte, o *composeOpts) error {
	res, err := importCompose(ctx, c, src, o.profiles)
	if err != nil {
		return err
	}
	e.printIssues(res.Warnings, res.Errors)
	if len(res.Errors) > 0 {
		e.resolveHint(res.Errors, o.resolve)
		return fmt.Errorf("%s cannot be imported: %d error(s); nothing was changed", o.file, len(res.Errors))
	}
	if res.Spec == nil {
		return errors.New("the server returned no spec for the compose file")
	}
	return e.createComposeConfig(ctx, c, name, res.Spec, o.dry)
}

func (e *Env) createComposeConfig(ctx context.Context, c *api.Client, name string, spec map[string]any, dry bool) error {
	svcs := strings.Join(serviceNames(spec), ", ")
	if dry {
		fmt.Fprintf(e.stdout, "configuration/%s would be created (services: %s)\n", name, orDash(svcs))
		return nil
	}
	body, err := json.Marshal(map[string]any{"name": name, "spec": spec})
	if err != nil {
		return err
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: "/v1/configurations", Body: body})
	if err != nil {
		return docAPIError(err, "create configuration "+name)
	}
	id := ""
	if m, err := documents.DecodeJSON(api.Unwrap(resp.Body)); err == nil {
		id = firstStr(m, "id", "configuration.id", "metadata.id")
	}
	msg := fmt.Sprintf("configuration/%s %s (services: %s", name, e.style().Green("created"), orDash(svcs))
	if id != "" {
		msg += "; id " + id
	}
	fmt.Fprintln(e.stdout, msg+")")
	return nil
}

// ---- update ----

// composeUpdate is the answer of POST /v1/configurations/{id}:importCompose.
type composeUpdate struct {
	Warnings, Errors, CarriedOver []composeIssue // carried: Path, Message = "version N"
	Diff                          []documents.Change
	BaseVersion, CurrentVersion   int
	Unchanged                     bool
	Version                       int // the new version after a save, else 0
}

func parseComposeUpdate(raw []byte) (*composeUpdate, error) {
	m, err := documents.DecodeJSON(api.Unwrap(raw))
	if err != nil {
		return nil, fmt.Errorf("decode the compose update answer: %w", err)
	}
	u := &composeUpdate{Warnings: composeIssues(m["warnings"]), Errors: composeIssues(m["errors"])}
	if list, _ := m["carriedOver"].([]any); len(list) > 0 {
		for _, it := range list {
			if x, ok := it.(map[string]any); ok {
				u.CarriedOver = append(u.CarriedOver, composeIssue{Path: str(x, "path"), Message: str(x, "from")})
			}
		}
	}
	b, _ := json.Marshal(map[string]any{"diff": m["diff"]})
	if r, err := documents.ParseRender(b); err == nil {
		u.Diff = r.Diff
	}
	u.BaseVersion = atoi(str(m, "baseVersion"))
	u.CurrentVersion = atoi(str(m, "currentVersion"))
	u.Unchanged = str(m, "unchanged") == "true"
	u.Version = atoi(str(m, "version")) // absent or null: 0
	return u, nil
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func (e *Env) postComposeUpdate(ctx context.Context, c *api.Client, id string, src []byte, o *composeOpts, base int, dry bool) (*composeUpdate, error) {
	q := url.Values{"baseVersion": {strconv.Itoa(base)}, "dryRun": {strconv.FormatBool(dry)}}
	b := composeBody{Compose: string(src), Profiles: o.profiles}
	if !dry {
		b.ChangeReason = o.reason
	}
	body, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: "/v1/configurations/" + url.PathEscape(id) + composeVerbImport, Query: q, Body: body})
	if err != nil {
		return nil, err
	}
	return parseComposeUpdate(resp.Body)
}

// latestVersionOf reads status.latestVersion of a Configuration document.
func latestVersionOf(doc *documents.Document) int {
	return atoi(str(doc.Object, "status.latestVersion"))
}

func (e *Env) updateFromCompose(ctx context.Context, c *api.Client, id string, src []byte, meta composeMeta, o *composeOpts, baseN int, baseLatest bool) error {
	doc, _, err := fetchDoc(ctx, c, "configurations", id)
	if err != nil {
		return err
	}
	name := doc.Meta().Name
	if name == "" {
		name = id
	}
	ref := "configuration/" + name
	latest := latestVersionOf(doc)

	var base int
	switch {
	case baseN > 0:
		base = baseN
	case baseLatest:
		base = latest
	case meta.cfgVersion > 0 && strings.EqualFold(meta.cfgID, id):
		base = meta.cfgVersion
		fmt.Fprintf(e.stderr, "note: comparing with version %d, the version this file was exported from\n", base)
	default:
		base = latest
		if meta.cfgID != "" && !strings.EqualFold(meta.cfgID, id) {
			fmt.Fprintf(e.stderr, "note: the file was exported from another configuration (%s); comparing with the current version %d of %s\n", meta.cfgID, latest, name)
		} else {
			fmt.Fprintf(e.stderr, "note: the file does not say which version it is based on; comparing with the current version %d\n", latest)
		}
	}
	if base < 1 {
		return fmt.Errorf("cannot tell the current version of %s; pass --base <version>", ref)
	}
	if o.file == "-" && !o.dry && !o.yes {
		return usageErr("the file is read from stdin, so there is nothing to answer the prompt: add --yes to save, or --dry-run to only check")
	}

	res, err := e.postComposeUpdate(ctx, c, id, src, o, base, true)
	if err != nil {
		return e.composeUpdateError(err, ref, name, o)
	}
	e.printIssues(res.Warnings, res.Errors)
	if len(res.Errors) > 0 {
		e.resolveHint(res.Errors, o.resolve)
		return fmt.Errorf("%s cannot be imported: %d error(s); nothing was changed", o.file, len(res.Errors))
	}
	pal := e.palette()
	w := e.stdout
	if res.Unchanged {
		fmt.Fprintf(w, "%s already matches the file (version %d); nothing to save\n", ref, orInt(res.BaseVersion, base))
		return nil
	}
	if refs := saveRefusals(res.Warnings); len(refs) > 0 {
		// The backend already knows the save would be refused: say so and
		// stop before the prompt (or the save under --yes).
		return refusedSaveError(ref, refs, o.dry)
	}
	fmt.Fprintln(w, pal.Bold(fmt.Sprintf("%s: the file against version %d", ref, orInt(res.BaseVersion, base))))
	if len(res.CarriedOver) > 0 {
		fmt.Fprintln(w, "Kept from the base version (the file has no x-admrl, so Admiral-only settings stay):")
		for _, x := range res.CarriedOver {
			fmt.Fprintf(w, "  %s  (from %s)\n", x.Path, x.Message)
		}
	}
	documents.PrintChanges(w, res.Diff, "  ", pal)
	next := orInt(res.CurrentVersion, base) + 1
	if o.dry {
		fmt.Fprintf(w, "Dry run: nothing was saved. Applying would create version %d.\n", next)
		return nil
	}
	for _, f := range followingFleets(doc) {
		fmt.Fprintf(w, "Fleet %s follows the latest version and would get it at once.\n", f)
	}
	if !o.yes && !confirm(e, fmt.Sprintf("Save as version %d of %s? [y/N] ", next, ref)) {
		fmt.Fprintln(e.stderr, "Not saved.")
		return nil
	}
	saved, err := e.postComposeUpdate(ctx, c, id, src, o, base, false)
	if err != nil {
		return e.composeUpdateError(err, ref, name, o)
	}
	switch {
	case len(saved.Errors) > 0:
		e.printIssues(nil, saved.Errors)
		return fmt.Errorf("%s cannot be imported: %d error(s); nothing was changed", o.file, len(saved.Errors))
	case saved.Version > 0:
		fmt.Fprintf(w, "%s %s to version %d (based on version %d)\n", ref, e.style().Green("updated"), saved.Version, base)
	case saved.Unchanged:
		fmt.Fprintf(w, "%s already matches the file; nothing was saved\n", ref)
	default:
		fmt.Fprintf(w, "%s %s\n", ref, e.style().Green("updated"))
	}
	return nil
}

// saveRefusal is one dry-run warning that the backend would refuse the save
// (host access or an agent feature): the fleet that refuses, the code and
// the compose path of the use.
type saveRefusal struct {
	fleet, code string
	issue       composeIssue
}

// refusalRe matches the marker the backend puts in a dry-run warning of a
// save it would refuse: "... saving is refused (host_access_not_allowed); ...".
var refusalRe = regexp.MustCompile(`saving is refused \(([a-z_]+)\)`)

// saveRefusals lists the warnings that say a save is refused.
func saveRefusals(warnings []composeIssue) []saveRefusal {
	var out []saveRefusal
	for _, w := range warnings {
		m := refusalRe.FindStringSubmatch(w.Message)
		if m == nil {
			continue
		}
		r := saveRefusal{code: m[1], issue: w}
		if i := strings.Index(w.Message, " does not allow "); i > 0 {
			r.fleet = w.Message[:i]
		}
		out = append(out, r)
	}
	return out
}

// refusedSaveError is exit 3: the backend refuses the save, nothing was
// saved and nothing is asked. The dry run says it in its own words.
func refusedSaveError(ref string, refs []saveRefusal, dry bool) error {
	var fleets, codes []string
	seenF, seenC := map[string]bool{}, map[string]bool{}
	for _, r := range refs {
		if r.fleet != "" && !seenF[r.fleet] {
			seenF[r.fleet] = true
			fleets = append(fleets, r.fleet)
		}
		if !seenC[r.code] {
			seenC[r.code] = true
			codes = append(codes, r.code)
		}
	}
	by := "a fleet"
	if len(fleets) > 0 {
		by = strings.Join(fleets, ", ")
	}
	var b strings.Builder
	if dry {
		b.WriteString("dry run: ")
	}
	fmt.Fprintf(&b, "saving %s would be refused (%s) by %s; nothing was saved.", ref, strings.Join(codes, ", "), by)
	for _, r := range refs {
		b.WriteString("\n  " + r.issue.String())
	}
	return &exitErr{code: exitConflict, err: errors.New(b.String())}
}

func orInt(n, def int) int {
	if n > 0 {
		return n
	}
	return def
}

// followingFleets lists "name (n devices)" for the fleets that follow the
// latest version of the configuration document.
func followingFleets(doc *documents.Document) []string {
	st, _ := doc.Object["status"].(map[string]any)
	list, _ := st["fleetUsage"].([]any)
	var out []string
	for _, it := range list {
		f, ok := it.(map[string]any)
		if !ok || str(f, "followsLatest") != "true" {
			continue
		}
		out = append(out, fmt.Sprintf("%s (%s devices)", str(f, "name"), orDash(str(f, "devices"))))
	}
	return out
}

// composeUpdateError turns a failed check or save into the CLI's errors:
// exit 3 with who changed the configuration for a stale base, exit 3 for a
// fleet that refuses the new version, the generic message otherwise.
func (e *Env) composeUpdateError(err error, ref, name string, o *composeOpts) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	if ae.Status != http.StatusConflict {
		return docAPIError(err, "update "+ref+" from compose")
	}
	if ae.Code == "base_version_conflict" {
		return e.baseConflict(ae, ref, name, o)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "update %s from compose: %s\nNothing was changed.", ref, ae.Message)
	if uses, _ := ae.Data["uses"].([]any); len(uses) > 0 {
		for _, it := range uses {
			if u, ok := it.(map[string]any); ok {
				line := "service " + str(u, "service") + ": " + str(u, "kind")
				if d := str(u, "detail"); d != "" {
					line += " " + d
				}
				b.WriteString("\n  " + line)
			}
		}
	}
	if h := str(ae.Data, "hint"); h != "" {
		b.WriteString("\n" + h)
	}
	return &exitErr{code: exitConflict, err: errors.New(b.String())}
}

func (e *Env) baseConflict(ae *api.Error, ref, name string, o *composeOpts) error {
	d := ae.Data
	cur, base := str(d, "currentVersion"), str(d, "baseVersion")
	var b strings.Builder
	fmt.Fprintf(&b, "conflict: %s is at version %s but the file is based on version %s", ref, orDash(cur), orDash(base))
	if who, at := str(d, "updatedBy"), str(d, "updatedAt"); who != "" || at != "" {
		b.WriteString("; version " + orDash(cur) + " was saved")
		if who != "" {
			b.WriteString(" by " + who)
		}
		if at != "" {
			b.WriteString(" at " + at)
		}
	}
	b.WriteString(".\nNothing was changed. Either:\n")
	rerun := "admrl apply --compose -f " + shq(o.file) + " --configuration " + shq(name)
	if o.resolve {
		rerun += " --resolve"
	}
	if len(o.profiles) > 0 {
		rerun += " --profiles " + strings.Join(o.profiles, ",")
	}
	fmt.Fprintf(&b, "  overwrite version %s with this file (the dry run shows what would change):\n    %s --base latest\n", orDash(cur), rerun)
	fmt.Fprintf(&b, "  or start from version %s and redo your edits:\n    admrl get configuration %s -o compose > current.yml", orDash(cur), shq(name))
	return &exitErr{code: exitConflict, err: errors.New(b.String())}
}

// ---- export ----

// exportCompose prints a configuration version as a compose file; the
// warnings (credential-looking values) go to stderr.
func (e *Env) exportCompose(ctx context.Context, c *api.Client, id string, version int) error {
	q := url.Values{}
	if version > 0 {
		q.Set("version", strconv.Itoa(version))
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/configurations/" + url.PathEscape(id) + composeVerbExport, Query: q})
	if err != nil {
		var ae *api.Error
		if errors.As(err, &ae) && ae.Status == http.StatusConflict && ae.Code == "compose_export_unsupported" {
			var b strings.Builder
			fmt.Fprintf(&b, "export configuration %s as compose: %s", id, ae.Message)
			for _, x := range composeIssues(ae.Data["issues"]) {
				b.WriteString("\n  " + x.String())
			}
			return &exitErr{code: exitError, err: errors.New(b.String())}
		}
		what := "export configuration " + id + " as compose"
		if version > 0 {
			what += " (version " + strconv.Itoa(version) + ")"
		}
		return docAPIError(err, what)
	}
	text := string(resp.Body)
	var warnings []composeIssue
	if m, err := documents.DecodeJSON(api.Unwrap(resp.Body)); err == nil {
		if s, ok := m["compose"].(string); ok {
			text, warnings = s, composeIssues(m["warnings"])
		}
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if _, err := io.WriteString(e.stdout, text); err != nil {
		return err
	}
	e.printIssues(warnings, nil)
	return nil
}
