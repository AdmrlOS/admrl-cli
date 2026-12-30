package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/pflag"
)

// Exit codes for the document commands.
const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitConflict = 3
)

// exitErr carries an explicit exit code.
type exitErr struct {
	code int
	err  error
}

func (e *exitErr) Error() string { return e.err.Error() }
func (e *exitErr) Unwrap() error { return e.err }

func usageErr(format string, a ...any) error {
	return &exitErr{code: exitUsage, err: fmt.Errorf(format, a...)}
}

// errSilent ends a command with a code and no further message.
type errSilent struct{ code int }

func (e errSilent) Error() string { return "" }

// exitCode maps a command error to the process exit code.
func exitCode(err error) int {
	var s errSilent
	if errors.As(err, &s) {
		return s.code
	}
	var x *exitErr
	if errors.As(err, &x) {
		return x.code
	}
	if _, ok := api.AsHeld(err); ok {
		return exitHeld // a held answer no command handled is still not done
	}
	if _, ok := api.AsPushRefused(err); ok || deviceRefused(err) != "" {
		return exitRefused
	}
	if api.IsStatus(err, http.StatusConflict) {
		return exitConflict
	}
	return exitError
}

// docAPIError turns transport/API errors into actionable messages. Unlike
// signedOut it never clears the login on 401: a route that does not accept
// the CLI token must not sign the user out of ssh.
func docAPIError(err error, what string) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	switch {
	case errorCode(ae) == "control_sealed_required":
		return &exitErr{code: exitConflict, err: fmt.Errorf("%s: %s (control_sealed_required): %s", what, ae.Message, sealRefusals["control_sealed_required"])}
	case ae.Status == http.StatusUnauthorized:
		return fmt.Errorf("%s: the server did not accept your login (401); check `admrl whoami` or run `admrl login`", what)
	case ae.Status == http.StatusForbidden:
		return fmt.Errorf("%s: permission denied: %w", what, ae)
	case ae.Status == http.StatusNotFound:
		return fmt.Errorf("%s: not found: %w", what, ae)
	case ae.Status >= 500 && ae.Code == "":
		return fmt.Errorf("%s: the server had a problem, try again shortly (%w)", what, ae)
	case ae.Code == "device_offline":
		return fmt.Errorf("%s: the device is offline: %w", what, ae)
	case ae.Code == "device_timeout":
		return fmt.Errorf("%s: the device did not answer in time: %w", what, ae)
	case ae.Code == "device_busy":
		return fmt.Errorf("%s: the device is busy with another command, try again: %w", what, ae)
	case ae.Code == "device_error":
		return fmt.Errorf("%s: the device reported an error: %w", what, ae)
	}
	return fmt.Errorf("%s: %w", what, ae)
}

// ---- flags ----

type docFlags struct {
	api, org, output string
	noLogin          bool
	version          int // get configuration -o compose --version
}

// Which connection flags a command takes.
const (
	flagAPI = 1 << iota
	flagOrg
	flagNoLogin
	flagsDoc = flagAPI | flagOrg | flagNoLogin
)

// bind registers the connection flags a command uses; commands that ignore
// one do not get it.
func (df *docFlags) bind(fs *pflag.FlagSet, which int) {
	if which&flagAPI != 0 {
		fs.StringVar(&df.api, "api", "", "API `URL` (default $ADMRL_API, the saved login, then "+api.DefaultBaseURL+")")
	}
	if which&flagOrg != 0 {
		fs.StringVar(&df.org, "org", "", "organisation `id` (default $ADMRL_ORG or `admrl use-org`)")
	}
	if which&flagNoLogin != 0 {
		fs.BoolVar(&df.noLogin, "no-login", false, "fail instead of starting a sign-in when signed out (or ADMRL_NO_AUTO_LOGIN=1)")
	}
}

// stringList is a repeatable flag that keeps every occurrence verbatim (no
// comma splitting, and several flags can share one list).
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
func (s *stringList) Type() string       { return "stringArray" }

// ---- client, org, resolution ----

func (e *Env) docClient(df *docFlags) (*api.Client, error) {
	e.noLogin = df.noLogin
	ctx := e.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	c, err := e.authClient(ctx, df.api)
	if err != nil {
		return nil, err
	}
	if c.OrgID, err = e.currentOrg(df); err != nil {
		return nil, err
	}
	return c, nil
}

// currentOrg is the organisation of a command: --org, $ADMRL_ORG, then the
// one saved with the login (`admrl use-org`).
func (e *Env) currentOrg(df *docFlags) (string, error) {
	org := df.org
	if org == "" {
		org = os.Getenv("ADMRL_ORG")
	}
	if org == "" && e.store != nil {
		if saved, err := e.store.Load(); err == nil {
			org = saved.Org
		}
	}
	if org == "" {
		return "", usageErr("no organisation selected: pass --org <id>, set ADMRL_ORG, or run `admrl use-org <id>`")
	}
	return org, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// resolve maps a name or id to an id through GET /v1/<plural>?name=.
// `search` is sent as well so a backend that only knows the substring
// search still narrows the list; the exact-name match happens here.
func resolve(ctx context.Context, c *api.Client, plural, arg string) (string, error) {
	if plural == "organisations" {
		return resolveOrg(c, arg)
	}
	if uuidRe.MatchString(arg) {
		return strings.ToLower(arg), nil
	}
	q := url.Values{"name": {arg}, "search": {arg}, "limit": {"100"}}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/" + plural, Query: q})
	if err != nil {
		return "", docAPIError(err, "look up "+singular(plural)+" "+strconv.Quote(arg))
	}
	items, _, err := listItems(resp.Body)
	if err != nil {
		return "", err
	}
	var ids []string
	for _, it := range items {
		if str(it, "name") == arg || str(it, "metadata.name") == arg {
			id := str(it, "id")
			if id == "" {
				id = str(it, "metadata.id")
			}
			ids = append(ids, id)
		}
	}
	switch len(ids) {
	case 0:
		return "", &notFoundError{kind: singular(plural), name: arg}
	case 1:
		return ids[0], nil
	}
	return "", usageErr("%d %ss are named %q (%s): use the id", len(ids), singular(plural), arg, strings.Join(ids, ", "))
}

// resolveOrg maps the Organisation document address to an id. There is one
// Organisation document per context: no argument, or the current id.
func resolveOrg(c *api.Client, arg string) (string, error) {
	if arg == "" || strings.EqualFold(arg, c.OrgID) {
		return c.OrgID, nil
	}
	return "", usageErr("organisation documents are only available for the current organisation (%s); pass --org <id> or run `admrl use-org <id>`", c.OrgID)
}

// notFoundError is resolve finding no object of that name (as opposed to
// failing to ask).
type notFoundError struct{ kind, name string }

func (n *notFoundError) Error() string { return fmt.Sprintf("no %s named %q", n.kind, n.name) }

func singular(plural string) string { return strings.TrimSuffix(plural, "s") }

// listItems returns the items of a list answer and the total page count
// (0 when the answer has no pagination).
func listItems(raw []byte) ([]map[string]any, int, error) {
	pages := 0
	if top, err := documents.DecodeJSON(raw); err == nil {
		if p, ok := top["pagination"].(map[string]any); ok {
			pages, _ = strconv.Atoi(documents.Compact(p["totalPages"]))
		}
	}
	v, err := documents.DecodeAny(api.Unwrap(raw))
	if err != nil {
		return nil, 0, fmt.Errorf("decode list: %w", err)
	}
	var list []any
	switch x := v.(type) {
	case []any:
		list = x
	case map[string]any:
		for _, k := range []string{"items", "devices", "fleets", "configurations", "hosts"} {
			if l, ok := x[k].([]any); ok {
				list = l
				break
			}
		}
	case nil:
	default:
		return nil, 0, errors.New("decode list: unexpected shape")
	}
	out := make([]map[string]any, 0, len(list))
	for _, it := range list {
		if m, ok := it.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, pages, nil
}

// str reads a dotted path as a string ("" when absent).
func str(m map[string]any, path string) string {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	if cur == nil {
		return ""
	}
	return documents.Compact(cur)
}

func docPath(plural, id string) string {
	return "/v1/" + plural + "/" + url.PathEscape(id) + "/document"
}

// ---- output ----

func (e *Env) palette() documents.Palette {
	return documents.Palette{On: ui.Enabled(e.stdout, e.color)}
}

// printValue writes v as yaml (default) or json.
func (e *Env) printValue(v any, format string) error {
	switch format {
	case "", "yaml", "yml":
		b, err := documents.ToYAML(v)
		if err != nil {
			return err
		}
		_, err = e.stdout.Write(b)
		return err
	case "json":
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(e.stdout, "%s\n", b)
		return err
	}
	return usageErr("unknown output format %q (want yaml or json)", format)
}

// ---- get ----

// get lists plural, or prints one document when pos names it. The
// Organisation document is a singleton: no name needed.
func (e *Env) get(ctx context.Context, df *docFlags, selectors []string, plural string, pos []string) error {
	if plural == "organisations" && len(pos) == 0 {
		pos = []string{""}
	}
	compose := df.output == "compose"
	switch {
	case compose && (plural != "configurations" || len(pos) != 1):
		return usageErr("-o compose is for one configuration: admrl get configuration <id|name> -o compose")
	case df.version != 0 && !compose:
		return usageErr("--version only applies with -o compose")
	case df.version < 0:
		return usageErr("--version wants a positive version number")
	}
	if t := e.localFor(argOr(pos)); plural == "devices" && len(pos) == 1 && t != nil && df.output != "wide" {
		return e.localView(ctx, t, df.output, true)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	if compose {
		id, err := resolve(ctx, c, plural, pos[0])
		if err != nil {
			return err
		}
		return e.exportCompose(ctx, c, id, df.version)
	}
	if len(pos) == 1 {
		if df.output == "wide" {
			return usageErr("-o wide is for lists")
		}
		id, err := resolve(ctx, c, plural, pos[0])
		if err != nil {
			return err
		}
		doc, _, err := fetchDoc(ctx, c, plural, id)
		if err != nil {
			return err
		}
		return e.printValue(doc.Object, df.output)
	}
	return e.list(ctx, c, plural, selectors, df.output)
}

func fetchDoc(ctx context.Context, c *api.Client, plural, id string) (*documents.Document, http.Header, error) {
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: docPath(plural, id)})
	if err != nil {
		return nil, nil, docAPIError(err, "get "+singular(plural)+" "+id)
	}
	doc, err := documents.FromJSON(api.Unwrap(resp.Body))
	if err != nil {
		return nil, nil, fmt.Errorf("decode %s document: %w", singular(plural), err)
	}
	return doc, resp.Header, nil
}

func parseSelectors(sel []string) (map[string]string, error) {
	out := map[string]string{}
	for _, s := range sel {
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok || k == "" {
				return nil, usageErr("-l %q: want key=value", part)
			}
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out, nil
}

// itemLabels returns an item's labels and whether it carried any label data.
func itemLabels(it map[string]any) (map[string]string, bool) {
	out := map[string]string{}
	var src any
	found := false
	for _, p := range []string{"labels", "tags"} {
		if v, ok := it[p]; ok {
			src, found = v, true
			break
		}
	}
	if !found {
		if md, ok := it["metadata"].(map[string]any); ok {
			src, found = md["labels"], md["labels"] != nil
		}
	}
	switch x := src.(type) {
	case map[string]any:
		for k, v := range x {
			out[k] = documents.Compact(v)
		}
	case []any:
		for _, t := range x {
			switch tv := t.(type) {
			case map[string]any:
				out[str(tv, "key")] = str(tv, "value")
			case string:
				k, v, _ := strings.Cut(tv, "=")
				out[k] = v
			}
		}
	}
	return out, found
}

func (e *Env) list(ctx context.Context, c *api.Client, plural string, selectors []string, output string) error {
	sel, err := parseSelectors(selectors)
	if err != nil {
		return err
	}
	switch output {
	case "", "wide", "yaml", "yml", "json":
	default:
		return usageErr("unknown output format %q (want wide, yaml or json)", output)
	}
	const limit = 100
	var items []map[string]any
	for page := 1; page <= 100; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(limit)}}
		if len(selectors) > 0 {
			q.Set("labelSelector", strings.Join(selectors, ","))
		}
		resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/" + plural, Query: q})
		if err != nil {
			return docAPIError(err, "list "+plural)
		}
		batch, pages, err := listItems(resp.Body)
		if err != nil {
			return err
		}
		items = append(items, batch...)
		if pages == 0 || page >= pages || len(batch) == 0 {
			break
		}
	}
	if len(sel) > 0 {
		kept := items[:0]
		unlabelled := 0
		for _, it := range items {
			labels, has := itemLabels(it)
			if !has {
				unlabelled++
				kept = append(kept, it) // the server applied labelSelector
				continue
			}
			match := true
			for k, v := range sel {
				if labels[k] != v {
					match = false
					break
				}
			}
			if match {
				kept = append(kept, it)
			}
		}
		items = kept
		if unlabelled > 0 {
			fmt.Fprintf(e.stderr, e.name()+": %d %s came back without labels; relying on the server's labelSelector for them\n", unlabelled, plural)
		}
	}
	if output == "yaml" || output == "yml" || output == "json" {
		anyItems := make([]any, len(items))
		for i, it := range items {
			anyItems[i] = it
		}
		return e.printValue(map[string]any{"apiVersion": documents.APIVersion, "kind": "List", "items": anyItems}, output)
	}
	if len(items) == 0 {
		fmt.Fprintf(e.stderr, "No %s found.\n", plural)
		return nil
	}
	wide := output == "wide"
	var rows [][]string
	statusCol := -1
	switch plural {
	case "devices":
		hdr := []string{"NAME", "ID", "STATUS", "FLEET"}
		if wide {
			hdr = append(hdr, "IP", "HARDWARE", "OVERRIDE", "COMPLIANCE")
		}
		rows = append(rows, hdr)
		statusCol = 2
		for _, it := range items {
			row := []string{str(it, "name"), str(it, "id"), str(it, "status"), str(it, "fleet.name")}
			if wide {
				row = append(row, str(it, "ipAddress"), str(it, "hardwareType"), str(it, "has_override"), str(it, "compliance"))
			}
			rows = append(rows, dashed(row))
		}
	case "fleets":
		hdr := []string{"NAME", "ID", "DEVICES", "ONLINE", "CONFIGURATION"}
		if wide {
			hdr = append(hdr, "COMPLIANCE", "LOCATION")
		}
		rows = append(rows, hdr)
		for _, it := range items {
			cfg := str(it, "configuration_id")
			if cfg != "" && str(it, "config_version") != "" {
				cfg += "@v" + str(it, "config_version")
			}
			row := []string{str(it, "name"), str(it, "id"), str(it, "devices"), str(it, "online"), cfg}
			if wide {
				row = append(row, str(it, "compliance"), str(it, "location"))
			}
			rows = append(rows, dashed(row))
		}
	case "configurations":
		hdr := []string{"NAME", "ID", "LATEST", "STATUS"}
		if wide {
			hdr = append(hdr, "UPDATED", "DESCRIPTION")
		}
		rows = append(rows, hdr)
		statusCol = 3
		for _, it := range items {
			row := []string{str(it, "name"), str(it, "id"), str(it, "latest_version"), str(it, "status")}
			if wide {
				row = append(row, str(it, "updated_at"), str(it, "description"))
			}
			rows = append(rows, dashed(row))
		}
	}
	st := e.style()
	return ui.Table(e.stdout, 3, rows, func(_, col int, cell string) string {
		if col == statusCol {
			return st.Status(cell)
		}
		return cell
	})
}

func dashed(row []string) []string {
	for i, s := range row {
		if s == "" {
			row[i] = "-"
		}
	}
	return row
}

// ---- render / put ----

func render(ctx context.Context, c *api.Client, plural, id string, doc *documents.Document) (*documents.RenderResult, error) {
	if plural == "organisations" {
		return nil, usageErr("the server has no dry-run preview for the Organisation document; apply it without --dry-run (device policy is validated on write)")
	}
	body, err := doc.WithoutStatus().JSON()
	if err != nil {
		return nil, err
	}
	resp, err := c.Raw(ctx, &api.Request{
		Method: http.MethodPost, Path: docPath(plural, id) + ":render",
		Query: url.Values{"dryRun": {"1"}}, Body: body,
	})
	if err != nil {
		return nil, docAPIError(err, "render "+doc.Ref())
	}
	return documents.ParseRender(api.Unwrap(resp.Body))
}

// putDoc PUTs doc with If-Match: <resourceVersion> when rv is set.
func putDoc(ctx context.Context, c *api.Client, plural, id, rv string, doc *documents.Document) (*documents.Document, error) {
	body, err := doc.WithoutStatus().JSON()
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	if rv != "" {
		h.Set("If-Match", rv)
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPut, Path: docPath(plural, id), Header: h, Body: body})
	if r := api.Stored(err); r != nil { // stored; its push is held or was refused
		d, _ := documents.FromJSON(api.Unwrap(r.Body))
		return d, err
	}
	if err != nil {
		if api.IsStatus(err, http.StatusConflict) {
			var ae *api.Error
			errors.As(err, &ae)
			return nil, &exitErr{code: exitConflict, err: fmt.Errorf(
				"conflict: %s was changed by someone else since resourceVersion %s (%s); fetch the latest and re-apply your change",
				doc.Ref(), orDash(rv), ae.Message)}
		}
		return nil, docAPIError(err, "update "+doc.Ref())
	}
	updated, err := documents.FromJSON(api.Unwrap(resp.Body))
	if err != nil {
		return nil, nil //nolint:nilerr // a 2xx without a document body is still a success
	}
	return updated, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// etagRV strips W/ and quotes from an ETag.
func etagRV(etag string) string {
	return strings.Trim(strings.TrimPrefix(strings.TrimSpace(etag), "W/"), `"`)
}

func confirm(e *Env, prompt string) bool {
	fmt.Fprint(e.stderr, prompt)
	line, _ := bufio.NewReader(e.stdin).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// ---- edit ----

// runEditor opens path in $VISUAL/$EDITOR (default vi) on the terminal.
var runEditor = func(ctx context.Context, path string, stderr io.Writer) error {
	ed := os.Getenv("VISUAL")
	if ed == "" {
		ed = os.Getenv("EDITOR")
	}
	if ed == "" {
		ed = "vi"
	}
	f := strings.Fields(ed)
	cmd := exec.CommandContext(ctx, f[0], append(f[1:], path)...) // #nosec G204 -- $VISUAL/$EDITOR is the operator's own editor; path is a CLI-created temp file
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor %q: %w", ed, err)
	}
	return nil
}

const editHeader = `# Edit the %s document below. Lines starting with '#' are ignored.
# status is read-only and is not sent. Save and quit to preview the change;
# an empty file or no change cancels.
`

// docHeld finishes a document write that was stored (and reported so)
// whose push to the device is held, which it handles, or was refused by the
// device, which it explains (exit 7).
func (e *Env) docHeld(ctx context.Context, c *api.Client, hf *heldFlags, plural, id, ref string, err error) error {
	if pr, ok := api.AsPushRefused(err); ok {
		return &exitErr{code: exitRefused, err: fmt.Errorf("%s was stored, but the device refused the organisation approval its push carried, so the device does not run it: %s",
			ref, refusalText(pr.Reason))}
	}
	req := &heldReq{what: "the change to " + ref, config: true}
	if plural == "devices" {
		req.device = id
	}
	_, herr := e.held(ctx, c, hf, req, err)
	return herr
}

func (e *Env) edit(ctx context.Context, df *docFlags, hf *heldFlags, yes bool, plural string, pos []string) error {
	name := ""
	if len(pos) > 0 { // the Organisation document is a singleton: no name
		name = pos[0]
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, plural, name)
	if err != nil {
		return err
	}
	orig, hdr, err := fetchDoc(ctx, c, plural, id)
	if err != nil {
		return err
	}
	rv := orig.Meta().ResourceVersion
	if rv == "" {
		rv = etagRV(hdr.Get("ETag"))
	}
	y, err := orig.YAML()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "admrl-edit-*.yaml")
	if err != nil {
		return err
	}
	path := f.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(path)
		}
	}()
	_, werr := fmt.Fprintf(f, editHeader+"%s", orig.Ref(), y)
	if cerr := f.Close(); werr != nil || cerr != nil {
		return errors.Join(werr, cerr)
	}
	if err := runEditor(ctx, path, e.stderr); err != nil {
		return err
	}
	edited, err := os.ReadFile(path) // #nosec G304 -- path is the CLI-created temp file
	if err != nil {
		return err
	}
	docs, err := documents.Parse(edited)
	if err != nil {
		if strings.Contains(err.Error(), "no documents") {
			fmt.Fprintln(e.stderr, "Edit cancelled, no changes made.")
			return nil
		}
		keep = true
		return fmt.Errorf("the edited document is not valid YAML (%v); your edits are in %s", err, path)
	}
	if len(docs) != 1 {
		keep = true
		return fmt.Errorf("expected one document, found %d; your edits are in %s", len(docs), path)
	}
	next := docs[0]
	if documents.Equal(orig.WithoutStatus(), next.WithoutStatus()) {
		fmt.Fprintln(e.stderr, "Edit cancelled, no changes made.")
		return nil
	}
	if m := next.Meta(); m.ID != "" && m.ID != orig.Meta().ID {
		keep = true
		return usageErr("metadata.id cannot be changed (%s -> %s); your edits are in %s", orig.Meta().ID, m.ID, path)
	}
	if plural == "organisations" {
		fmt.Fprintf(e.stdout, "%s: no server preview is available; the change is validated when applied\n", orig.Ref())
	} else {
		r, err := render(ctx, c, plural, id, next)
		if err != nil {
			keep = true
			return fmt.Errorf("%w\nyour edits are in %s", err, path)
		}
		documents.PrintRender(e.stdout, orig.Ref(), r, e.palette())
	}
	if !yes && !confirm(e, "Apply this change? [y/N] ") {
		keep = true
		fmt.Fprintf(e.stderr, "Not applied. Your edits are in %s\n", path)
		return nil
	}
	updated, err := putDoc(ctx, c, plural, id, rv, next)
	if api.Stored(err) != nil {
		e.reportUpdated(orig, updated, "edited")
		return e.docHeld(ctx, c, hf, plural, id, orig.Ref(), err)
	}
	if err != nil {
		keep = true
		return fmt.Errorf("%w\nyour edits are in %s", err, path)
	}
	e.reportUpdated(orig, updated, "edited")
	return nil
}

func (e *Env) reportUpdated(sent, updated *documents.Document, verb string) {
	ref, verb := sent.Ref(), e.style().Green(verb)
	if updated != nil && updated.Meta().Generation > 0 {
		fmt.Fprintf(e.stdout, "%s %s (generation %d)\n", ref, verb, updated.Meta().Generation)
		return
	}
	fmt.Fprintf(e.stdout, "%s %s\n", ref, verb)
}

// ---- apply / diff ----

func (e *Env) readFile(name string) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(e.stdin, 16<<20))
	}
	return os.ReadFile(filepath.Clean(name))
}

// target resolves a file document to (plural, id).
func target(ctx context.Context, c *api.Client, d *documents.Document, n int) (string, string, error) {
	m := d.Meta()
	if m.Kind == "" {
		return "", "", fmt.Errorf("document %d has no kind", n)
	}
	plural, kind, ok := documents.Resource(m.Kind)
	if !ok || kind != m.Kind {
		return "", "", fmt.Errorf("document %d: unsupported kind %q (want Device, Fleet, Configuration or Organisation)", n, m.Kind)
	}
	if m.APIVersion != "" && m.APIVersion != documents.APIVersion {
		return "", "", fmt.Errorf("document %d: unsupported apiVersion %q (want %s)", n, m.APIVersion, documents.APIVersion)
	}
	if m.ID != "" {
		return plural, m.ID, nil
	}
	if plural == "organisations" {
		id, err := resolveOrg(c, "")
		return plural, id, err
	}
	if m.Name == "" {
		return "", "", fmt.Errorf("document %d (%s) has neither metadata.id nor metadata.name", n, m.Kind)
	}
	id, err := resolve(ctx, c, plural, m.Name)
	return plural, id, err
}

func (e *Env) apply(ctx context.Context, df *docFlags, hf *heldFlags, file string, dry bool) error {
	var heldErr error // the first held push; the other documents are still applied
	err := e.forEachDoc(ctx, df, file, func(c *api.Client, plural, id string, d *documents.Document) error {
		if dry {
			r, err := render(ctx, c, plural, id, d)
			if err != nil {
				return err
			}
			documents.PrintRender(e.stdout, d.Ref()+" (dry run)", r, e.palette())
			return nil
		}
		updated, err := putDoc(ctx, c, plural, id, d.Meta().ResourceVersion, d)
		if api.Stored(err) != nil {
			e.reportUpdated(d, updated, "configured")
			if herr := e.docHeld(ctx, c, hf, plural, id, d.Ref(), err); herr != nil {
				if x := exitCode(herr); x != exitHeld && x != exitPartial && x != exitRefused {
					return herr
				}
				heldErr = cmp.Or(heldErr, herr)
			}
			return nil
		}
		if err != nil {
			return err
		}
		e.reportUpdated(d, updated, "configured")
		return nil
	})
	return cmp.Or(err, heldErr)
}

func (e *Env) diff(ctx context.Context, df *docFlags, file string) error {
	return e.forEachDoc(ctx, df, file, func(c *api.Client, plural, id string, d *documents.Document) error {
		r, err := render(ctx, c, plural, id, d)
		if err != nil {
			return err
		}
		documents.PrintRender(e.stdout, d.Ref(), r, e.palette())
		return nil
	})
}

func (e *Env) forEachDoc(ctx context.Context, df *docFlags, file string, fn func(*api.Client, string, string, *documents.Document) error) error {
	b, err := e.readFile(file)
	if err != nil {
		return err
	}
	docs, err := documents.Parse(b)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	for i, d := range docs {
		plural, id, err := target(ctx, c, d, i+1)
		if err != nil {
			return err
		}
		if err := fn(c, plural, id, d); err != nil {
			return err
		}
	}
	return nil
}

// ---- move / override (merge-patch) ----

func patchDoc(ctx context.Context, c *api.Client, plural, id string, patch map[string]any, header http.Header, what string) (*documents.Document, error) {
	body, err := json.Marshal(patch)
	if err != nil {
		return nil, err
	}
	resp, err := c.Raw(ctx, &api.Request{
		Method: http.MethodPatch, Path: docPath(plural, id), Body: body,
		Header: header, ContentType: "application/merge-patch+json",
	})
	if r := api.Stored(err); r != nil { // stored; its push is held or was refused
		d, _ := documents.FromJSON(api.Unwrap(r.Body))
		return d, err
	}
	if err != nil {
		if api.IsStatus(err, http.StatusConflict) {
			return nil, &exitErr{code: exitConflict, err: fmt.Errorf("conflict: %s: %w", what, err)}
		}
		return nil, docAPIError(err, what)
	}
	d, err := documents.FromJSON(api.Unwrap(resp.Body))
	if err != nil {
		return nil, nil //nolint:nilerr // 2xx without a document is fine
	}
	return d, nil
}

// moveRefusal explains a move refused for what the device would lose; nil for
// any other error.
func moveRefusal(err error, dev string) error {
	var a *api.Error
	if !errors.As(err, &a) || a.Code != "fleet_move_unacknowledged" {
		return nil
	}
	var d struct {
		Reasons []string `json:"reasons"`
		Preview struct {
			OS struct {
				Current string `json:"current_version"`
				Target  string `json:"target_version"`
			} `json:"os"`
			Changes []struct {
				Setting   string `json:"setting"`
				From, To  any
				Downgrade bool `json:"security_downgrade"`
			} `json:"changes"`
		} `json:"preview"`
	}
	b, merr := json.Marshal(a.Data)
	if merr != nil || json.Unmarshal(b, &d) != nil || len(d.Reasons) == 0 {
		return nil
	}
	msg := "refused: move device " + dev + " would leave it less protected"
	if slices.Contains(d.Reasons, "os_downgrade") {
		msg += "\n  older OS release"
		if d.Preview.OS.Current != "" && d.Preview.OS.Target != "" {
			msg += ": " + d.Preview.OS.Current + " to " + d.Preview.OS.Target
		}
	}
	for _, c := range d.Preview.Changes {
		if c.Downgrade {
			msg += fmt.Sprintf("\n  %s: %v to %v", c.Setting, orUnset(c.From), orUnset(c.To))
		}
	}
	return &exitErr{code: exitConflict, err: errors.New(msg + "\nTo move it anyway, add --acknowledge " + strings.Join(d.Reasons, ","))}
}

func orUnset(v any) any {
	if v == nil || v == "" {
		return "not set"
	}
	return v
}

func (e *Env) move(ctx context.Context, df *docFlags, hf *heldFlags, fleet string, acks []string, dev string) error {
	if fleet == "" {
		return usageErr("--fleet is required")
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	fleetID, err := resolve(ctx, c, "fleets", fleet)
	if err != nil {
		return err
	}
	var header http.Header
	if len(acks) > 0 {
		header = http.Header{"X-Admrl-Acknowledge": {strings.Join(acks, ",")}}
	}
	updated, err := patchDoc(ctx, c, "devices", id, documents.MovePatch(fleetID), header, "move device "+dev)
	if refused := moveRefusal(err, dev); refused != nil {
		return refused
	}
	held := api.Stored(err) != nil
	if err != nil && !held {
		return err
	}
	ref := "device/" + dev
	if updated != nil {
		ref = updated.Ref()
	}
	fmt.Fprintf(e.stdout, "%s moved to fleet %s\n", ref, fleet)
	if held {
		return e.docHeld(ctx, c, hf, "devices", id, ref, err)
	}
	return nil
}

func (e *Env) override(ctx context.Context, df *docFlags, hf *heldFlags, sets, unsets []string, expires time.Duration, clear bool, dev string) error {
	patch, err := documents.OverridePatch(sets, unsets, expires, clear, e.now())
	if err != nil {
		return usageErr("%v", err)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	updated, err := patchDoc(ctx, c, "devices", id, patch, nil, "override device "+dev)
	held := api.Stored(err) != nil
	if err != nil && !held {
		return err
	}
	ref := "device/" + dev
	if updated != nil {
		ref = updated.Ref()
	}
	switch {
	case clear:
		fmt.Fprintf(e.stdout, "%s override cleared\n", ref)
	default:
		msg := ref + " override updated"
		if wl, ok := patch["spec"].(map[string]any)["workload"].(map[string]any); ok {
			if exp, ok := wl["expiresAt"].(string); ok {
				msg += " (expires " + exp + ")"
			}
		}
		fmt.Fprintln(e.stdout, msg)
	}
	if held {
		return e.docHeld(ctx, c, hf, "devices", id, ref, err)
	}
	return nil
}

// ---- watch ----

func (e *Env) watch(ctx context.Context, df *docFlags, dev string) error {
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	body, _, err := c.Stream(ctx, &api.Request{
		Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(id) + "/state/stream",
		Header: http.Header{"Accept": {"text/event-stream"}, "Cache-Control": {"no-cache"}},
	})
	if err != nil {
		return docAPIError(err, "watch device "+dev)
	}
	defer body.Close()
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	defer stop()

	p := e.palette()
	w := documents.NewWatcher()
	pw := documents.NewProgressWatcher()
	fmt.Fprintf(e.stderr, "Watching device %s (Ctrl-C to stop)\n", dev)
	rerr := documents.ReadSSE(body, func(ev documents.Event) bool {
		if ev.Name == "keepalive" || ev.Name == "ping" {
			return true
		}
		state, _ := documents.StateFromEvent([]byte(ev.Data))
		if state == nil {
			return true
		}
		for _, l := range w.Observe(state, e.now()) {
			status := l.Status
			if l.Previous != "" {
				status = l.Previous + " -> " + l.Status
			}
			lvl := "info"
			switch {
			case l.What == "condition" && l.Status == "True":
				lvl = "ok"
			case l.What == "condition" && l.Status == "False":
				lvl = "warn"
			case (l.What == "workload" || l.What == "service") && unhealthyState(l.Status):
				lvl = "warn"
			}
			line := fmt.Sprintf("%s  %-15s %s", l.At.Format(time.RFC3339), l.Type, p.Level(lvl, status))
			if l.Reason != "" {
				line += "  " + l.Reason
			}
			if l.Message != "" {
				line += "  " + l.Message
			}
			fmt.Fprintln(e.stdout, line)
		}
		if prog, ok := documents.ProgressOf(state); ok {
			e.printProgress(pw.Observe(prog), p)
		}
		return true
	})
	if ctx.Err() != nil {
		return nil
	}
	if rerr != nil {
		return fmt.Errorf("watch device %s: %w", dev, rerr)
	}
	return errors.New("the server closed the state stream")
}

// unhealthyState reports a workload or service description that needs
// attention: DEGRADED, CRASHING or ERROR sets and services, an OOM kill or
// an unhealthy check.
func unhealthyState(desc string) bool {
	for _, p := range []string{"DEGRADED", "CRASHING", "ERROR"} {
		if strings.HasPrefix(desc, p) {
			return true
		}
	}
	return strings.Contains(desc, "OOM killed") || strings.Contains(desc, "unhealthy")
}

// ---- diagnose / state / probe ----

func (e *Env) diagnose(ctx context.Context, df *docFlags, dev string) error {
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(id) + "/diagnose"})
	if err != nil {
		return docAPIError(err, "diagnose device "+dev)
	}
	m, err := documents.DecodeJSON(api.Unwrap(resp.Body))
	if err != nil {
		return fmt.Errorf("decode diagnosis: %w", err)
	}
	if df.output != "" {
		return e.printValue(m, df.output)
	}
	p := e.palette()
	out := e.stdout
	fmt.Fprintln(out, p.Bold("device/"+dev))
	if v, ok := m["verdict"].(map[string]any); ok {
		online := str(v, "online")
		lvl := "warn"
		if online == "true" {
			lvl = "ok"
		}
		fmt.Fprintf(out, "Online:      %s", p.Level(lvl, orDash(online)))
		if s := str(v, "since"); s != "" {
			fmt.Fprintf(out, " (since %s)", s)
		}
		fmt.Fprintln(out)
		fmt.Fprintf(out, "Workload:    %s", orDash(str(v, "workloadState")))
		if s := str(v, "transitionAge"); s != "" {
			fmt.Fprintf(out, " (in transition %s)", s)
		}
		fmt.Fprintln(out)
		fmt.Fprintf(out, "Health:      %s\n", orDash(str(v, "healthScore")))
		if t := topIssue(v["topIssue"]); t != "" {
			fmt.Fprintf(out, "Top issue:   %s\n", t)
		}
	}
	if lr, ok := m["lastReboot"].(map[string]any); ok && str(lr, "kind") != "" {
		fmt.Fprintf(out, "Last reboot: %s at %s", str(lr, "kind"), orDash(str(lr, "at")))
		if d := str(lr, "detail"); d != "" {
			fmt.Fprintf(out, " (%s)", d)
		}
		fmt.Fprintln(out)
	}
	printSchedule(out, p, m["schedule"])
	issues, _ := m["issues"].([]any)
	if len(issues) == 0 {
		fmt.Fprintln(out, "\nNo issues found.")
		return nil
	}
	fmt.Fprintln(out)
	rows := [][]string{{"SEVERITY", "CODE", "TITLE", "SINCE"}}
	for _, it := range issues {
		is, ok := it.(map[string]any)
		if !ok {
			continue
		}
		rows = append(rows, []string{orDash(str(is, "severity")), orDash(str(is, "code")), orDash(str(is, "title")), orDash(str(is, "since"))})
	}
	if err := ui.Table(out, 2, rows, func(_, col int, cell string) string {
		if col == 0 {
			return p.Level(cell, cell)
		}
		return cell
	}); err != nil {
		return err
	}
	for _, it := range issues {
		is, ok := it.(map[string]any)
		if !ok {
			continue
		}
		detail := str(is, "detail")
		ev, _ := is["evidence"].([]any)
		if detail == "" && len(ev) == 0 {
			continue
		}
		fmt.Fprintf(out, "\n%s:\n", str(is, "code"))
		if detail != "" {
			fmt.Fprintf(out, "  %s\n", detail)
		}
		for _, x := range ev {
			fmt.Fprintf(out, "  - %s\n", documents.Compact(x))
		}
	}
	return nil
}

func topIssue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case map[string]any:
		if t := str(x, "title"); t != "" {
			if c := str(x, "code"); c != "" {
				return c + ": " + t
			}
			return t
		}
	}
	return documents.Compact(v)
}

func (e *Env) state(ctx context.Context, df *docFlags, live bool, dev string) error {
	if t := e.localFor(dev); t != nil { // a saved local device: no account
		return e.localView(ctx, t, df.output, false)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	var q url.Values
	if live {
		q = url.Values{"live": {"1"}}
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(id) + "/state", Query: q})
	if err != nil {
		return docAPIError(err, "state of device "+dev)
	}
	v, err := documents.DecodeAny(api.Unwrap(resp.Body))
	if err != nil {
		return fmt.Errorf("decode state: %w", err)
	}
	return e.printValue(v, df.output)
}

func (e *Env) probe(ctx context.Context, df *docFlags, sections []string, timeout time.Duration, dev string) error {
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	req := map[string]any{}
	if len(sections) > 0 {
		req["sections"] = sections
	}
	if timeout > 0 {
		req["timeoutMs"] = timeout.Milliseconds()
	}
	body, _ := json.Marshal(req)
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: "/v1/devices/" + url.PathEscape(id) + "/diagnostics/probe", Body: body})
	if err != nil {
		return docAPIError(err, "probe device "+dev)
	}
	m, err := documents.DecodeJSON(api.Unwrap(resp.Body))
	if err != nil {
		return fmt.Errorf("decode probe report: %w", err)
	}
	if df.output != "" {
		return e.printValue(m, df.output)
	}
	p := e.palette()
	out := e.stdout
	secs, _ := m["sections"].([]any)
	for _, s := range secs {
		sm, ok := s.(map[string]any)
		if !ok {
			continue
		}
		title := str(sm, "title")
		if title == "" {
			title = str(sm, "key")
		}
		fmt.Fprintln(out, p.Bold(title))
		items, _ := sm["items"].([]any)
		for _, it := range items {
			im, ok := it.(map[string]any)
			if !ok {
				continue
			}
			lvl := str(im, "level")
			tag := fmt.Sprintf("%-5s", strings.ToUpper(orDash(lvl)))
			fmt.Fprintf(out, "  %s  %s: %s\n", p.Level(lvl, tag), str(im, "label"), str(im, "value"))
			if h := str(im, "hint"); h != "" {
				fmt.Fprintf(out, "         hint: %s\n", h)
			}
		}
	}
	if pe := str(m, "error"); pe != "" {
		fmt.Fprintln(out, p.Red("probe error: "+pe))
	}
	if w := str(m, "worst"); w != "" {
		fmt.Fprintf(out, "Worst: %s", p.Level(w, w))
		if d := str(m, "durationMs"); d != "" {
			fmt.Fprintf(out, " (%s ms)", d)
		}
		fmt.Fprintln(out)
	}
	return nil
}

// ---- use-org ----

func (e *Env) useOrg(args []string) error {
	saved, err := e.store.Load()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		if saved.Org == "" {
			return errors.New("no organisation selected: run `admrl use-org <id>`")
		}
		fmt.Fprintln(e.stdout, saved.Org)
		return nil
	}
	if len(args) != 1 || !uuidRe.MatchString(args[0]) {
		return usageErr("usage: admrl use-org <organisation-id>")
	}
	saved.Org = strings.ToLower(args[0])
	if err := e.store.Save(saved); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "Document commands now use organisation %s.\n", saved.Org)
	return nil
}
