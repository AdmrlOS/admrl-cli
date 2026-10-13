package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/documents"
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
	if api.IsStatus(err, http.StatusConflict) {
		return exitConflict
	}
	return exitError
}

// reportErr prints err (with API validation lines) and returns the exit code.
func reportErr(w io.Writer, err error) int {
	code := exitCode(err)
	if msg := err.Error(); msg != "" {
		fmt.Fprintln(w, "admrl:", msg)
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		if ae.Detail != "" && !strings.Contains(err.Error(), ae.Detail) {
			fmt.Fprintln(w, "  detail:", ae.Detail)
		}
		for _, f := range ae.Fields {
			fmt.Fprintln(w, "  -", f)
		}
	}
	return code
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
	case ae.Status == http.StatusUnauthorized:
		return fmt.Errorf("%s: the server did not accept your login (401); check `admrl whoami` or run `admrl login`", what)
	case ae.Status == http.StatusForbidden:
		return fmt.Errorf("%s: permission denied: %w", what, ae)
	case ae.Status == http.StatusNotFound:
		return fmt.Errorf("%s: not found: %w", what, ae)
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
}

func (e *env) flags(name string, df *docFlags) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.StringVar(&df.api, "api", "", "API URL")
	fs.StringVar(&df.org, "org", "", "organisation id (default $ADMRL_ORG or `admrl use-org`)")
	fs.BoolVar(&df.noLogin, "no-login", false, "fail instead of starting a sign-in when signed out (or ADMRL_NO_AUTO_LOGIN=1)")
	return fs
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// parseArgs parses flags anywhere on the line (kubectl style) and returns
// the positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, errSilent{code: exitOK}
			}
			return nil, &exitErr{code: exitUsage, err: err}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// ---- client, org, resolution ----

func (e *env) docClient(df *docFlags) (*api.Client, error) {
	e.noLogin = df.noLogin
	ctx := e.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	c, err := e.authClient(ctx, df.api)
	if err != nil {
		return nil, err
	}
	org := df.org
	if org == "" {
		org = os.Getenv("ADMRL_ORG")
	}
	if org == "" {
		if saved, err := e.store.Load(); err == nil {
			org = saved.Org
		}
	}
	if org == "" {
		return nil, usageErr("no organisation selected: pass --org <id>, set ADMRL_ORG, or run `admrl use-org <id>`")
	}
	c.OrgID = org
	return c, nil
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
		return "", fmt.Errorf("no %s named %q", singular(plural), arg)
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

func (e *env) palette() documents.Palette {
	if os.Getenv("NO_COLOR") != "" {
		return documents.Palette{}
	}
	if f := os.Getenv("CLICOLOR_FORCE"); f != "" && f != "0" {
		return documents.Palette{On: true}
	}
	if f, ok := e.stdout.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return documents.Palette{On: true}
		}
	}
	return documents.Palette{}
}

// printValue writes v as yaml (default) or json.
func (e *env) printValue(v any, format string) error {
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

func (e *env) get(ctx context.Context, args []string) error {
	var df docFlags
	fs := e.flags("get", &df)
	fs.StringVar(&df.output, "o", "", "output: wide|yaml|json (lists), yaml|json (one)")
	var selectors stringList
	fs.Var(&selectors, "l", "label selector k=v[,k=v] (repeatable)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 || len(pos) > 2 {
		return usageErr("usage: admrl get devices|fleets|configurations [-l k=v] [-o wide|yaml|json]\n       admrl get device|fleet|configuration <id|name> [-o yaml|json]\n       admrl get organisation [-o yaml|json]")
	}
	plural, _, ok := documents.Resource(pos[0])
	if !ok {
		return usageErr("unknown resource %q (want devices, fleets, configurations or organisation)", pos[0])
	}
	if plural == "organisations" && len(pos) == 1 {
		pos = append(pos, "") // singleton: the current organisation
	}
	c, err := e.docClient(&df)
	if err != nil {
		return err
	}
	if len(pos) == 2 {
		if df.output == "wide" {
			return usageErr("-o wide is for lists")
		}
		id, err := resolve(ctx, c, plural, pos[1])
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

func (e *env) list(ctx context.Context, c *api.Client, plural string, selectors []string, output string) error {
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
			fmt.Fprintf(e.stderr, "admrl: %d %s came back without labels; relying on the server's labelSelector for them\n", unlabelled, plural)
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
	tw := tabwriter.NewWriter(e.stdout, 0, 4, 3, ' ', 0)
	wide := output == "wide"
	switch plural {
	case "devices":
		hdr := "NAME\tID\tSTATUS\tFLEET"
		if wide {
			hdr += "\tIP\tHARDWARE\tOVERRIDE\tCOMPLIANCE"
		}
		fmt.Fprintln(tw, hdr)
		for _, it := range items {
			row := []string{str(it, "name"), str(it, "id"), str(it, "status"), str(it, "fleet.name")}
			if wide {
				row = append(row, str(it, "ipAddress"), str(it, "hardwareType"), str(it, "has_override"), str(it, "compliance"))
			}
			fmt.Fprintln(tw, dashes(row))
		}
	case "fleets":
		hdr := "NAME\tID\tDEVICES\tONLINE\tCONFIGURATION"
		if wide {
			hdr += "\tCOMPLIANCE\tLOCATION"
		}
		fmt.Fprintln(tw, hdr)
		for _, it := range items {
			cfg := str(it, "configuration_id")
			if cfg != "" && str(it, "config_version") != "" {
				cfg += "@v" + str(it, "config_version")
			}
			row := []string{str(it, "name"), str(it, "id"), str(it, "devices"), str(it, "online"), cfg}
			if wide {
				row = append(row, str(it, "compliance"), str(it, "location"))
			}
			fmt.Fprintln(tw, dashes(row))
		}
	case "configurations":
		hdr := "NAME\tID\tLATEST\tSTATUS"
		if wide {
			hdr += "\tUPDATED\tDESCRIPTION"
		}
		fmt.Fprintln(tw, hdr)
		for _, it := range items {
			row := []string{str(it, "name"), str(it, "id"), str(it, "latest_version"), str(it, "status")}
			if wide {
				row = append(row, str(it, "updated_at"), str(it, "description"))
			}
			fmt.Fprintln(tw, dashes(row))
		}
	}
	return tw.Flush()
}

func dashes(row []string) string {
	for i, s := range row {
		if s == "" {
			row[i] = "-"
		}
	}
	return strings.Join(row, "\t")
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

func confirm(e *env, prompt string) bool {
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
	cmd := exec.CommandContext(ctx, f[0], append(f[1:], path)...)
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

func (e *env) edit(ctx context.Context, args []string) error {
	var df docFlags
	fs := e.flags("edit", &df)
	yes := fs.Bool("yes", false, "apply without the confirmation prompt")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		if p, _, ok := documents.Resource(pos[0]); ok && p == "organisations" {
			pos = append(pos, "") // singleton: the current organisation
		}
	}
	if len(pos) != 2 {
		return usageErr("usage: admrl edit device|fleet|configuration <id|name> [--yes]\n       admrl edit organisation [--yes]")
	}
	plural, _, ok := documents.Resource(pos[0])
	if !ok {
		return usageErr("unknown resource %q", pos[0])
	}
	c, err := e.docClient(&df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, plural, pos[1])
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
	edited, err := os.ReadFile(path)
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
	if !*yes && !confirm(e, "Apply this change? [y/N] ") {
		keep = true
		fmt.Fprintf(e.stderr, "Not applied. Your edits are in %s\n", path)
		return nil
	}
	updated, err := putDoc(ctx, c, plural, id, rv, next)
	if err != nil {
		keep = true
		return fmt.Errorf("%w\nyour edits are in %s", err, path)
	}
	e.reportUpdated(orig, updated, "edited")
	return nil
}

func (e *env) reportUpdated(sent, updated *documents.Document, verb string) {
	ref := sent.Ref()
	if updated != nil && updated.Meta().Generation > 0 {
		fmt.Fprintf(e.stdout, "%s %s (generation %d)\n", ref, verb, updated.Meta().Generation)
		return
	}
	fmt.Fprintf(e.stdout, "%s %s\n", ref, verb)
}

// ---- apply / diff ----

func (e *env) readFile(name string) ([]byte, error) {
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

func (e *env) fileDocs(args []string, name string, withDryRun bool) (*docFlags, string, bool, error) {
	var df docFlags
	fs := e.flags(name, &df)
	file := fs.String("f", "", "file with one or more documents, or - for stdin")
	var dry *bool
	if withDryRun {
		dry = fs.Bool("dry-run", false, "show the server's render diff, change nothing")
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return nil, "", false, err
	}
	if *file == "" || len(pos) > 0 {
		return nil, "", false, usageErr("usage: admrl %s -f <file|->", name)
	}
	return &df, *file, dry != nil && *dry, nil
}

func (e *env) apply(ctx context.Context, args []string) error {
	df, file, dry, err := e.fileDocs(args, "apply", true)
	if err != nil {
		return err
	}
	return e.forEachDoc(ctx, df, file, func(c *api.Client, plural, id string, d *documents.Document) error {
		if dry {
			r, err := render(ctx, c, plural, id, d)
			if err != nil {
				return err
			}
			documents.PrintRender(e.stdout, d.Ref()+" (dry run)", r, e.palette())
			return nil
		}
		updated, err := putDoc(ctx, c, plural, id, d.Meta().ResourceVersion, d)
		if err != nil {
			return err
		}
		e.reportUpdated(d, updated, "configured")
		return nil
	})
}

func (e *env) diff(ctx context.Context, args []string) error {
	df, file, _, err := e.fileDocs(args, "diff", false)
	if err != nil {
		return err
	}
	return e.forEachDoc(ctx, df, file, func(c *api.Client, plural, id string, d *documents.Document) error {
		r, err := render(ctx, c, plural, id, d)
		if err != nil {
			return err
		}
		documents.PrintRender(e.stdout, d.Ref(), r, e.palette())
		return nil
	})
}

func (e *env) forEachDoc(ctx context.Context, df *docFlags, file string, fn func(*api.Client, string, string, *documents.Document) error) error {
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

func patchDoc(ctx context.Context, c *api.Client, plural, id string, patch map[string]any, what string) (*documents.Document, error) {
	body, err := json.Marshal(patch)
	if err != nil {
		return nil, err
	}
	resp, err := c.Raw(ctx, &api.Request{
		Method: http.MethodPatch, Path: docPath(plural, id), Body: body,
		ContentType: "application/merge-patch+json",
	})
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

func deviceArg(pos []string, cmd, rest string) (string, error) {
	if len(pos) != 2 {
		return "", usageErr("usage: admrl %s device <id|name> %s", cmd, rest)
	}
	if p, _, ok := documents.Resource(pos[0]); !ok || p != "devices" {
		return "", usageErr("admrl %s works on devices: admrl %s device <id|name> %s", cmd, cmd, rest)
	}
	return pos[1], nil
}

func (e *env) move(ctx context.Context, args []string) error {
	var df docFlags
	fs := e.flags("move", &df)
	fleet := fs.String("fleet", "", "target fleet id or name")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	dev, err := deviceArg(pos, "move", "--fleet <id|name>")
	if err != nil {
		return err
	}
	if *fleet == "" {
		return usageErr("--fleet is required")
	}
	c, err := e.docClient(&df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	fleetID, err := resolve(ctx, c, "fleets", *fleet)
	if err != nil {
		return err
	}
	updated, err := patchDoc(ctx, c, "devices", id, documents.MovePatch(fleetID), "move device "+dev)
	if err != nil {
		return err
	}
	ref := "device/" + dev
	if updated != nil {
		ref = updated.Ref()
	}
	fmt.Fprintf(e.stdout, "%s moved to fleet %s\n", ref, *fleet)
	return nil
}

func (e *env) override(ctx context.Context, args []string) error {
	var df docFlags
	fs := e.flags("override", &df)
	var sets, unsets stringList
	fs.Var(&sets, "set", "sparse key=value override (env.NAME=v, options.exposeDBus=true, image=...); repeatable; env.NAME= empties a variable")
	fs.Var(&unsets, "reset", "return a path to its configuration value (environment.NAME, options.exposeDBus, image); repeatable")
	fs.Var(&unsets, "unset", "deprecated alias for --reset (inherits, not a blank env value)")
	expires := fs.Duration("expires", 0, "drop the override after this long (e.g. 2h)")
	clear := fs.Bool("clear", false, "remove the whole override")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	dev, err := deviceArg(pos, "override", "--set k=v... [--expires 2h] | --reset path... | --clear")
	if err != nil {
		return err
	}
	patch, err := documents.OverridePatch(sets, unsets, *expires, *clear, e.now())
	if err != nil {
		return usageErr("%v", err)
	}
	c, err := e.docClient(&df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	updated, err := patchDoc(ctx, c, "devices", id, patch, "override device "+dev)
	if err != nil {
		return err
	}
	ref := "device/" + dev
	if updated != nil {
		ref = updated.Ref()
	}
	switch {
	case *clear:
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
	return nil
}

// ---- watch ----

func (e *env) watch(ctx context.Context, args []string) error {
	var df docFlags
	fs := e.flags("watch", &df)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	dev, err := deviceArg(pos, "watch", "")
	if err != nil {
		return err
	}
	c, err := e.docClient(&df)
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

// ---- diagnose / state / probe ----

func (e *env) deviceRead(args []string, name string, extra func(*flag.FlagSet)) (*docFlags, string, error) {
	var df docFlags
	fs := e.flags(name, &df)
	fs.StringVar(&df.output, "o", "", "output: yaml|json")
	if extra != nil {
		extra(fs)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return nil, "", err
	}
	dev, err := deviceArg(pos, name, "")
	if err != nil {
		return nil, "", err
	}
	return &df, dev, nil
}

func (e *env) diagnose(ctx context.Context, args []string) error {
	df, dev, err := e.deviceRead(args, "diagnose", nil)
	if err != nil {
		return err
	}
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
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tCODE\tTITLE\tSINCE")
	for _, it := range issues {
		is, ok := it.(map[string]any)
		if !ok {
			continue
		}
		sev := str(is, "severity")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Level(sev, orDash(sev)), orDash(str(is, "code")), orDash(str(is, "title")), orDash(str(is, "since")))
	}
	if err := tw.Flush(); err != nil {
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

func (e *env) state(ctx context.Context, args []string) error {
	var live bool
	df, dev, err := e.deviceRead(args, "state", func(fs *flag.FlagSet) {
		fs.BoolVar(&live, "live", false, "ask the device now instead of the last stored state")
	})
	if err != nil {
		return err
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

func (e *env) probe(ctx context.Context, args []string) error {
	var sections stringList
	var timeout time.Duration
	df, dev, err := e.deviceRead(args, "probe", func(fs *flag.FlagSet) {
		fs.Var(&sections, "section", "only this section (network, time, storage, ...); repeatable")
		fs.DurationVar(&timeout, "timeout", 0, "device-side probe budget (default 20s, max 60s)")
	})
	if err != nil {
		return err
	}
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
		req["sections"] = []string(sections)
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

func (e *env) useOrg(args []string) error {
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
