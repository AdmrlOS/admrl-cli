package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/spf13/pflag"
)

// Rollouts (ADDENDUM-A §A3 BE-B HTTP, §A5 CLI):
//
//	POST /v1/rollouts                         create (strategy + legacy batch_size)
//	GET  /v1/rollouts/{id}                    strategy, counts, status, pausedReason
//	GET  /v1/rollouts/{id}/devices            phase, admittedAt, convergedAt, lastProgress, stuckSince
//	GET  /v1/rollouts/{id}/stream             SSE: event device {deviceId, phase, progress}, event rollout {counts...}
//	POST /v1/rollouts/{id}/{pause|resume|cancel|rollback}

// Tunables for the status stream; tests shorten them.
var (
	rolloutRetryDelay   = 2 * time.Second
	rolloutPollInterval = 5 * time.Second
	rolloutMaxRetries   = 10
)

func rolloutPath(id string, rest ...string) string {
	p := "/v1/rollouts/" + url.PathEscape(id)
	for _, r := range rest {
		p += "/" + r
	}
	return p
}

func resolveRollout(ctx context.Context, c *api.Client, arg string) (string, error) {
	return resolve(ctx, c, "rollouts", arg)
}

// ---- create ----

type strategyFlags struct {
	canary, maxInFlight, maxUnavailable int
	failureThreshold                    float64
	progressDeadline                    time.Duration
	soak                                time.Duration
	gates                               []string
	onGateFailure                       string
}

func (s strategyFlags) validate() error {
	switch {
	case s.canary < 0:
		return usageErr("--canary must be 0 or more")
	case s.maxInFlight < 1:
		return usageErr("--max-in-flight must be at least 1")
	case s.maxUnavailable < 0:
		return usageErr("--max-unavailable must be 0 or more")
	case s.failureThreshold < 0 || s.failureThreshold > 1:
		return usageErr("--failure-threshold is a fraction of admitted devices between 0 and 1 (e.g. 0.1)")
	case s.progressDeadline <= 0:
		return usageErr("--progress-deadline must be positive (e.g. 30m)")
	case s.soak < 0:
		return usageErr("--soak must be positive (e.g. 15m)")
	case s.soak == 0 && len(s.gates) > 0:
		return usageErr("--gate needs --soak: gates are watched while the canary soaks (e.g. --soak 15m)")
	case s.onGateFailure != "" && len(s.gates) == 0:
		return usageErr("--on-gate-failure needs --gate")
	case s.onGateFailure != "" && s.onGateFailure != "pause" && s.onGateFailure != "rollback":
		return usageErr("--on-gate-failure is pause or rollback")
	case s.soak > 0 && s.canary == 0:
		return usageErr("--soak needs a canary: set --canary to 1 or more")
	}
	return nil
}

// body is the strategy object of POST /rollouts. progressDeadline is sent
// as a Go duration string and, additively, as whole seconds.
func (s strategyFlags) body() map[string]any {
	b := map[string]any{
		"canary":                  s.canary,
		"maxInFlight":             s.maxInFlight,
		"maxUnavailable":          s.maxUnavailable,
		"failureThreshold":        s.failureThreshold,
		"progressDeadline":        s.progressDeadline.String(),
		"progressDeadlineSeconds": int64(s.progressDeadline / time.Second),
	}
	if s.soak > 0 {
		b["soak"] = s.soak.String()
	}
	if len(s.gates) > 0 {
		b["gates"] = s.gates
	}
	if s.onGateFailure != "" {
		b["onGateFailure"] = s.onGateFailure
	}
	return b
}

func (s strategyFlags) String() string {
	return strategyString(s.body())
}

func pct(f float64) string {
	return strconv.FormatFloat(f*100, 'f', -1, 64) + "%"
}

// fleetTarget is what a Fleet document asks to roll out.
type fleetTarget struct {
	fleetID, configID string
	version           int64
	doc               *documents.Document
}

func fleetRolloutTarget(ctx context.Context, c *api.Client, d *documents.Document, n int) (*fleetTarget, error) {
	if d.Kind() != "Fleet" {
		return nil, usageErr("document %d is kind %q: rollout create takes Fleet documents", n, d.Kind())
	}
	_, fleetID, err := target(ctx, c, d, n)
	if err != nil {
		return nil, err
	}
	spec, _ := d.Object["spec"].(map[string]any)
	cfg, _ := spec["configuration"].(map[string]any)
	if cfg == nil {
		return nil, usageErr("%s: spec.configuration {id, version} is required for a rollout", d.Ref())
	}
	cid := str(cfg, "id")
	if cid == "" {
		cid = str(cfg, "name")
	}
	if cid == "" {
		return nil, usageErr("%s: spec.configuration.id is required", d.Ref())
	}
	cid, err = resolve(ctx, c, "configurations", cid)
	if err != nil {
		return nil, err
	}
	ver := documents.Int(cfg["version"])
	if ver <= 0 {
		return nil, usageErr("%s: spec.configuration.version must be a version number for a rollout (got %s); pin the version you want to roll out",
			d.Ref(), orDash(str(cfg, "version")))
	}
	return &fleetTarget{fleetID: fleetID, configID: cid, version: ver, doc: d}, nil
}

// fleetOnlyTarget is the Fleet a rollback rollout applies to; it needs no
// spec.configuration.
func fleetOnlyTarget(ctx context.Context, c *api.Client, d *documents.Document, n int) (*fleetTarget, error) {
	if d.Kind() != "Fleet" {
		return nil, usageErr("document %d is kind %q: rollout create takes Fleet documents", n, d.Kind())
	}
	_, fleetID, err := target(ctx, c, d, n)
	if err != nil {
		return nil, err
	}
	return &fleetTarget{fleetID: fleetID, doc: d}, nil
}

// rolloutCreateFlags are the flags of `rollout create`.
type rolloutCreateFlags struct {
	df               docFlags
	file, name, desc string
	s                strategyFlags
	dry, watch       bool
	rollback, to     string
	force            bool
}

func (f *rolloutCreateFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.StringVarP(&f.file, "filename", "f", "", "Fleet document(s) with spec.configuration {id, version}, or - for stdin")
	fs.IntVar(&f.s.canary, "canary", 1, "devices admitted first; the rest wait until they all converge")
	fs.IntVar(&f.s.maxInFlight, "max-in-flight", 50, "devices admitted and not yet converged at once")
	fs.IntVar(&f.s.maxUnavailable, "max-unavailable", 2, "pause when more admitted devices than this are unavailable (failed or stuck)")
	fs.Float64Var(&f.s.failureThreshold, "failure-threshold", 0.1, "pause when failed/admitted exceeds this fraction")
	fs.DurationVar(&f.s.progressDeadline, "progress-deadline", 30*time.Minute, "mark a device stuck after this long without progress")
	fs.DurationVar(&f.s.soak, "soak", 0, "keep the converged canary running this long before the rest follow (default: no soak)")
	fs.StringArrayVar(&f.s.gates, "gate", nil, "alert rule id that must stay quiet on the canary during --soak (repeatable)")
	fs.StringVar(&f.s.onGateFailure, "on-gate-failure", "", "when a gate fires: pause (default) or rollback (configuration rollouts only)")
	fs.StringVar(&f.name, "name", "", "rollout name (default: derived from the fleet and version)")
	fs.StringVar(&f.desc, "description", "", "rollout description")
	fs.BoolVar(&f.dry, "dry-run", false, "show the per-device render diff (rollout preview), create nothing")
	fs.BoolVar(&f.watch, "watch", false, "follow the rollout after creating it")
	fs.StringVar(&f.rollback, "rollback", "", "roll the fleet's devices back instead of a configuration rollout: system (other A/B slot) or agent (previous agent binary)")
	fs.StringVar(&f.to, "to", "", "with --rollback: the version every device must land on (default: any)")
	fs.BoolVar(&f.force, "force", false, "with --rollback: roll back devices even while their workload holds updates")
}

func (e *Env) rolloutCreate(ctx context.Context, f *rolloutCreateFlags) error {
	df, s := &f.df, f.s
	var err error
	if f.file == "" {
		return usageErr("usage: admrl rollout create -f <file|-> [--rollback system|agent [--to VERSION] [--force]] [strategy flags]")
	}
	component := ""
	if f.rollback != "" {
		if component, err = rollbackComponent(f.rollback); err != nil {
			return err
		}
		if f.dry {
			return usageErr("--dry-run does not apply to --rollback rollouts")
		}
	} else if f.to != "" {
		return usageErr("--to needs --rollback")
	} else if f.force {
		return usageErr("--force needs --rollback")
	}
	if err := s.validate(); err != nil {
		return err
	}
	if component != "" && s.onGateFailure == "rollback" {
		return usageErr("--on-gate-failure rollback applies to configuration rollouts only")
	}
	b, err := e.readFile(f.file)
	if err != nil {
		return err
	}
	docs, err := documents.Parse(b)
	if err != nil {
		return fmt.Errorf("%s: %w", f.file, err)
	}
	if f.watch && len(docs) != 1 {
		return usageErr("--watch follows one rollout; the file has %d documents", len(docs))
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	var targets []*fleetTarget
	for i, d := range docs {
		fn := fleetRolloutTarget
		if component != "" {
			fn = fleetOnlyTarget
		}
		t, err := fn(ctx, c, d, i+1)
		if err != nil {
			return err
		}
		targets = append(targets, t)
	}
	p := e.palette()
	var lastID string
	for _, t := range targets {
		if f.dry {
			r, err := render(ctx, c, "fleets", t.fleetID, t.doc)
			if err != nil {
				return err
			}
			documents.PrintRender(e.stdout, t.doc.Ref()+" (rollout preview)", r, p)
			fmt.Fprintf(e.stdout, "  configuration %s v%d; strategy: %s\n", t.configID, t.version, s)
			continue
		}
		rname := f.name
		if rname == "" {
			rname = fmt.Sprintf("%s configuration v%d", t.doc.Ref(), t.version)
			if component != "" {
				rname = fmt.Sprintf("%s %s rollback", t.doc.Ref(), f.rollback)
			}
		}
		req := map[string]any{
			"name":        rname,
			"type":        "config",
			"fleet_ids":   []string{t.fleetID},
			"config_spec": map[string]any{"config_id": t.configID, "config_version": t.version},
			"strategy":    s.body(),
			// Older backends read batch_size; newer ones map it to maxInFlight.
			"batch_size": s.maxInFlight,
		}
		if component != "" {
			delete(req, "config_spec")
			req["type"] = "rollback"
			spec := map[string]any{"component": component}
			if f.to != "" {
				spec["to_version"] = f.to
			}
			if f.force {
				spec["force"] = true
			}
			req["rollback_spec"] = spec
		}
		if f.desc != "" {
			req["description"] = f.desc
		}
		body, _ := json.Marshal(req)
		resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: "/v1/rollouts", Body: body})
		if err != nil {
			if api.IsStatus(err, http.StatusConflict) {
				return &exitErr{code: exitConflict, err: fmt.Errorf("conflict: create rollout for %s: %w", t.doc.Ref(), err)}
			}
			return docAPIError(err, "create rollout for "+t.doc.Ref())
		}
		data, _ := documents.DecodeJSON(api.Unwrap(resp.Body))
		id := str(data, "id")
		lastID = id
		if resp.Status == http.StatusAccepted {
			top, _ := documents.DecodeJSON(resp.Body)
			fmt.Fprintf(e.stdout, "rollout/%s created for %s\n", orDash(id), t.doc.Ref())
			return fmt.Errorf("rollout %s was created but did not start (%s); start it from the dashboard or retry",
				orDash(id), orDash(firstStr(top, "message", "msg")))
		}
		line := fmt.Sprintf("rollout/%s created for %s (configuration %s v%d", orDash(id), t.doc.Ref(), t.configID, t.version)
		if component != "" {
			line = fmt.Sprintf("rollout/%s created for %s (%s rollback", orDash(id), t.doc.Ref(), f.rollback)
			if f.to != "" {
				line += " to " + f.to
			}
		}
		if st := str(data, "status"); st != "" {
			line += ", " + st
		}
		fmt.Fprintln(e.stdout, line+")")
		fmt.Fprintf(e.stdout, "  strategy: %s\n", s)
		if kept, _ := data["strategy"].(map[string]any); s.soak > 0 && str(kept, "soak") == "" {
			return fmt.Errorf("this server does not support --soak: rollout %s started without one and nothing watches the canary; "+
				"stop it with '%s rollout pause %s'", orDash(id), e.name(), orDash(id))
		}
	}
	if f.watch && !f.dry && lastID != "" {
		return e.watchRollout(ctx, c, lastID)
	}
	return nil
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := str(m, k); s != "" {
			return s
		}
	}
	return ""
}

// ---- status ----

func fetchRollout(ctx context.Context, c *api.Client, id string) (map[string]any, error) {
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: rolloutPath(id)})
	if err != nil {
		return nil, docAPIError(err, "get rollout "+id)
	}
	m, err := documents.DecodeJSON(api.Unwrap(resp.Body))
	if err != nil {
		return nil, fmt.Errorf("decode rollout: %w", err)
	}
	return m, nil
}

func fetchRolloutDevices(ctx context.Context, c *api.Client, id string) ([]map[string]any, error) {
	const limit = 100
	var rows []map[string]any
	for page := 1; page <= 100; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(limit)}}
		resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: rolloutPath(id, "devices"), Query: q})
		if err != nil {
			return nil, docAPIError(err, "list devices of rollout "+id)
		}
		batch, pages, err := listItems(resp.Body)
		if err != nil {
			return nil, err
		}
		rows = append(rows, batch...)
		if pages == 0 || page >= pages || len(batch) == 0 {
			break
		}
	}
	return rows, nil
}

// field returns the first present key (camelCase from the new routes,
// snake_case from the existing DTOs).
func field(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func fieldStr(m map[string]any, keys ...string) string {
	if v := field(m, keys...); v != nil {
		return documents.Compact(v)
	}
	return ""
}

type rolloutCounts struct {
	Targets, Admitted, InFlight, Converged, Failed, Stuck, PendingReconnect int64
	ok                                                                      bool
}

// parseCounts reads counts{targets, admitted, inFlight, converged, failed,
// stuck, pendingReconnect}; m may be the rollout, a stream payload or the
// counts object itself. Old backends only have stats{total, success,
// failed, pending, active}.
func parseCounts(m map[string]any) rolloutCounts {
	if m == nil {
		return rolloutCounts{}
	}
	if cm, ok := m["counts"].(map[string]any); ok {
		m = cm
	} else if _, has := m["targets"]; !has {
		if sm, ok := m["stats"].(map[string]any); ok {
			return rolloutCounts{
				Targets: documents.Int(sm["total"]), Converged: documents.Int(sm["success"]),
				Failed: documents.Int(sm["failed"]), InFlight: documents.Int(sm["active"]),
				ok: true,
			}
		}
		return rolloutCounts{}
	}
	return rolloutCounts{
		Targets:          documents.Int(field(m, "targets")),
		Admitted:         documents.Int(field(m, "admitted")),
		InFlight:         documents.Int(field(m, "inFlight", "in_flight")),
		Converged:        documents.Int(field(m, "converged")),
		Failed:           documents.Int(field(m, "failed")),
		Stuck:            documents.Int(field(m, "stuck")),
		PendingReconnect: documents.Int(field(m, "pendingReconnect", "pending_reconnect")),
		ok:               true,
	}
}

func (c rolloutCounts) String() string {
	if !c.ok {
		return ""
	}
	return fmt.Sprintf("converged %d/%d, admitted %d, in flight %d, failed %d, stuck %d, pending reconnect %d",
		c.Converged, c.Targets, c.Admitted, c.InFlight, c.Failed, c.Stuck, c.PendingReconnect)
}

func strategyString(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	var parts []string
	add := func(label string, keys ...string) {
		if x := field(m, keys...); x != nil {
			parts = append(parts, label+" "+documents.Compact(x))
		}
	}
	add("canary", "canary")
	add("max in flight", "maxInFlight", "max_in_flight")
	add("max unavailable", "maxUnavailable", "max_unavailable")
	if f, ok := documents.Float(field(m, "failureThreshold", "failure_threshold")); ok {
		parts = append(parts, "failure threshold "+pct(f))
	}
	if d := deadlineString(field(m, "progressDeadline", "progress_deadline")); d != "" {
		parts = append(parts, "progress deadline "+d)
	}
	if d := deadlineString(m["soak"]); d != "" {
		parts = append(parts, "soak "+d)
	}
	if g, n := m["gates"], 0; g != nil {
		switch x := g.(type) {
		case []any:
			n = len(x)
		case []string:
			n = len(x)
		}
		if n > 0 {
			parts = append(parts, fmt.Sprintf("gates %d (on failure %s)", n, orDefault(str(m, "onGateFailure"), "pause")))
		}
	}
	return strings.Join(parts, ", ")
}

// deadlineString accepts a duration string ("30m0s") or a number, which is
// read as nanoseconds (Go time.Duration JSON) when large, else seconds.
func deadlineString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		if d, err := time.ParseDuration(x); err == nil {
			return documents.ShortDuration(d)
		}
		return x
	}
	n := documents.Int(v)
	if n >= int64(time.Second) {
		return documents.ShortDuration(time.Duration(n))
	}
	return documents.ShortDuration(time.Duration(n) * time.Second)
}

func phaseLevel(phase string) string {
	switch phase {
	case "converged", "completed", "success", "succeeded":
		return "ok"
	case "failed", "cancelled", "canceled", "rolled_back":
		return "error"
	case "waiting_online", "unknown", "paused", "stuck", "pending", "progressing", "waiting_approval", "waiting_hold":
		return "warn"
	}
	return "info"
}

func rowDeviceID(row map[string]any) string { return fieldStr(row, "deviceId", "device_id") }

func rowName(row map[string]any) string {
	if n := fieldStr(row, "deviceName", "device_name", "name"); n != "" {
		return n
	}
	return rowDeviceID(row)
}

func rowPhase(row map[string]any) string {
	if ph := fieldStr(row, "phase"); ph != "" {
		return ph
	}
	return fieldStr(row, "status")
}

func progressLine(v any) string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return ""
	}
	return documents.ParseOperation(m).Line()
}

func (e *Env) printRolloutSummary(r map[string]any) {
	p := e.palette()
	out := e.stdout
	ref := "rollout/" + orDash(str(r, "id"))
	if n := str(r, "name"); n != "" {
		ref = "rollout/" + n + " (" + str(r, "id") + ")"
	}
	fmt.Fprintln(out, p.Bold(ref))
	st := str(r, "status")
	fmt.Fprintf(out, "Status:    %s\n", p.Level(phaseLevel(st), orDash(st)))
	if pr := fieldStr(r, "pausedReason", "paused_reason"); pr != "" {
		fmt.Fprintf(out, "Paused:    %s\n", pr)
	}
	if s := strategyString(r["strategy"]); s != "" {
		fmt.Fprintf(out, "Strategy:  %s\n", s)
	}
	if t := str(r, "soakEndsAt"); t != "" {
		fmt.Fprintf(out, "Soak:      ends %s\n", t)
	}
	for _, g := range gateLines(r) {
		fmt.Fprintf(out, "Gate:      %s\n", g)
	}
	if c := parseCounts(r); c.ok {
		fmt.Fprintf(out, "Devices:   %s\n", c)
	}
}

// gateLines is what the soak found on the canary, one line per finding. A
// healthy rule or canary has none.
func gateLines(r map[string]any) []string {
	rows, _ := r["gateResults"].([]any)
	var out []string
	for _, v := range rows {
		g, ok := v.(map[string]any)
		if !ok {
			continue
		}
		line := orDash(str(g, "state"))
		if n := firstStr(g, "ruleName", "ruleId"); n != "" {
			line = n + " " + line
		}
		if d := str(g, "deviceId"); d != "" {
			line += " on " + d
		}
		if d := str(g, "detail"); d != "" {
			line += ": " + d
		}
		out = append(out, line)
	}
	return out
}

// rolloutStatusFlags are the flags of `rollout status`.
type rolloutStatusFlags struct {
	df    docFlags
	watch bool
	hf    *heldFlags
}

func (f *rolloutStatusFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.StringVarP(&f.df.output, "output", "o", "", "output: yaml|json")
	fs.BoolVarP(&f.watch, "watch", "w", false, "stream device phase changes until the rollout finishes")
}

func (e *Env) rolloutStatus(ctx context.Context, f *rolloutStatusFlags, rollout string) error {
	df := &f.df
	pos := []string{rollout}
	if f.watch && df.output != "" {
		return usageErr("-o and --watch cannot be combined")
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolveRollout(ctx, c, pos[0])
	if err != nil {
		return err
	}
	if f.watch {
		return e.watchRollout(ctx, c, id)
	}
	r, err := fetchRollout(ctx, c, id)
	if err != nil {
		return err
	}
	rows, err := fetchRolloutDevices(ctx, c, id)
	if err != nil {
		return err
	}
	if df.output != "" {
		list := make([]any, len(rows))
		for i, row := range rows {
			list[i] = row
		}
		return e.printValue(map[string]any{"rollout": r, "devices": list}, df.output)
	}
	e.printRolloutSummary(r)
	if len(rows) == 0 {
		return nil
	}
	p := e.palette()
	fmt.Fprintln(e.stdout)
	table := [][]string{{"DEVICE", "PHASE", "ADMITTED", "CONVERGED", "PROGRESS"}}
	for _, row := range rows {
		ph := orDash(rowPhase(row))
		s := fieldStr(row, "stuckSince", "stuck_since")
		if s != "" {
			ph += " (stuck since " + s + ")"
		}
		prog := progressLine(field(row, "lastProgress", "last_progress"))
		if prog == "" {
			prog = fieldStr(row, "error")
		}
		table = append(table, dashed([]string{rowName(row), ph,
			fieldStr(row, "admittedAt", "admitted_at", "started_at"),
			fieldStr(row, "convergedAt", "converged_at", "completed_at"), prog}))
	}
	if err := ui.Table(e.stdout, 2, table, func(_, col int, cell string) string {
		if col != 1 {
			return cell
		}
		name, rest, stuck := strings.Cut(cell, " (stuck since")
		out := p.Level(phaseLevel(name), name)
		if stuck {
			out += p.Yellow(" (stuck since" + rest)
		}
		return out
	}); err != nil {
		return err
	}
	if refs, req := rolloutHeld(r, rows); len(refs) > 0 {
		fmt.Fprintln(e.stdout)
		return e.heldItems(ctx, c, f.hf, req, refs)
	}
	return nil
}

// rolloutHeld returns the pending items the rollout's devices wait for
// (status waiting_approval) and what the rollout asked those devices to do.
func rolloutHeld(r map[string]any, rows []map[string]any) ([]api.PendingRef, *heldReq) {
	req := &heldReq{what: "rollout " + orDash(firstStr(r, "name", "id")) + " (" + orDash(str(r, "type")) + ")", deviceOf: map[string]string{}}
	class := "" // rows name no class; the rollout type says it (else heldGroup reads the item)
	switch t := str(r, "type"); t {
	case "", "config":
		req.config, class = true, core.ClassConfig
	case "rollback":
		req.match, class = matchOperation("device.control", t), core.ClassCommand
	case "initram_update":
		req.release, req.components, class = true, []string{"initram"}, core.ClassRelease
	case "kernel_update", "modules_update", "system_update":
		req.release, class = true, core.ClassRelease
	}
	var refs []api.PendingRef
	for _, row := range rows {
		pa, _ := field(row, "pending_approval", "pendingApproval").(map[string]any)
		if fieldStr(row, "status") != "waiting_approval" || str(pa, "id") == "" {
			continue
		}
		refs = append(refs, api.PendingRef{ID: str(pa, "id"), Control: str(pa, "control"), Class: orDefault(str(pa, "class"), class)})
		req.deviceOf[str(pa, "id")] = rowDeviceID(row)
	}
	return refs, req
}

// ---- status --watch ----

func terminalStatus(s string) bool {
	switch s {
	case "completed", "failed", "cancelled", "canceled", "rolled_back", "stopped":
		return true
	}
	return false
}

// rolloutWatch prints device phase changes and keeps a counts footer.
type rolloutWatch struct {
	e      *Env
	p      documents.Palette
	tty    bool
	names  map[string]string
	phases map[string]string
	status string
	paused string
	footer string
	soak   string
	gates  map[string]bool
}

func (w *rolloutWatch) stamp() string { return w.e.now().Format(time.RFC3339) }

func (w *rolloutWatch) println(s string) {
	if w.tty && w.footer != "" {
		fmt.Fprint(w.e.stdout, "\r\x1b[K"+s+"\n"+w.footer)
		return
	}
	fmt.Fprintln(w.e.stdout, s)
}

func (w *rolloutWatch) setFooter(c rolloutCounts) {
	if !c.ok {
		return
	}
	f := c.String()
	if f == w.footer {
		return
	}
	w.footer = f
	if w.tty {
		fmt.Fprint(w.e.stdout, "\r\x1b[K"+f)
		return
	}
	fmt.Fprintf(w.e.stdout, "%s  %-20s %s\n", w.stamp(), "counts", f)
}

func (w *rolloutWatch) done() {
	if w.tty && w.footer != "" {
		fmt.Fprintln(w.e.stdout)
	}
}

// device handles one device update; seed=true records without printing.
func (w *rolloutWatch) device(m map[string]any, seed bool) {
	id := rowDeviceID(m)
	if id == "" {
		return
	}
	if n := fieldStr(m, "deviceName", "device_name", "name"); n != "" {
		w.names[id] = n
	}
	phase := rowPhase(m)
	if phase == "" {
		return
	}
	prev, seen := w.phases[id]
	if seen && prev == phase {
		return
	}
	w.phases[id] = phase
	if seed {
		return
	}
	name := w.names[id]
	if name == "" {
		name = id
	}
	change := phase
	if prev != "" {
		change = prev + " -> " + phase
	}
	line := fmt.Sprintf("%s  %-20s %s", w.stamp(), name, w.p.Level(phaseLevel(phase), change))
	prog := progressLine(field(m, "progress", "lastProgress", "last_progress"))
	if prog == "" {
		prog = fieldStr(m, "error")
	}
	if prog != "" {
		line += "  " + prog
	}
	if pa, _ := field(m, "pending_approval", "pendingApproval").(map[string]any); fieldStr(m, "status") == "waiting_approval" && str(pa, "id") != "" {
		_, name := splitControl(str(pa, "control"))
		line += fmt.Sprintf("  held for approval: %s approve sign %s --name %s", w.e.name(), inert(str(pa, "id")), inert(name))
	}
	w.println(line)
}

// rollout handles a rollout update and reports whether it is terminal.
func (w *rolloutWatch) rollout(m map[string]any, seed bool) bool {
	st := str(m, "status")
	pr := fieldStr(m, "pausedReason", "paused_reason")
	if st != "" && st != w.status {
		if !seed && w.status != "" {
			line := fmt.Sprintf("%s  %-20s %s", w.stamp(), "rollout", w.p.Level(phaseLevel(st), w.status+" -> "+st))
			if pr != "" && st == "paused" {
				line += "  " + pr
			}
			w.println(line)
		}
		w.status = st
	}
	w.paused = pr
	w.soaking(m, seed)
	w.setFooter(parseCounts(m))
	return terminalStatus(w.status)
}

// soaking prints when the soak starts and each new gate finding.
func (w *rolloutWatch) soaking(m map[string]any, seed bool) {
	if t := str(m, "soakEndsAt"); t != "" && t != w.soak {
		w.soak = t
		if !seed {
			w.println(fmt.Sprintf("%s  %-20s canary soaking until %s", w.stamp(), "rollout", t))
		}
	}
	for _, g := range gateLines(m) {
		if w.gates[g] {
			continue
		}
		w.gates[g] = true
		if !seed {
			w.println(fmt.Sprintf("%s  %-20s %s", w.stamp(), "gate", g))
		}
	}
}

func (w *rolloutWatch) finish() error {
	w.done()
	switch w.status {
	case "completed":
		fmt.Fprintln(w.e.stderr, "Rollout completed.")
		return nil
	}
	msg := "rollout " + w.status
	if w.paused != "" {
		msg += ": " + w.paused
	}
	return errors.New(msg)
}

// resync loads the REST view and prints what changed since the last one.
func (w *rolloutWatch) resync(ctx context.Context, c *api.Client, id string, seed bool) (bool, error) {
	r, err := fetchRollout(ctx, c, id)
	if err != nil {
		return false, err
	}
	rows, err := fetchRolloutDevices(ctx, c, id)
	if err != nil && !api.IsStatus(err, http.StatusNotFound) {
		return false, err
	}
	for _, row := range rows {
		w.device(row, seed)
	}
	return w.rollout(r, seed), nil
}

func (e *Env) isTTY() bool {
	f, ok := e.stdout.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (e *Env) watchRollout(ctx context.Context, c *api.Client, id string) error {
	w := &rolloutWatch{e: e, p: e.palette(), tty: e.isTTY(), names: map[string]string{}, phases: map[string]string{}, gates: map[string]bool{}}
	r, err := fetchRollout(ctx, c, id)
	if err != nil {
		return err
	}
	e.printRolloutSummary(r)
	rows, err := fetchRolloutDevices(ctx, c, id)
	if err != nil {
		return err
	}
	for _, row := range rows {
		w.device(row, true)
	}
	w.status = str(r, "status")
	w.paused = fieldStr(r, "pausedReason", "paused_reason")
	w.soaking(r, true)
	if terminalStatus(w.status) {
		return w.finish()
	}
	if c := parseCounts(r); c.ok {
		w.footer = c.String() // already shown in the summary
		if w.tty {
			fmt.Fprint(e.stdout, w.footer)
		}
	}
	fmt.Fprintf(e.stderr, "Watching rollout %s (Ctrl-C to stop)\n", id)

	failures := 0
	for {
		body, _, err := c.Stream(ctx, &api.Request{
			Method: http.MethodGet, Path: rolloutPath(id, "stream"),
			Header: http.Header{"Accept": {"text/event-stream"}, "Cache-Control": {"no-cache"}},
		})
		if err != nil {
			if ctx.Err() != nil {
				w.done()
				return nil
			}
			var ae *api.Error
			if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed) {
				fmt.Fprintln(e.stderr, e.name()+": this server does not stream rollouts; polling instead")
				return e.pollRollout(ctx, c, id, w)
			}
			if errors.As(err, &ae) && ae.Status < 500 && ae.Status != http.StatusTooManyRequests {
				w.done()
				return docAPIError(err, "watch rollout "+id)
			}
			failures++
			if failures > rolloutMaxRetries {
				w.done()
				return docAPIError(err, "watch rollout "+id)
			}
			if !sleepCtx(ctx, rolloutRetryDelay) {
				w.done()
				return nil
			}
			continue
		}
		terminal, gotEvent := false, false
		stop := context.AfterFunc(ctx, func() { _ = body.Close() })
		rerr := documents.ReadSSE(body, func(ev documents.Event) bool {
			switch ev.Name {
			case "keepalive", "ping":
				return true
			}
			m, err := documents.DecodeJSON([]byte(ev.Data))
			if err != nil {
				return true
			}
			gotEvent = true
			switch ev.Name {
			case "device":
				w.device(m, false)
			case "rollout":
				terminal = w.rollout(m, false)
			default:
				if rowDeviceID(m) != "" {
					w.device(m, false)
				} else {
					terminal = w.rollout(m, false)
				}
			}
			return !terminal
		})
		stop()
		_ = body.Close()
		if terminal {
			return w.finish()
		}
		if ctx.Err() != nil {
			w.done()
			return nil
		}
		if gotEvent {
			failures = 0
		}
		failures++
		if failures > rolloutMaxRetries {
			w.done()
			if rerr != nil {
				return fmt.Errorf("watch rollout %s: %w", id, rerr)
			}
			return errors.New("the server keeps closing the rollout stream")
		}
		if !sleepCtx(ctx, rolloutRetryDelay) {
			w.done()
			return nil
		}
		// Catch up on anything missed while disconnected.
		term, err := w.resync(ctx, c, id, false)
		if err != nil {
			if ctx.Err() != nil {
				w.done()
				return nil
			}
			fmt.Fprintln(e.stderr, e.name()+":", err)
			continue
		}
		if term {
			return w.finish()
		}
	}
}

func (e *Env) pollRollout(ctx context.Context, c *api.Client, id string, w *rolloutWatch) error {
	for {
		if !sleepCtx(ctx, rolloutPollInterval) {
			w.done()
			return nil
		}
		term, err := w.resync(ctx, c, id, false)
		if err != nil {
			if ctx.Err() != nil {
				w.done()
				return nil
			}
			w.done()
			return err
		}
		if term {
			return w.finish()
		}
	}
}

// ---- pause / resume / cancel / rollback ----

// rolloutActionFlags are the flags of rollout pause|resume|cancel|rollback.
type rolloutActionFlags struct {
	df  docFlags
	yes bool
}

func (f *rolloutActionFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.BoolVar(&f.yes, "yes", false, "do not ask for confirmation (cancel and rollback ask)")
}

func (e *Env) rolloutAction(ctx context.Context, action string, f *rolloutActionFlags, rollout string) error {
	df := &f.df
	pos := []string{rollout}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolveRollout(ctx, c, pos[0])
	if err != nil {
		return err
	}
	ref := "rollout/" + pos[0]
	if !f.yes {
		switch action {
		case "cancel":
			if !confirm(e, "Cancel "+ref+"? Devices not yet admitted will not receive it. [y/N] ") {
				fmt.Fprintln(e.stderr, "Not changed.")
				return nil
			}
		case "rollback":
			if !confirm(e, "Roll back "+ref+"? Every admitted device returns to its previous configuration. [y/N] ") {
				fmt.Fprintln(e.stderr, "Not changed.")
				return nil
			}
		}
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: rolloutPath(id, action)})
	if err != nil && action == "cancel" && (api.IsStatus(err, http.StatusNotFound) || api.IsStatus(err, http.StatusMethodNotAllowed)) {
		// Backends before the scheduler only have /stop.
		resp, err = c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: rolloutPath(id, "stop")})
	}
	if err != nil {
		if api.IsStatus(err, http.StatusConflict) {
			var ae *api.Error
			errors.As(err, &ae)
			return &exitErr{code: exitConflict, err: fmt.Errorf("conflict: cannot %s %s: %s", action, ref, ae.Message)}
		}
		return docAPIError(err, action+" "+ref)
	}
	verb := map[string]string{"pause": "paused", "resume": "resumed", "cancel": "cancelled", "rollback": "rolling back"}[action]
	line := ref + " " + verb
	if m, err := documents.DecodeJSON(api.Unwrap(resp.Body)); err == nil {
		if st := str(m, "status"); st != "" {
			line += " (status " + st + ")"
		}
	}
	fmt.Fprintln(e.stdout, line)
	return nil
}

// printProgress writes state.progress operation lines for `admrl watch device`.
func (e *Env) printProgress(ops []documents.Operation, p documents.Palette) {
	for _, o := range ops {
		lvl := "info"
		switch o.Phase {
		case "done":
			lvl = "ok"
		case "failed":
			lvl = "error"
		case "paused":
			lvl = "warn"
		}
		fmt.Fprintf(e.stdout, "%s  %-15s %s\n", e.now().Format(time.RFC3339), "Progress", p.Level(lvl, o.Line()))
	}
}
