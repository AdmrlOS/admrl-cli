package cli

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testRollout = "70110070-0000-4000-8000-0000000000a1"
	testConfig  = "c0f19000-0000-4000-8000-000000000007"
	testDevice2 = "6a0d8c6e-5b7f-4c41-9d0e-00000000000b"
)

func writeFleetFile(t *testing.T, version string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fleet.yaml")
	doc := `apiVersion: admrl.co/v1
kind: Fleet
metadata:
  id: ` + testFleet + `
  name: prod
spec:
  configuration:
    id: ` + testConfig + `
    version: ` + version + `
`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRolloutCreate(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/rollouts", 201, map[string]any{"message": "Rollout created",
		"data": map[string]any{"id": testRollout, "status": "in_progress"}})
	f := writeFleetFile(t, "7")

	code, out, e := cli(t, "rollout", "create", "-f", f, "--canary", "2", "--max-in-flight", "10",
		"--max-unavailable", "1", "--failure-threshold", "0.25", "--progress-deadline", "45m", "--name", "cfg7")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, e)
	}
	if !strings.Contains(out, "rollout/"+testRollout+" created for fleet/prod (configuration "+testConfig+" v7, in_progress)") ||
		!strings.Contains(out, "strategy: canary 2, max in flight 10, max unavailable 1, failure threshold 25%, progress deadline 45m") {
		t.Fatalf("out:\n%s", out)
	}
	r := d.one("POST", "/v1/rollouts")
	assertCommon(t, r)
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	b := bodyJSON(t, r.Body)
	if b["name"] != "cfg7" || b["type"] != "config" || b["batch_size"] != float64(10) {
		t.Errorf("body = %v", b)
	}
	if ids, _ := b["fleet_ids"].([]any); len(ids) != 1 || ids[0] != testFleet {
		t.Errorf("fleet_ids = %v", b["fleet_ids"])
	}
	cs, _ := b["config_spec"].(map[string]any)
	if cs["config_id"] != testConfig || cs["config_version"] != float64(7) {
		t.Errorf("config_spec = %v", cs)
	}
	st, _ := b["strategy"].(map[string]any)
	want := map[string]any{"canary": float64(2), "maxInFlight": float64(10), "maxUnavailable": float64(1),
		"failureThreshold": 0.25, "progressDeadline": "45m0s", "progressDeadlineSeconds": float64(2700)}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("strategy.%s = %v, want %v", k, st[k], v)
		}
	}

	// Defaults (ADDENDUM-A §A4.2) and a derived name.
	if code, _, e := cli(t, "rollout", "create", "-f", f); code != 0 {
		t.Fatalf("defaults: %d %s", code, e)
	}
	rs := d.requests("POST", "/v1/rollouts")
	b = bodyJSON(t, rs[len(rs)-1].Body)
	st, _ = b["strategy"].(map[string]any)
	if st["canary"] != float64(1) || st["maxInFlight"] != float64(50) || st["maxUnavailable"] != float64(2) ||
		st["failureThreshold"] != 0.1 || st["progressDeadline"] != "30m0s" || b["batch_size"] != float64(50) {
		t.Errorf("default strategy = %v batch_size=%v", st, b["batch_size"])
	}
	if b["name"] != "fleet/prod configuration v7" {
		t.Errorf("derived name = %v", b["name"])
	}

	if _, ok := st["soak"]; ok {
		t.Errorf("a soak nobody asked for: %v", st)
	}

	// A server that ignores the soak is an error, not a silent plain rollout.
	if code, _, e := cli(t, "rollout", "create", "-f", f, "--soak", "15m"); code != 1 || !strings.Contains(e, "does not support --soak") {
		t.Errorf("ignored soak: %d %s", code, e)
	}

	// A soak with gates.
	d.json("POST /v1/rollouts", 201, map[string]any{"message": "Rollout created",
		"data": map[string]any{"id": testRollout, "status": "in_progress", "strategy": map[string]any{"canary": 1, "soak": "15m0s"}}})
	code, out, e = cli(t, "rollout", "create", "-f", f, "--soak", "15m", "--gate", "r1", "--gate", "r2", "--on-gate-failure", "rollback")
	if code != 0 || !strings.Contains(out, "progress deadline 30m, soak 15m, gates 2 (on failure rollback)") {
		t.Fatalf("soak: %d %s\n%s", code, e, out)
	}
	rs = d.requests("POST", "/v1/rollouts")
	st, _ = bodyJSON(t, rs[len(rs)-1].Body)["strategy"].(map[string]any)
	if g, _ := st["gates"].([]any); st["soak"] != "15m0s" || len(g) != 2 || g[1] != "r2" || st["onGateFailure"] != "rollback" {
		t.Errorf("soak strategy = %v", st)
	}

	// --watch follows the created rollout.
	d.json("GET /v1/rollouts/"+testRollout, 200, rolloutBody("completed", nil))
	d.rolloutDevices()
	if code, out, e := cli(t, "rollout", "create", "-f", f, "--watch"); code != 0 || !strings.Contains(out, "Status:    completed") || !strings.Contains(e, "Rollout completed.") {
		t.Fatalf("create --watch: %d\n%s\n%s", code, out, e)
	}
}

func TestRolloutCreateErrors(t *testing.T) {
	d := newDocAPI(t)
	f := writeFleetFile(t, "7")
	for _, args := range [][]string{
		{"rollout", "create", "-f", f, "--failure-threshold", "1.5"},
		{"rollout", "create", "-f", f, "--max-in-flight", "0"},
		{"rollout", "create", "-f", f, "--progress-deadline", "0s"},
		{"rollout", "create", "-f", f, "--soak", "-1m"},
		{"rollout", "create", "-f", f, "--soak", "15m", "--canary", "0"},
		{"rollout", "create", "-f", f, "--gate", "r1"},
		{"rollout", "create", "-f", f, "--soak", "15m", "--on-gate-failure", "pause"},
		{"rollout", "create", "-f", f, "--soak", "15m", "--gate", "r1", "--on-gate-failure", "explode"},
		{"rollout", "create", "-f", f, "--rollback", "system", "--soak", "15m", "--gate", "r1", "--on-gate-failure", "rollback"},
		{"rollout", "create", "-f", writeFleetFile(t, "latest")},
		{"rollout", "create"},
		{"rollout", "frobnicate"},
	} {
		if code, _, e := cli(t, args...); code != 2 {
			t.Errorf("%v: exit %d (%s), want 2", args, code, e)
		}
	}
	dev := filepath.Join(t.TempDir(), "dev.yaml")
	_ = os.WriteFile(dev, []byte("apiVersion: admrl.co/v1\nkind: Device\nmetadata: {id: "+testDevice+"}\n"), 0o600)
	if code, _, e := cli(t, "rollout", "create", "-f", dev); code != 2 || !strings.Contains(e, "Fleet documents") {
		t.Errorf("device doc: %d %s", code, e)
	}
	if n := len(d.requests("POST", "/v1/rollouts")); n != 0 {
		t.Fatalf("%d POSTs on usage errors", n)
	}

	d.json("POST /v1/rollouts", 409, map[string]any{"message": "a rollout is already running for this fleet"})
	if code, _, e := cli(t, "rollout", "create", "-f", f); code != 3 || !strings.Contains(e, "already running") {
		t.Errorf("409: %d %s", code, e)
	}
	d.json("POST /v1/rollouts", 400, map[string]any{"message": "invalid configuration or version: not found"})
	if code, _, e := cli(t, "rollout", "create", "-f", f); code != 1 || !strings.Contains(e, "invalid configuration") {
		t.Errorf("400: %d %s", code, e)
	}
	d.json("POST /v1/rollouts", 202, map[string]any{"message": "Rollout created but failed to start.", "data": map[string]any{"id": testRollout}})
	code, out, e := cli(t, "rollout", "create", "-f", f)
	if code != 1 || !strings.Contains(out, "rollout/"+testRollout+" created") || !strings.Contains(e, "did not start (Rollout created but failed to start.)") {
		t.Errorf("202: %d %s %s", code, out, e)
	}
}

func TestRolloutCreateDryRunAndConfigByName(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"message": "ok", "data": []any{map[string]any{"id": testConfig, "name": "web"}}})
	d.json("POST /v1/fleets/"+testFleet+"/document:render", 200, map[string]any{"revision": "r2",
		"devices": []any{map[string]any{"deviceId": testDevice, "name": "edge-1",
			"diff": []any{map[string]any{"path": "workload.image", "from": "app:1", "to": "app:2"}}}}})
	p := filepath.Join(t.TempDir(), "fleet.yaml")
	_ = os.WriteFile(p, []byte("apiVersion: admrl.co/v1\nkind: Fleet\nmetadata: {id: "+testFleet+", name: prod}\nspec:\n  configuration: {id: web, version: 3}\n"), 0o600)
	code, out, e := cli(t, "rollout", "create", "-f", p, "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d %s", code, e)
	}
	if !strings.Contains(out, "fleet/prod (rollout preview) (revision r2)") || !strings.Contains(out, "device/edge-1:") ||
		!strings.Contains(out, "~ workload.image: app:1 -> app:2") || !strings.Contains(out, "configuration "+testConfig+" v3") {
		t.Fatalf("out:\n%s", out)
	}
	if q := d.one("GET", "/v1/configurations").Query; !strings.Contains(q, "name=web") {
		t.Errorf("config lookup query %q", q)
	}
	if q := d.one("POST", "/v1/fleets/"+testFleet+"/document:render").Query; q != "dryRun=1" {
		t.Errorf("render query %q", q)
	}
	if n := len(d.requests("POST", "/v1/rollouts")); n != 0 {
		t.Fatalf("dry run created %d rollouts", n)
	}
}

func rolloutBody(status string, counts map[string]any) map[string]any {
	r := map[string]any{"id": testRollout, "name": "cfg7", "status": status,
		"strategy": map[string]any{"canary": 1, "maxInFlight": 50, "maxUnavailable": 2, "failureThreshold": 0.1, "progressDeadline": "30m0s"}}
	if counts != nil {
		r["counts"] = counts
	}
	return map[string]any{"message": "ok", "data": r}
}

func (d *docAPI) rolloutDevices(rows ...map[string]any) {
	list := make([]any, len(rows))
	for i, r := range rows {
		list[i] = r
	}
	d.json("GET /v1/rollouts/"+testRollout+"/devices", 200, map[string]any{"success": true, "message": "ok", "data": list,
		"pagination": map[string]any{"page": 1, "totalPages": 1}})
}

func TestRolloutStatus(t *testing.T) {
	d := newDocAPI(t)
	r := rolloutBody("paused", map[string]any{"targets": 10, "admitted": 4, "inFlight": 1, "converged": 2, "failed": 1, "stuck": 1, "pendingReconnect": 5})
	r["data"].(map[string]any)["pausedReason"] = "failure threshold exceeded (1/4)"
	d.json("GET /v1/rollouts/"+testRollout, 200, r)
	d.rolloutDevices(
		map[string]any{"device_id": testDevice, "device_name": "edge-1", "status": "in_progress", "phase": "pulling_image",
			"admittedAt": "2026-10-05T01:00:00Z", "lastProgress": map[string]any{"kind": "image_pull", "phase": "running",
				"bytesDone": 410, "bytesTotal": 1000, "itemsDone": 3, "itemsTotal": 5, "rateBps": 12000000, "etaSeconds": 20},
			"stuckSince": "2026-10-05T01:30:00Z"},
		map[string]any{"device_id": testDevice2, "device_name": "edge-2", "status": "failed", "phase": "failed", "error": "CRASHING"},
	)
	code, out, e := cli(t, "rollout", "status", testRollout)
	if code != 0 {
		t.Fatalf("exit %d %s", code, e)
	}
	for _, want := range []string{
		"rollout/cfg7 (" + testRollout + ")",
		"Status:    paused",
		"Paused:    failure threshold exceeded (1/4)",
		"Strategy:  canary 1, max in flight 50, max unavailable 2, failure threshold 10%, progress deadline 30m",
		"Devices:   converged 2/10, admitted 4, in flight 1, failed 1, stuck 1, pending reconnect 5",
		"edge-1  pulling_image (stuck since 2026-10-05T01:30:00Z)  2026-10-05T01:00:00Z",
		"image_pull  41%  12 MB/s  eta 20s  layer 3/5",
		"edge-2  failed",
		"CRASHING",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	assertCommon(t, d.one("GET", "/v1/rollouts/"+testRollout))
	if q := d.one("GET", "/v1/rollouts/"+testRollout+"/devices").Query; !strings.Contains(q, "page=1") || !strings.Contains(q, "limit=100") {
		t.Errorf("devices query %q", q)
	}

	code, out, _ = cli(t, "rollout", "status", testRollout, "-o", "json")
	if code != 0 || !strings.Contains(out, `"pausedReason": "failure threshold exceeded (1/4)"`) || !strings.Contains(out, `"devices": [`) {
		t.Fatalf("-o json: %d\n%s", code, out)
	}

	// Older backend: stats instead of counts, no strategy.
	d.json("GET /v1/rollouts/"+testRollout, 200, map[string]any{"message": "ok", "data": map[string]any{"id": testRollout,
		"status": "in_progress", "stats": map[string]any{"total": 4, "success": 1, "failed": 0, "pending": 2, "active": 1}}})
	code, out, _ = cli(t, "rollout", "status", testRollout)
	if code != 0 || !strings.Contains(out, "converged 1/4") || strings.Contains(out, "Strategy:") {
		t.Fatalf("legacy: %d\n%s", code, out)
	}

	d.json("GET /v1/rollouts/"+testRollout, 404, map[string]any{"message": "rollout not found"})
	if code, _, e := cli(t, "rollout", "status", testRollout); code != 1 || !strings.Contains(e, "not found") {
		t.Fatalf("404: %d %s", code, e)
	}
}

func sseHandler(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, ": keepalive\n\n")
		fl.Flush()
		for _, ev := range events {
			_, _ = io.WriteString(w, ev+"\n\n")
			fl.Flush()
		}
	}
}

func fastRolloutRetries(t *testing.T) {
	d, p, n := rolloutRetryDelay, rolloutPollInterval, rolloutMaxRetries
	rolloutRetryDelay, rolloutPollInterval, rolloutMaxRetries = 5*time.Millisecond, 5*time.Millisecond, 3
	t.Cleanup(func() { rolloutRetryDelay, rolloutPollInterval, rolloutMaxRetries = d, p, n })
}

func TestRolloutStatusWatch(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/rollouts/"+testRollout, 200, rolloutBody("in_progress",
		map[string]any{"targets": 2, "admitted": 1, "inFlight": 1, "converged": 0, "failed": 0, "stuck": 0, "pendingReconnect": 1}))
	d.rolloutDevices(
		map[string]any{"device_id": testDevice, "device_name": "edge-1", "phase": "assigned"},
		map[string]any{"device_id": testDevice2, "device_name": "edge-2", "phase": "waiting_online"},
	)
	d.on("GET /v1/rollouts/"+testRollout+"/stream", sseHandler(
		`event: device
data: {"deviceId":"`+testDevice+`","phase":"pulling_image","progress":{"kind":"image_pull","phase":"running","bytesDone":410,"bytesTotal":1000,"itemsDone":3,"itemsTotal":5,"rateBps":12000000,"etaSeconds":20}}`,
		// Same phase, new progress: no line (one line per phase change).
		`event: device
data: {"deviceId":"`+testDevice+`","phase":"pulling_image","progress":{"kind":"image_pull","bytesDone":800,"bytesTotal":1000}}`,
		`event: rollout
data: {"counts":{"targets":2,"admitted":2,"inFlight":2,"converged":0,"failed":0,"stuck":0,"pendingReconnect":0},"status":"in_progress"}`,
		`event: device
data: {"deviceId":"`+testDevice2+`","phase":"assigned"}`,
		`event: device
data: {"deviceId":"`+testDevice+`","phase":"converged"}`,
		`event: device
data: {"deviceId":"`+testDevice2+`","phase":"converged"}`,
		`event: rollout
data: {"counts":{"targets":2,"admitted":2,"inFlight":0,"converged":2,"failed":0,"stuck":0,"pendingReconnect":0},"status":"completed"}`,
		`event: device
data: {"deviceId":"`+testDevice+`","phase":"failed"}`,
	))
	code, out, e := cli(t, "rollout", "status", testRollout, "--watch")
	if code != 0 || !strings.Contains(e, "Rollout completed.") {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, e)
	}
	var events []string
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 20 && l[4] == '-' && l[10] == 'T' { // timestamped lines
			_, rest, _ := strings.Cut(l, "  ")
			events = append(events, rest)
		}
	}
	want := []string{
		"edge-1               assigned -> pulling_image  image_pull  41%  12 MB/s  eta 20s  layer 3/5",
		"counts               converged 0/2, admitted 2, in flight 2, failed 0, stuck 0, pending reconnect 0",
		"edge-2               waiting_online -> assigned",
		"edge-1               pulling_image -> converged",
		"edge-2               assigned -> converged",
		"rollout              in_progress -> completed",
		"counts               converged 2/2, admitted 2, in flight 0, failed 0, stuck 0, pending reconnect 0",
	}
	if len(events) != len(want) {
		t.Fatalf("got %d event lines, want %d:\n%s", len(events), len(want), strings.Join(events, "\n"))
	}
	for i := range want {
		if events[i] != want[i] {
			t.Errorf("line %d\n got %q\nwant %q", i, events[i], want[i])
		}
	}
	if !strings.Contains(out, "Devices:   converged 0/2") {
		t.Errorf("summary missing:\n%s", out)
	}
	r := d.one("GET", "/v1/rollouts/"+testRollout+"/stream")
	assertCommon(t, r)
	if r.Header.Get("Accept") != "text/event-stream" {
		t.Errorf("Accept = %q", r.Header.Get("Accept"))
	}
}

func TestRolloutSoakIsShown(t *testing.T) {
	d := newDocAPI(t)
	r := rolloutBody("paused", nil)
	m := r["data"].(map[string]any)
	m["pausedReason"], m["soakEndsAt"] = "gate_failed", "2026-10-05T01:15:00Z"
	m["strategy"].(map[string]any)["soak"], m["strategy"].(map[string]any)["gates"] = "15m0s", []any{"r1"}
	m["gateResults"] = []any{map[string]any{"ruleId": "r1", "ruleName": "High CPU", "deviceId": testDevice, "state": "firing", "detail": "97 > 90"}}
	d.json("GET /v1/rollouts/"+testRollout, 200, r)
	d.rolloutDevices()
	code, out, e := cli(t, "rollout", "status", testRollout)
	for _, want := range []string{"Paused:    gate_failed", "soak 15m, gates 1 (on failure pause)",
		"Soak:      ends 2026-10-05T01:15:00Z", "Gate:      High CPU firing on " + testDevice + ": 97 > 90"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("exit %d %s: missing %q in:\n%s", code, e, want, out)
		}
	}

	// --watch prints the soak and each finding once.
	d.json("GET /v1/rollouts/"+testRollout, 200, rolloutBody("in_progress", nil))
	gate := `"soakEndsAt":"2026-10-05T01:15:00Z","gateResults":[{"ruleId":"r1","ruleName":"High CPU","deviceId":"d1","state":"firing"}]`
	d.on("GET /v1/rollouts/"+testRollout+"/stream", sseHandler(
		"event: rollout\ndata: {\"status\":\"in_progress\",\"soakEndsAt\":\"2026-10-05T01:15:00Z\"}",
		"event: rollout\ndata: {\"status\":\"paused\",\"pausedReason\":\"gate_failed\","+gate+"}",
		"event: rollout\ndata: {\"status\":\"cancelled\","+gate+"}"))
	_, out, _ = cli(t, "rollout", "status", testRollout, "--watch")
	if strings.Count(out, "canary soaking until 2026-10-05T01:15:00Z") != 1 || strings.Count(out, "High CPU firing on d1") != 1 {
		t.Errorf("watch:\n%s", out)
	}
}

func TestRolloutWatchEndings(t *testing.T) {
	fastRolloutRetries(t)
	d := newDocAPI(t)
	d.rolloutDevices(map[string]any{"device_id": testDevice, "device_name": "edge-1", "phase": "assigned"})

	// Already finished: no stream.
	d.json("GET /v1/rollouts/"+testRollout, 200, rolloutBody("completed", nil))
	if code, _, e := cli(t, "rollout", "status", testRollout, "--watch"); code != 0 {
		t.Fatalf("completed: %d %s", code, e)
	}
	if n := len(d.requests("GET", "/v1/rollouts/"+testRollout+"/stream")); n != 0 {
		t.Fatalf("streamed a finished rollout")
	}

	// Cancelled while watching: exit 1.
	d.json("GET /v1/rollouts/"+testRollout, 200, rolloutBody("in_progress", nil))
	d.on("GET /v1/rollouts/"+testRollout+"/stream", sseHandler(`event: rollout
data: {"status":"cancelled"}`))
	if code, _, e := cli(t, "rollout", "status", testRollout, "--watch"); code != 1 || !strings.Contains(e, "rollout cancelled") {
		t.Fatalf("cancelled: %d %s", code, e)
	}

	// Stream ends without a terminal event: reconnect resyncs over REST,
	// prints the missed phase change and finishes.
	var calls atomic.Int32
	d.on("GET /v1/rollouts/"+testRollout, func(w http.ResponseWriter, r *http.Request) {
		st := "in_progress"
		if calls.Add(1) > 1 {
			st = "completed"
			d.rolloutDevices(map[string]any{"device_id": testDevice, "device_name": "edge-1", "phase": "converged"})
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"message":"ok","data":{"id":"`+testRollout+`","status":"`+st+`"}}`)
	})
	d.on("GET /v1/rollouts/"+testRollout+"/stream", sseHandler())
	code, out, e := cli(t, "rollout", "status", testRollout, "--watch")
	if code != 0 || !strings.Contains(out, "edge-1               assigned -> converged") || !strings.Contains(out, "in_progress -> completed") {
		t.Fatalf("reconnect: %d\n%s\n%s", code, out, e)
	}

	// Old backend without /stream: poll the REST view.
	calls.Store(0)
	d.rolloutDevices(map[string]any{"device_id": testDevice, "device_name": "edge-1", "phase": "assigned"})
	d.json("GET /v1/rollouts/"+testRollout+"/stream", 404, map[string]any{"message": "no route"})
	code, out, e = cli(t, "rollout", "status", testRollout, "--watch")
	if code != 0 || !strings.Contains(e, "polling instead") || !strings.Contains(out, "assigned -> converged") {
		t.Fatalf("poll: %d\n%s\n%s", code, out, e)
	}

	// Stream refused with 403: no retries.
	calls.Store(0)
	d.json("GET /v1/rollouts/"+testRollout+"/stream", 403, map[string]any{"message": "forbidden"})
	before := len(d.requests("GET", "/v1/rollouts/"+testRollout+"/stream"))
	if code, _, e := cli(t, "rollout", "status", testRollout, "--watch"); code != 1 || !strings.Contains(e, "permission denied") {
		t.Fatalf("403: %d %s", code, e)
	}
	if n := len(d.requests("GET", "/v1/rollouts/"+testRollout+"/stream")) - before; n != 1 {
		t.Fatalf("403 retried %d times", n)
	}

	// Server errors are retried, then reported.
	calls.Store(0)
	d.json("GET /v1/rollouts/"+testRollout+"/stream", 503, map[string]any{"message": "unavailable"})
	before = len(d.requests("GET", "/v1/rollouts/"+testRollout+"/stream"))
	if code, _, e := cli(t, "rollout", "status", testRollout, "--watch"); code != 1 || !strings.Contains(e, "unavailable") {
		t.Fatalf("503: %d %s", code, e)
	}
	if n := len(d.requests("GET", "/v1/rollouts/"+testRollout+"/stream")) - before; n != rolloutMaxRetries+1 {
		t.Fatalf("503 tried %d times, want %d", n, rolloutMaxRetries+1)
	}
}

func TestRolloutActions(t *testing.T) {
	d := newDocAPI(t)
	for _, a := range []string{"pause", "resume", "cancel", "rollback"} {
		d.json("POST /v1/rollouts/"+testRollout+"/"+a, 200, map[string]any{"message": "ok", "data": map[string]any{"id": testRollout, "status": a + "d"}})
	}
	for _, a := range []string{"pause", "resume"} {
		code, out, e := cli(t, "rollout", a, testRollout)
		if code != 0 || !strings.Contains(out, "rollout/"+testRollout) {
			t.Fatalf("%s: %d %s %s", a, code, out, e)
		}
		r := d.one("POST", "/v1/rollouts/"+testRollout+"/"+a)
		assertCommon(t, r)
		if r.Body != "" {
			t.Errorf("%s body = %q", a, r.Body)
		}
	}
	if _, out, _ := cli(t, "rollout", "pause", testRollout); !strings.Contains(out, "paused (status paused)") {
		t.Errorf("pause out %q", out)
	}

	// cancel/rollback ask first; empty stdin declines.
	for _, a := range []string{"cancel", "rollback"} {
		code, _, e := cli(t, "rollout", a, testRollout)
		if code != 0 || !strings.Contains(e, "Not changed.") {
			t.Fatalf("%s decline: %d %s", a, code, e)
		}
		if n := len(d.requests("POST", "/v1/rollouts/"+testRollout+"/"+a)); n != 0 {
			t.Fatalf("%s sent without confirmation", a)
		}
		if code, out, e := cli(t, "rollout", a, testRollout, "--yes"); code != 0 || !strings.Contains(out, testRollout) {
			t.Fatalf("%s --yes: %d %s %s", a, code, out, e)
		}
		d.one("POST", "/v1/rollouts/"+testRollout+"/"+a)
	}

	// By name.
	d.json("GET /v1/rollouts", 200, map[string]any{"code": 200, "msg": "Success",
		"data": []any{map[string]any{"id": testRollout, "name": "cfg7"}}, "pagination": map[string]any{"totalPages": 1}})
	if code, out, e := cli(t, "rollout", "resume", "cfg7"); code != 0 || !strings.Contains(out, "rollout/cfg7 resumed") {
		t.Fatalf("by name: %d %s %s", code, out, e)
	}
	if q := d.one("GET", "/v1/rollouts").Query; !strings.Contains(q, "name=cfg7") {
		t.Errorf("lookup query %q", q)
	}

	// 409 -> exit 3.
	d.json("POST /v1/rollouts/"+testRollout+"/resume", 409, map[string]any{"message": "rollout is completed"})
	if code, _, e := cli(t, "rollout", "resume", testRollout); code != 3 || !strings.Contains(e, "cannot resume") || !strings.Contains(e, "rollout is completed") {
		t.Fatalf("409: %d %s", code, e)
	}

	// cancel falls back to /stop on a backend without /cancel.
	d.json("POST /v1/rollouts/"+testRollout+"/cancel", 404, map[string]any{"message": "no route"})
	d.json("POST /v1/rollouts/"+testRollout+"/stop", 200, map[string]any{"message": "stopped"})
	if code, out, e := cli(t, "rollout", "cancel", testRollout, "--yes"); code != 0 || !strings.Contains(out, "cancelled") {
		t.Fatalf("stop fallback: %d %s %s", code, out, e)
	}
	d.one("POST", "/v1/rollouts/"+testRollout+"/stop")

	if code, _, _ := cli(t, "rollout", "pause"); code != 2 {
		t.Fatalf("missing id: exit %d", code)
	}
}

func TestWatchDeviceProgress(t *testing.T) {
	d := newDocAPI(t)
	op := func(done, rate int, phase string) string {
		return `{"id":"op1","kind":"image_pull","target":"app:2","phase":"` + phase + `","bytesDone":` + strconv.Itoa(done) +
			`,"bytesTotal":1000,"itemsDone":3,"itemsTotal":5,"rateBps":` + strconv.Itoa(rate) + `,"etaSeconds":20}`
	}
	d.on("GET /v1/devices/"+testDevice+"/state/stream", sseHandler(
		`event: update
data: {"deviceId":"`+testDevice+`","kind":"progress","state":{"progress":{"operations":[`+op(410, 12000000, "running")+`]}}}`,
		// Rate-only change: not reprinted.
		`event: update
data: {"deviceId":"`+testDevice+`","kind":"progress","state":{"progress":{"operations":[`+op(412, 9000000, "running")+`]}}}`,
		// Bare progress envelope form.
		`event: update
data: {"deviceId":"`+testDevice+`","kind":"progress","progress":{"operations":[`+op(1000, 0, "done")+`,{"id":"op2","kind":"container_start","phase":"failed","error":"exit 1"}]}}`,
	))
	code, out, e := cli(t, "watch", "device", testDevice)
	if code != 1 || !strings.Contains(e, "closed the state stream") {
		t.Fatalf("exit %d %s", code, e)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{
		"Progress        image_pull  41%  12 MB/s  eta 20s  layer 3/5  app:2",
		"Progress        image_pull  done  layer 3/5  app:2",
		"Progress        container_start  failed  exit 1",
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines:\n%s", len(lines), out)
	}
	for i := range want {
		if !strings.HasSuffix(lines[i], want[i]) {
			t.Errorf("line %d = %q, want suffix %q", i, lines[i], want[i])
		}
	}
}
