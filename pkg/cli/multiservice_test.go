package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

const testConfigID = "c0f16000-0000-4000-8000-0000000000aa"

// ---- exec / shell --service ----

func TestExecServiceFlagReachesSessionAndStart(t *testing.T) {
	var start execproto.StartRequest
	f := newExecFixture(t, func(st execproto.StartRequest, rw io.ReadWriter) {
		start = st
		exectest.Started(rw, false)
		exectest.Exit(rw, 0, 0)
	})
	if code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--service", "db", "--relay", "--", "psql"); code != 0 {
		t.Fatalf("code=%d %s", code, errs)
	}
	if start.Service != "db" || strings.Join(start.Cmd, " ") != "psql" {
		t.Errorf("start=%+v", start)
	}
	if b := bodyJSON(t, f.api.one("POST", "/v1/cli/workload/exec/session").Body); b["service"] != "db" {
		t.Errorf("session request: %v", b)
	}
}

func TestExecWithoutServiceSendsNone(t *testing.T) {
	var start execproto.StartRequest
	f := newExecFixture(t, func(st execproto.StartRequest, rw io.ReadWriter) {
		start = st
		exectest.Started(rw, false)
		exectest.Exit(rw, 0, 0)
	})
	if code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--relay", "--", "true"); code != 0 {
		t.Fatalf("code=%d %s", code, errs)
	}
	if start.Service != "" {
		t.Errorf("start=%+v", start)
	}
	if b := bodyJSON(t, f.api.one("POST", "/v1/cli/workload/exec/session").Body); b["service"] != nil {
		t.Errorf("session request carries a service: %v", b)
	}
}

func TestShellServiceFlag(t *testing.T) {
	var start execproto.StartRequest
	newExecFixture(t, func(st execproto.StartRequest, rw io.ReadWriter) {
		start = st
		exectest.Started(rw, false)
		exectest.Exit(rw, 0, 0)
	})
	if code, errs := runWith(t, emptyStdin(), io.Discard, "shell", testDevice, "--service", "web", "--relay"); code != 0 {
		t.Fatalf("code=%d %s", code, errs)
	}
	if start.Service != "web" {
		t.Errorf("start=%+v", start)
	}
}

func TestServiceFlagUsageErrors(t *testing.T) {
	newDocAPI(t)
	for _, args := range [][]string{
		{"exec", "a", "--service", "Web", "--", "ls"},
		{"exec", "a", "--service", "web app", "--", "ls"},
		{"shell", "a", "--service", "1db"},
		{"exec", "a", "--service"},
	} {
		if code, errs := runWith(t, emptyStdin(), io.Discard, args...); code != 2 {
			t.Errorf("%v: code=%d %s", args, code, errs)
		}
	}
}

// stateWithServices answers GET /state with a two-service workload.
func stateWithServices(d *docAPI) {
	d.json("GET /v1/devices/"+testDevice+"/state", 200, map[string]any{"message": "ok", "data": map[string]any{
		"workload": map[string]any{"state": "RUNNING", "services": []any{
			map[string]any{"name": "web", "state": "RUNNING", "image": "ghcr.io/acme/web:1.4"},
			map[string]any{"name": "db", "state": "STOPPED", "image": "docker.io/library/postgres:16"},
		}}}})
}

func TestExecServiceRequiredFromSessionEndpoint(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	stateWithServices(d)
	d.json("POST /v1/cli/workload/exec/session", 400, map[string]any{"success": false, "code": 400, "msg": "the workload has 2 services", "error_code": "service_required"})
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--", "ls")
	if code != 2 {
		t.Fatalf("code=%d %s", code, errs)
	}
	for _, want := range []string{"runs several services", "--service <name>", "web  RUNNING  ghcr.io/acme/web:1.4", "db   STOPPED  docker.io/library/postgres:16"} {
		if !strings.Contains(errs, want) {
			t.Errorf("missing %q in:\n%s", want, errs)
		}
	}
	// The list is a hint: without it the error still exits 2 and says what to do.
	d.json("GET /v1/devices/"+testDevice+"/state", 503, map[string]any{"error": "device_offline"})
	code, errs = runWith(t, emptyStdin(), io.Discard, "shell", testDevice)
	if code != 2 || !strings.Contains(errs, "--service <name>") || strings.Contains(errs, "RUNNING") {
		t.Fatalf("no list: code=%d %s", code, errs)
	}
}

func TestExecUnknownServiceFromSessionEndpoint(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	stateWithServices(d)
	d.json("POST /v1/cli/workload/exec/session", 400, map[string]any{"success": false, "code": 400, "msg": "unknown service", "error_code": "unknown_service"})
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--service", "cache", "--", "ls")
	if code != 2 || !strings.Contains(errs, `has no service "cache"`) || !strings.Contains(errs, "web  RUNNING") {
		t.Fatalf("code=%d %s", code, errs)
	}
}

func TestExecServiceRequiredFromDevice(t *testing.T) {
	f := newExecFixture(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.ErrFrame(rw, execproto.CodeServiceRequired, "choose a service")
	})
	stateWithServices(f.api)
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--relay", "--", "ls")
	if code != 2 || !strings.Contains(errs, "runs several services") || !strings.Contains(errs, "web  RUNNING") {
		t.Fatalf("code=%d %s", code, errs)
	}
}

// ---- dev start --service ----

func TestDevStartServiceFlag(t *testing.T) {
	dir := t.TempDir()
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	f, err := e.parseStart("dev start", []string{"edge-1", dir + ":/opt/app", "--service", "web"})
	if err != nil || f.service != "web" {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err = e.parseStart("dev start", []string{"edge-1", dir + ":/opt/app"}); err != nil || f.service != "" {
		t.Fatalf("default: %+v %v", f, err)
	}
	if _, err = e.parseStart("dev start", []string{"edge-1", dir + ":/opt/app", "--service", "Web"}); err == nil || exitCode(err) != 2 {
		t.Fatalf("bad name: %v", err)
	}
	// The background daemon re-parses the same flags.
	cmd, pos := resolveForm(t, "dev", "start", "edge-1", dir+":/opt/app", "--service", "web")
	f, err = e.parseStart("dev _daemon", daemonArgs(cmd.Flags(), pos))
	if err != nil || f.service != "web" || f.device != "edge-1" {
		t.Fatalf("daemon round trip: %+v %v", f, err)
	}
}

// dev run, sync and end rejoin the session with the service it was started with.
func TestSessionFileKeepsService(t *testing.T) {
	devEnv(t)
	dir, err := devsync.StateDir("edge-1")
	if err != nil {
		t.Fatal(err)
	}
	sf := &devsync.SessionFile{Device: "edge-1", Session: "dv_1", Service: "web", Mounts: []devsync.MountSpec{{Local: "/src", Dest: "/opt"}}, Started: time.Now()}
	if err := sf.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := devsync.LoadSession(dir)
	if err != nil || got.Service != "web" {
		t.Fatalf("%+v %v", got, err)
	}
	// A session of a single-service workload has no service key at all.
	sf.Service = ""
	_ = sf.Save(dir)
	if b, _ := os.ReadFile(devsync.SessionFilePath(dir)); strings.Contains(string(b), "service") {
		t.Errorf("empty service written: %s", b)
	}
}

// ---- watch ----

func TestWatchPrintsPerServiceStates(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	d.on("GET /v1/devices/"+testDevice+"/state/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		ev := func(data string) { _, _ = io.WriteString(w, "event: state\ndata: "+data+"\n\n"); fl.Flush() }
		ev(`{"workload":{"state":"RUNNING","services":[` +
			`{"name":"db","state":"RUNNING","health":{"status":"healthy"}},` +
			`{"name":"web","state":"RUNNING","image":"ghcr.io/acme/web:1.4"}]},` +
			`"runtime":{"services":[{"name":"web","pid":812,"ip":"10.88.0.3","crunState":"running"},{"name":"db","pid":790,"ip":"10.88.0.2"}]}}`)
		// Identical: nothing printed.
		ev(`{"workload":{"state":"RUNNING","services":[{"name":"db","state":"RUNNING","health":{"status":"healthy"}},{"name":"web","state":"RUNNING"}]}}`)
		// web is killed: the set is DEGRADED.
		ev(`{"workload":{"state":"DEGRADED","services":[` +
			`{"name":"db","state":"RUNNING","health":{"status":"healthy"}},` +
			`{"name":"web","state":"EXITED","exitCode":137,"restarts":2,"error":"killed"}]},` +
			`"runtime":{"services":[{"name":"web","failureCount":2,"oomKilled":true}]}}`)
		// web removed from the set.
		ev(`{"workload":{"state":"RUNNING","services":[{"name":"db","state":"RUNNING","health":{"status":"healthy"}}]}}`)
	})
	code, out, e := cli(t, "watch", "device", testDevice)
	if code != 1 || !strings.Contains(e, "closed the state stream") {
		t.Fatalf("exit %d %s", code, e)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{
		"Workload        RUNNING",
		"Service db      RUNNING (healthy)",
		"Service web     RUNNING  ip 10.88.0.3",
		"Workload        RUNNING -> DEGRADED",
		"Service web     RUNNING -> EXITED (restarts 2, exit 137, OOM killed)  killed  failures 2",
		"Workload        DEGRADED -> RUNNING",
		"Service web     EXITED (restarts 2, exit 137, OOM killed) -> removed",
	}
	if len(lines) != len(want) {
		t.Fatalf("want %d lines, got %d:\n%s", len(want), len(lines), out)
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Errorf("line %d = %q, want %q", i, lines[i], w)
		}
	}
}

// ---- override ----

func TestOverrideServiceEnvironment(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	d.json("PATCH /v1/devices/"+testDevice+"/document", 200, deviceDoc("2", 2, testFleet))
	code, out, e := cli(t, "override", "device", testDevice, "--set", "services.web.environment.LOG_LEVEL=debug",
		"--set", "services.web.env.PORT=8080", "--set", "services.db.image=postgres:16", "--reset", "services.web.environment.OLD")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, e)
	}
	b := bodyJSON(t, d.one("PATCH", "/v1/devices/"+testDevice+"/document").Body)
	ov := b["spec"].(map[string]any)["workload"].(map[string]any)["override"].(map[string]any)
	svcs := ov["services"].(map[string]any)
	web := svcs["web"].(map[string]any)["environment"].(map[string]any)
	if web["LOG_LEVEL"] != "debug" || web["PORT"] != "8080" {
		t.Errorf("web env must be strings: %v", web)
	}
	if v, ok := web["OLD"]; !ok || v != nil {
		t.Errorf("reset must null the key: %v", web)
	}
	if svcs["db"].(map[string]any)["image"] != "postgres:16" {
		t.Errorf("db: %v", svcs["db"])
	}
}

// ---- apply --compose ----

const composeYAML = "services:\n  web:\n    image: ghcr.io/acme/web:1.4\n  db:\n    image: postgres:16\n"

func writeCompose(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "docker-compose.yml")
	if err := os.WriteFile(p, []byte(composeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var importedSpec = map[string]any{"version": 2, "desiredState": "RUNNING",
	"services": map[string]any{"web": map[string]any{"image": "ghcr.io/acme/web:1.4"}, "db": map[string]any{"image": "postgres:16"}}}

func TestApplyComposeCreates(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/configurations:importCompose", 200, map[string]any{"spec": importedSpec,
		"warnings": []any{map[string]any{"path": "services.web.networks", "message": "custom networks are flattened to the one bridge"}, "env_file inlined"},
		"errors":   []any{}})
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	d.json("POST /v1/configurations", 201, map[string]any{"code": 201, "msg": "created", "data": map[string]any{"id": testConfigID, "name": "shop"}})
	code, out, e := cli(t, "apply", "--compose", "-f", writeCompose(t), "--name", "shop")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if !strings.Contains(out, "configuration/shop created (services: db, web; id "+testConfigID+")") {
		t.Errorf("out: %s", out)
	}
	for _, w := range []string{"warning: services.web.networks: custom networks are flattened", "warning: env_file inlined"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr missing %q:\n%s", w, e)
		}
	}
	imp := d.one("POST", "/v1/configurations:importCompose")
	assertCommon(t, imp)
	if b := bodyJSON(t, imp.Body); b["compose"] != composeYAML || len(b) != 1 {
		t.Errorf("import body: %s", imp.Body)
	}
	cr := d.one("POST", "/v1/configurations")
	assertCommon(t, cr)
	b := bodyJSON(t, cr.Body)
	if b["name"] != "shop" || b["spec"].(map[string]any)["version"] != float64(2) {
		t.Errorf("create body: %s", cr.Body)
	}
}

func TestApplyComposeUpdatesExisting(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{map[string]any{"id": testConfigID, "name": "shop"}}})
	d.json("GET /v1/configurations/"+testConfigID+"/document", 200, composeCfgDoc(3))
	d.on("POST /v1/configurations/"+testConfigID+":importCompose", func(w http.ResponseWriter, r *http.Request) {
		dry := r.URL.Query().Get("dryRun") == "true"
		upd := map[string]any{"spec": importedSpec, "diff": []any{map[string]any{"path": "services.web.image", "from": "ghcr.io/acme/web:1.3", "to": "ghcr.io/acme/web:1.4"}},
			"warnings": []any{}, "errors": []any{}, "carriedOver": []any{}, "baseVersion": 3, "currentVersion": 3, "unchanged": false, "version": nil}
		if !dry {
			upd["version"], upd["currentVersion"] = 4, 4
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "message": "ok", "data": upd})
	})
	code, out, e := cli(t, "apply", "--compose", "-f", writeCompose(t), "--name", "shop", "--yes")
	if code != 0 || !strings.Contains(out, "configuration/shop updated to version 4 (based on version 3)") ||
		!strings.Contains(out, "~ services.web.image:") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if len(d.requests("PUT", "/v1/configurations/"+testConfigID+"/document")) != 0 || len(d.requests("POST", "/v1/configurations")) != 0 {
		t.Error("the update must go through :importCompose")
	}
}

func TestApplyComposeRefusesOnErrors(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	d.json("POST /v1/configurations:importCompose", 200, map[string]any{"spec": nil,
		"warnings": []any{"services.web.hostname ignored"},
		"errors": []any{
			map[string]any{"path": "services.web.volumes[0]", "message": "bind mounts are not supported"},
			map[string]any{"path": "services.db.build", "message": "build is not supported"}}})
	code, out, e := cli(t, "apply", "--compose", "-f", writeCompose(t), "--name", "shop")
	if code != 1 || out != "" {
		t.Fatalf("%d %q %s", code, out, e)
	}
	for _, w := range []string{"warning: services.web.hostname ignored", "error: services.web.volumes[0]: bind mounts are not supported",
		"error: services.db.build: build is not supported", "2 error(s); nothing was changed"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr missing %q:\n%s", w, e)
		}
	}
	for _, r := range d.reqs {
		if r.Method == "POST" && r.Path != "/v1/configurations:importCompose" {
			t.Errorf("unexpected request after errors: %s %s", r.Method, r.Path)
		}
	}
}

func TestApplyCompose404MeansUnsupported(t *testing.T) {
	d := newDocAPI(t) // no importCompose route: the fake answers 404
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	code, _, e := cli(t, "apply", "--compose", "-f", writeCompose(t), "--name", "shop")
	if code != 1 || !strings.Contains(e, "cannot import docker-compose files yet") {
		t.Fatalf("%d %s", code, e)
	}
}

func TestApplyComposeDryRun(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/configurations:importCompose", 200, map[string]any{"spec": importedSpec})
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	code, out, e := cli(t, "apply", "--compose", "-f", writeCompose(t), "--name", "shop", "--dry-run")
	if code != 0 || !strings.Contains(out, "configuration/shop would be created (services: db, web)") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if len(d.requests("POST", "/v1/configurations")) != 0 {
		t.Error("dry run created the configuration")
	}
}

func TestApplyComposeUsage(t *testing.T) {
	newDocAPI(t)
	p := writeCompose(t)
	for _, args := range [][]string{
		{"apply", "--compose", "-f", p},
		{"apply", "--compose", "--name", "x"},
		{"apply", "-f", p, "--name", "x"},
		{"apply", "--compose", "-f", p, "--name", "  "},
	} {
		if code, _, e := cli(t, args...); code != 2 {
			t.Errorf("%v: code=%d %s", args, code, e)
		}
	}
}

func TestHelpMentionsServiceAndCompose(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"apply", "--help"}, []string{"--compose", "--name", "docker-compose.yml"}},
		{[]string{"exec", "--help"}, []string{"--service"}},
		{[]string{"shell", "--help"}, []string{"--service"}},
		{[]string{"dev", "start", "--help"}, []string{"--service"}},
		{[]string{"override", "device", "--help"}, []string{"services.web.environment"}},
		{[]string{"watch", "device", "--help"}, []string{"DEGRADED"}},
	} {
		_, out, _ := cli(t, tc.args...)
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v help lacks %q:\n%s", tc.args, w, out)
			}
		}
	}
}
