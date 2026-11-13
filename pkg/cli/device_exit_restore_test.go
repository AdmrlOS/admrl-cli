package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// planJSON is the backend's answer pinned by TestDeviceExitPlanExactJSON
// (admiral src/controllers/device_exit_restore_test.go).
const planJSON = `{"success":true,"msg":"Device exit plan","code":200,"data":{"phase":"idle","request_id":"","url_redacted":"","sha256":"","auto_confirm":false,"attempts":0,"compression":"","target_disk":"","disk_bytes":0,"stage_offset":0,"compressed_bytes":0,"staged_bytes":0,"decompressed_bytes":0,"written_bytes":0,"percent":0,"error":"","error_offset":0,"requested_by":"","requested_at":"0001-01-01T00:00:00Z","updated_at":"2026-11-05T01:02:03Z","preflight":{"mem_total_bytes":0,"required_bytes":0,"slot_bytes":0,"data_used_bytes":0,"disk_bytes":256060514304,"target_disk":"/dev/nvme0n1","image_bytes":0,"image_accept_ranges":false,"abort_requires_reformat":false,"restore":{"capture_id":"c1","os_release":"Ubuntu 24.04.1 LTS","hostname":"edge-01","captured_at":"2026-11-05T01:02:03Z","root_bytes":8589934592,"volume_bytes":1073741824,"stream_estimate_bytes":5368709120,"main_free_bytes":107374182400,"main_shrink_bytes":7516192768,"restored_root_bytes":214748364800,"estimated_seconds":90,"volumes":[{"set":"pre-admiral","service":"pre-admiral","name":"data","bytes":1073741824,"files":12,"last_write":"2026-11-05T01:02:03Z","uids":[0,1000],"gids":[0],"backup_enabled":true,"dest":"/srv/data","mode":"merge","dest_exists":true}],"problems":["destination /srv/data exists"]}}}}`

// planOK is planJSON without the problem.
var planOK = strings.Replace(planJSON, `"problems":["destination /srv/data exists"]`, `"problems":[]`, 1)

func onPlan(x *exitAPI, body string) {
	x.on("POST "+exitPath+"/plan", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(body))
	})
}

// The exact backend JSON in, the exact mapping out, and the design's table.
func TestExitPlanExactJSON(t *testing.T) {
	x := newExitAPI(t, xs("idle"))
	onPlan(x, planJSON)
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--plan", "--fresh", "--volume", "pre-admiral/data=/srv/data",
		"--volume-mode", "pre-admiral/data=merge", "--volumes", "none", "--secrets", "/etc/admiral-secrets")
	if code != 1 {
		t.Fatalf("exit %d (want 1: the plan has a problem)\n%s\n%s", code, out, e)
	}
	got := x.one("POST", exitPath+"/plan").Body
	want := `{"restore":{"fresh":true,"volumes":[{"set":"pre-admiral","name":"data","dest":"/srv/data","mode":"merge"}],"all_volumes":false,"secrets_dest":"/etc/admiral-secrets"}}`
	if got != want {
		t.Fatalf("plan body\n got %s\nwant %s", got, want)
	}
	assertCommon(t, x.one("POST", exitPath+"/plan"))
	wantOut := strings.Join([]string{
		"Restore previous OS on edge-1 (Ubuntu 24.04.1 LTS, captured 2026-11-05)",
		"  root (pre-admiral, as captured)          8.5 GB",
		"  volumes",
		"    pre-admiral/data                       1.0 GB   -> /srv/data (exists: merged)  [uid 0,1000 gid 0]",
		"  secret files                                      -> /etc/admiral-secrets",
		"  stream (compressed estimate)             5.3 GB   needs 7.5 GB free on main: 107 GB free, ok",
		"  restored root partition                  214 GB   needs 9.6 GB, ok",
		"  estimated time                           ~2 min",
	}, "\n") + "\n"
	if out != wantOut {
		t.Fatalf("plan table\n got:\n%s\nwant:\n%s", out, wantOut)
	}
	if !strings.Contains(e, "The restore is refused:\n  - destination /srv/data exists") {
		t.Fatalf("stderr %q", e)
	}
	if n := len(x.requests("POST", exitPath)); n != 0 {
		t.Fatalf("armed despite problems (%d)", n)
	}
	if exitPlanTimeout != 90*time.Second || exitRestoreArmTimeout <= 92*time.Second {
		t.Fatalf("plan timeout %v, restore arm timeout %v (backend waits 92 s)", exitPlanTimeout, exitRestoreArmTimeout)
	}
}

func TestExitRestoreRefusedOnProblems(t *testing.T) {
	x := newExitAPI(t, xs("idle"))
	onPlan(x, planJSON)
	code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--restore", "--yes")
	if code != 1 || !strings.Contains(e, "destination /srv/data exists") || len(x.requests("POST", exitPath)) != 0 {
		t.Fatalf("exit %d\n%s", code, e)
	}
	if b := x.one("POST", exitPath+"/plan").Body; b != `{"restore":{}}` {
		t.Fatalf("default mapping body %s", b)
	}
}

func restoreStates() []map[string]any {
	return []map[string]any{
		xs("armed", "url_redacted", "", "sha256", ""),
		xs("staging", "url_redacted", "", "sha256", "", "percent", 50.0, "staged_bytes", 2_000_000_000, "compressed_bytes", 4_000_000_000),
		xs("staged", "url_redacted", "", "sha256", "", "decompressed_bytes", 9_000_000_000),
		xs("writing", "url_redacted", "", "sha256", "", "percent", 30.0, "written_bytes", 3_000_000_000, "decompressed_bytes", 9_000_000_000),
		xs("written", "url_redacted", "", "sha256", ""),
	}
}

func TestExitRestoreArmsAndFollows(t *testing.T) {
	x := newExitAPI(t, restoreStates()...)
	onPlan(x, planOK)
	x.json("POST "+exitPath, 202, envelope(xs("armed", "url_redacted", "", "sha256", "")))
	code, out, e := exitCLI(t, "edge-1\n", "device", "exit", exitNameArg, "--restore", "--volume", "pre-admiral/data=/srv/data", "--volume-mode", "pre-admiral/data=merge")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	plan := x.one("POST", exitPath+"/plan").Body
	arm := x.one("POST", exitPath).Body
	mapping := `{"volumes":[{"set":"pre-admiral","name":"data","dest":"/srv/data","mode":"merge"}]}`
	if plan != `{"restore":`+mapping+`}` || arm != `{"restore":`+mapping+`,"yes":false}` {
		t.Fatalf("plan %s\narm %s", plan, arm)
	}
	if len(x.requests("POST", exitPath+"/confirm")) != 1 {
		t.Fatal("typed name did not confirm")
	}
	for _, want := range []string{"root (pre-admiral, with changes)", "Exit armed for edge-1 (request req-1)", "Staging: shrinking the workload volume",
		"Staged: the restore stream is built", "Writing: the original partitions are being recreated", "Written. edge-1 has its previous OS back"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "The restore is staged and verified.") {
		t.Errorf("prompt wording:\n%s", out)
	}
}

func TestExitPlanTemplateAndFile(t *testing.T) {
	x := newExitAPI(t, xs("idle"))
	onPlan(x, planOK)
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--restore", "--plan-template")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, e)
	}
	for _, want := range []string{"# Restore plan for admrl device exit edge-1 --restore --plan <this file>.", "captureId: c1\n", "fresh: false\n",
		"allVolumes: true\n", "volumes:\n- set: pre-admiral\n  name: data\n  dest: /srv/data\n  mode: merge\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("template lacks %q:\n%s", want, out)
		}
	}
	if len(x.requests("POST", exitPath)) != 0 {
		t.Fatal("the template armed")
	}
	// Edit and pass it back, with the file after a bare --plan.
	file := filepath.Join(t.TempDir(), "plan.yaml")
	edited := strings.Replace(out, "allVolumes: true", "allVolumes: false", 1)
	if err := os.WriteFile(file, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	x.json("POST "+exitPath, 202, envelope(xs("written", "url_redacted", "")))
	code, out, e = exitCLI(t, "", "device", "exit", exitNameArg, "--restore", "--plan", file, "--yes")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	want := `{"restore":{"capture_id":"c1","volumes":[{"set":"pre-admiral","name":"data","dest":"/srv/data","mode":"merge"}],"all_volumes":false},"yes":true}`
	if got := x.one("POST", exitPath).Body; got != want {
		t.Fatalf("arm body\n got %s\nwant %s", got, want)
	}
	// --plan=FILE works too, and a bad file is a usage error before any request.
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("volumes:\n- set: a\n  name: b\n  dest: /proc/x\n"), 0o600)
	y := newExitAPI(t, xs("idle"))
	if code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--restore", "--plan="+bad); code != 2 || !strings.Contains(e, `dest "/proc/x" is under /proc`) || len(y.reqs) != 0 {
		t.Fatalf("bad plan file: %d %s", code, e)
	}
	unknown := filepath.Join(t.TempDir(), "unknown.yaml")
	_ = os.WriteFile(unknown, []byte("captureID: c1\n"), 0o600)
	if code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--restore", "--plan", unknown); code != 2 || !strings.Contains(e, "captureID") {
		t.Fatalf("unknown key: %d %s", code, e)
	}
}

func TestExitRestoreNoKit(t *testing.T) {
	x := newExitAPI(t, xs("idle"))
	x.errorOn("POST "+exitPath+"/plan", 409, "exit_no_kit", "device has no onboard kit")
	code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--restore")
	if code != 3 || !strings.Contains(e, "the device has no restore kit") || !strings.Contains(e, "use --image instead") {
		t.Fatalf("exit %d\n%s", code, e)
	}
}

func TestExitRestoreFlagValidation(t *testing.T) {
	d := []string{"device", "exit", exitNameArg}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--restore", "--image", exitURL, "--sha256", exitSHA}, "--image and --restore cannot be combined"},
		{[]string{"--restore", "--status"}, "--restore and --status cannot be combined"},
		{[]string{"--volume", "a/b=/srv"}, "--volume only applies with --restore or --plan"},
		{[]string{"--status", "--fresh"}, "--fresh only applies with --restore or --plan"},
		{[]string{"--restore", "--plan"}, "--plan needs a FILE with --restore"},
		{[]string{"--restore", "--plan", "p.yaml", "--volumes", "none"}, "--plan FILE carries the whole mapping; --volumes cannot be combined"},
		{[]string{"--restore", "--plan-template", "--plan", "p.yaml"}, "--plan-template prints a plan file"},
		{[]string{"--plan", "--yes"}, "--yes has no effect with --plan"},
		{[]string{"--restore", "--volume", "a=/srv"}, `--volume "a=/srv": want set/name=DEST|skip`},
		{[]string{"--restore", "--volume", "a/b=srv"}, `destination "srv" must be an absolute path`},
		{[]string{"--restore", "--volume", "a/b=/run/x"}, `is under /run`},
		{[]string{"--restore", "--volume", "a/b=/x", "--volume", "a/b=skip"}, "--volume a/b is given twice"},
		{[]string{"--restore", "--volume-mode", "a/b=move"}, "mode must be replace or merge"},
		{[]string{"--restore", "--volume", "a/b=skip", "--volume-mode", "a/b=merge"}, "the volume is skipped"},
		{[]string{"--restore", "--volumes", "some"}, "--volumes must be all or none"},
		{[]string{"--restore", "--secrets", "/"}, `--secrets: "/" is not allowed`},
		{[]string{"--status", "extra"}, `unexpected argument "extra"`},
	} {
		x := newExitAPI(t, xs("idle"))
		code, _, e := exitCLI(t, "", append(append([]string{}, d...), c.args...)...)
		if code != 2 || !strings.Contains(e, c.want) {
			t.Errorf("%v: exit %d\n%s", c.args, code, e)
		}
		for _, r := range x.reqs {
			if strings.Contains(r.Path, "/exit") {
				t.Errorf("%v: exit route called", c.args)
			}
		}
	}
}

func TestRestoreRequestFromFlags(t *testing.T) {
	f := &exitFlags{restore: true, volumes: []string{"shop/db=/var/lib/postgresql", "metrics/prom=skip"}, volumeModes: []string{"shop/db=replace", "shop/up=merge"}, volumesAll: "all"}
	b, err := f.restoreRequest()
	if err != nil {
		t.Fatal(err)
	}
	want := []restoreVolume{{Set: "shop", Name: "db", Dest: "/var/lib/postgresql", Mode: "replace"}, {Set: "metrics", Name: "prom", Mode: "skip"}, {Set: "shop", Name: "up", Mode: "merge"}}
	if !reflect.DeepEqual(b.Volumes, want) || b.AllVolumes == nil || !*b.AllVolumes {
		t.Fatalf("%+v", b)
	}
	if humanDuration(25*60) != "~25 min" || humanDuration(30) != "<1 min" || humanDuration(0) != "-" || humanDuration(3*3600+60) != "~3h01" {
		t.Fatal(humanDuration(3*3600 + 60))
	}
}
