package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetAndApplyOrganisation(t *testing.T) {
	d := newDocAPI(t)
	path := "/v1/organisations/" + testOrg + "/document"
	doc := map[string]any{"apiVersion": "admrl.co/v1", "kind": "Organisation",
		"metadata": map[string]any{"id": testOrg, "name": "acme", "resourceVersion": "rv-3", "generation": 3},
		"spec":     map[string]any{"policy": map[string]any{"health": map[string]any{"maxOffline": "5d"}}},
		"status":   map[string]any{"fleets": 4}}
	d.json("GET "+path, 200, doc)
	d.json("PUT "+path, 200, doc)

	for _, word := range []string{"organisation", "org"} {
		code, out, e := cli(t, "get", word)
		if code != 0 || !strings.Contains(out, "kind: Organisation") || !strings.Contains(out, "maxOffline: 5d") {
			t.Fatalf("get %s: %d %s %s", word, code, out, e)
		}
	}
	assertCommon(t, d.requests("GET", path)[0])
	if n := len(d.requests("GET", "/v1/organisations")); n != 0 {
		t.Errorf("get organisation listed/resolved (%d requests)", n)
	}
	if code, _, e := cli(t, "get", "organisation", "someone-else"); code != 2 || !strings.Contains(e, "current organisation") {
		t.Errorf("other org: %d %s", code, e)
	}

	file := filepath.Join(t.TempDir(), "org.yaml")
	y := "apiVersion: admrl.co/v1\nkind: Organisation\nmetadata:\n  resourceVersion: rv-3\nspec:\n  policy:\n    health:\n      maxOffline: 5d\n"
	_ = os.WriteFile(file, []byte(y), 0o600)
	code, out, e := cli(t, "apply", "-f", file)
	if code != 0 || !strings.Contains(out, "organisation/") || !strings.Contains(out, "configured") {
		t.Fatalf("apply: %d %s %s", code, out, e)
	}
	put := d.one("PUT", path)
	if put.Header.Get("If-Match") != "rv-3" {
		t.Errorf("If-Match = %q", put.Header.Get("If-Match"))
	}
	if b := bodyJSON(t, put.Body); b["status"] != nil || b["kind"] != "Organisation" {
		t.Errorf("body: %s", put.Body)
	}
	if code, _, e := cli(t, "apply", "-f", file, "--dry-run"); code != 2 || !strings.Contains(e, "dry-run") {
		t.Errorf("dry-run: %d %s", code, e)
	}
}

func TestFleetsDuplicate(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/fleets", 200, map[string]any{"message": "ok", "data": []map[string]any{{"id": testFleet, "name": "prod"}}})
	d.json("POST /v1/fleets/"+testFleet+"/duplicate", 201, map[string]any{"message": "ok", "data": map[string]any{
		"fleet":   map[string]any{"id": testFleet2, "name": "prod copy"},
		"copied":  []string{"tags", "devicePolicy"},
		"skipped": []map[string]any{{"field": "airdetect", "reason": "billed feature; enable it on the new fleet"}}}})
	code, out, e := cli(t, "fleets", "duplicate", "prod", "--name", "prod copy", "--no-configuration")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, e)
	}
	for _, want := range []string{"fleet/prod copy created from prod (id " + testFleet2 + ")", "Copied:  tags, devicePolicy", "airdetect: billed feature"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	r := d.one("POST", "/v1/fleets/"+testFleet+"/duplicate")
	assertCommon(t, r)
	if b := bodyJSON(t, r.Body); b["name"] != "prod copy" || b["copyConfiguration"] != false || b["description"] != nil {
		t.Errorf("body: %s", r.Body)
	}
	if code, _, e := cli(t, "fleets", "duplicate", testFleet); code != 2 || !strings.Contains(e, "--name") {
		t.Errorf("missing name: %d %s", code, e)
	}
	if code, _, _ := cli(t, "fleets", "duplicate", testFleet, "--name", "x", "--version", "2"); code != 2 {
		t.Errorf("--version on fleets: %d", code)
	}
	code, out, _ = cli(t, "fleets", "duplicate", testFleet, "--name", "again", "-o", "json")
	if code != 0 || !strings.Contains(out, `"copied"`) {
		t.Errorf("json: %d %s", code, out)
	}
	if b := bodyJSON(t, d.requests("POST", "/v1/fleets/"+testFleet+"/duplicate")[1].Body); b["copyConfiguration"] != true {
		t.Errorf("default copyConfiguration: %v", b)
	}
}

func TestConfigurationsDuplicate(t *testing.T) {
	d := newDocAPI(t)
	const cfg = "c0f16000-0000-4000-8000-000000000001"
	d.json("POST /v1/configurations/"+cfg+"/duplicate", 201, map[string]any{
		"configuration": map[string]any{"id": "new", "name": "kiosk v2", "latestVersion": 1},
		"sourceVersion": 7,
		"skipped":       []map[string]any{{"field": "secretFiles", "reason": "secret files are not copied; attach them to the new configuration"}}})
	code, out, e := cli(t, "configurations", "duplicate", cfg, "--name", "kiosk v2", "--version", "7", "--description", "d")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, e)
	}
	for _, want := range []string{"configuration/kiosk v2 created", "Copied configuration version 7 (new latest version 1)", "secretFiles: secret files are not copied"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	b := bodyJSON(t, d.one("POST", "/v1/configurations/"+cfg+"/duplicate").Body)
	if b["name"] != "kiosk v2" || b["version"] != float64(7) || b["description"] != "d" || b["copyConfiguration"] != nil {
		t.Errorf("body: %v", b)
	}
	d.json("POST /v1/configurations/"+cfg+"/duplicate", 403, map[string]any{"message": "need config_creator"})
	if code, _, e := cli(t, "configurations", "duplicate", cfg, "--name", "z"); code != 1 || !strings.Contains(e, "permission denied") {
		t.Errorf("403: %d %s", code, e)
	}
}

func TestDiagnoseSchedule(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/devices/"+testDevice+"/diagnose", 200, map[string]any{"message": "ok", "data": map[string]any{
		"verdict": map[string]any{"online": false},
		"schedule": map[string]any{
			"heartbeatIntervalMs": 60000, "presenceWindowMs": 150000, "source": "device",
			"lastCheckInAt": "2026-10-07T01:00:00Z", "nextCheckInDueAt": "2026-10-07T01:01:00Z", "offlineAfter": "2026-10-07T01:02:30Z", "overdue": true,
			"restart": map[string]any{"at": "2026-10-10T01:00:00Z", "reason": "deadman", "basis": "projected", "thenEveryMs": 3600000,
				"detail": "Restarts if offline for 3d"},
			"limits": map[string]any{"maxOfflineMs": 259200000, "bootBudgetMs": 3600000, "watchdogStallMs": 300000}},
		"issues": []any{}}})
	code, out, e := cli(t, "diagnose", "device", testDevice)
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"Check-in every: 1m (device)", "Next check-in:  2026-10-07T01:01:00Z (overdue)",
		"Restarts at 2026-10-10T01:00:00Z (expected): deadman", "Restarts if offline for 3d", "then every 1h until it reconnects",
		"max offline 3d, boot budget 1h, watchdog stall 5m"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	// Old backend: no schedule block, nothing printed.
	d.json("GET /v1/devices/"+testDevice+"/diagnose", 200, map[string]any{"message": "ok", "data": map[string]any{"verdict": map[string]any{"online": true}}})
	if _, out, _ = cli(t, "diagnose", "device", testDevice); strings.Contains(out, "Schedule") {
		t.Errorf("schedule printed without data:\n%s", out)
	}
}
