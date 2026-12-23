package cli

import (
	"strings"
	"testing"
	"time"
)

func rollbackState(d *docAPI, rb map[string]any) {
	d.json("GET /v1/devices/"+testDevice+"/state", 200, map[string]any{"message": "ok", "data": map[string]any{
		"deviceId": testDevice, "boot": map[string]any{"rollback": rb}}})
}

func TestRollbackDevice(t *testing.T) {
	d := newDocAPI(t)
	rollbackState(d, map[string]any{
		"rootfs":  map[string]any{"available": true, "fromVersion": "2.4.0", "toVersion": "2.3.1", "slot": "b"},
		"initram": map[string]any{"available": false, "reason": "no_target", "detail": "only one agent binary"},
	})
	d.json("POST /v1/devices/"+testDevice+"/rollback", 202, map[string]any{"status": "accepted",
		"component": "rootfs", "from_version": "2.4.0", "to_version": "2.3.1"})

	code, out, e := cli(t, "rollback", "device", testDevice, "system", "--yes")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, e)
	}
	for _, want := range []string{"rolling back system from 2.4.0 to 2.3.1", "2.4.0 will not be reinstalled until a forced update"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	r := d.one("POST", "/v1/devices/"+testDevice+"/rollback")
	assertCommon(t, r)
	b := bodyJSON(t, r.Body)
	if b["component"] != "rootfs" || b["expect_version"] != "2.3.1" {
		t.Errorf("body = %v", b)
	}

	// Unavailable target: no POST, reason shown.
	code, _, e = cli(t, "rollback", "device", testDevice, "agent", "--yes")
	if code != 1 || !strings.Contains(e, "no_target: only one agent binary") {
		t.Errorf("unavailable: %d %s", code, e)
	}
	if n := len(d.requests("POST", "/v1/devices/"+testDevice+"/rollback")); n != 1 {
		t.Errorf("POSTs = %d, want 1", n)
	}
}

func TestRollbackDeviceTo(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/devices/"+testDevice+"/rollback", 202, map[string]any{"status": "accepted"})
	code, out, e := cli(t, "rollback", "device", testDevice, "agent", "--to", "1.9.0", "--yes")
	if code != 0 || !strings.Contains(out, "to 1.9.0") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if len(d.requests("GET", "/v1/devices/"+testDevice+"/state")) != 0 {
		t.Error("--to must not read state")
	}
	b := bodyJSON(t, d.one("POST", "/v1/devices/"+testDevice+"/rollback").Body)
	if b["component"] != "initram" || b["expect_version"] != "1.9.0" {
		t.Errorf("body = %v", b)
	}
}

func TestRollbackDeviceConfirm(t *testing.T) {
	d := newDocAPI(t)
	rollbackState(d, map[string]any{"rootfs": map[string]any{"available": true, "fromVersion": "2", "toVersion": "1"}})
	// The test harness answers with empty stdin: declined.
	code, _, e := cli(t, "rollback", "device", testDevice, "system")
	if code != 0 || !strings.Contains(e, "from 2 to 1") || !strings.Contains(e, "Not changed.") {
		t.Fatalf("%d %s", code, e)
	}
	if len(d.requests("POST", "/v1/devices/"+testDevice+"/rollback")) != 0 {
		t.Error("declined rollback was sent")
	}
}

func TestRollbackDeviceRefusedAndErrors(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/devices/"+testDevice+"/rollback", 409, map[string]any{"status": "refused",
		"reason": "version_mismatch", "detail": "target is 2.2.0"})
	code, _, e := cli(t, "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes")
	if code != 3 || !strings.Contains(e, "rollback refused: version_mismatch: target is 2.2.0") {
		t.Fatalf("refused: %d %s", code, e)
	}
	d.json("POST /v1/devices/"+testDevice+"/rollback", 503, map[string]any{"error": "device_offline"})
	if code, _, e := cli(t, "rollback", "device", testDevice, "system", "--to", "1", "--yes"); code != 1 || !strings.Contains(e, "offline") {
		t.Errorf("offline: %d %s", code, e)
	}
	d.json("POST /v1/devices/"+testDevice+"/rollback", 504, map[string]any{"error": "device_timeout"})
	if code, _, e := cli(t, "rollback", "device", testDevice, "system", "--to", "1", "--yes"); code != 1 || !strings.Contains(e, "did not answer in time") {
		t.Errorf("timeout: %d %s", code, e)
	}
	// Old agent: no rollback block in state.
	d.json("GET /v1/devices/"+testDevice+"/state", 200, map[string]any{"data": map[string]any{"boot": map[string]any{}}})
	if code, _, e := cli(t, "rollback", "device", testDevice, "system", "--yes"); code != 1 || !strings.Contains(e, "does not report") {
		t.Errorf("old agent: %d %s", code, e)
	}
	for _, args := range [][]string{
		{"rollback", "device", testDevice},
		{"rollback", "device", testDevice, "kernel"},
		{"rollback", testDevice, "system"},
	} {
		if code, _, _ := cli(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestRolloutCreateRollback(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/rollouts", 201, map[string]any{"message": "Rollout created", "data": map[string]any{"id": testRollout, "status": "in_progress"}})
	f := writeFleetFile(t, "latest") // no pinned configuration needed
	code, out, e := cli(t, "rollout", "create", "-f", f, "--rollback", "system", "--to", "2.3.1")
	if code != 0 || !strings.Contains(out, "(system rollback to 2.3.1, in_progress)") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	b := bodyJSON(t, d.one("POST", "/v1/rollouts").Body)
	spec, _ := b["rollback_spec"].(map[string]any)
	if b["type"] != "rollback" || spec["component"] != "rootfs" || spec["to_version"] != "2.3.1" || b["config_spec"] != nil {
		t.Errorf("body = %v", b)
	}
	if ids, _ := b["fleet_ids"].([]any); len(ids) != 1 || ids[0] != testFleet {
		t.Errorf("fleet_ids = %v", b["fleet_ids"])
	}
	// agent, no --to: component initram, no to_version.
	if code, _, e := cli(t, "rollout", "create", "-f", f, "--rollback", "agent"); code != 0 {
		t.Fatalf("agent: %d %s", code, e)
	}
	rs := d.requests("POST", "/v1/rollouts")
	b = bodyJSON(t, rs[1].Body)
	spec, _ = b["rollback_spec"].(map[string]any)
	if spec["component"] != "initram" || spec["to_version"] != nil {
		t.Errorf("agent spec = %v", spec)
	}
	for _, args := range [][]string{
		{"rollout", "create", "-f", f, "--rollback", "kernel"},
		{"rollout", "create", "-f", f, "--rollback", "system", "--dry-run"},
		{"rollout", "create", "-f", f, "--to", "1"},
	} {
		if code, _, _ := cli(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestRollbackTimeoutExceedsBackendWait(t *testing.T) {
	if rollbackTimeout != 75*time.Second {
		t.Fatalf("rollbackTimeout = %v, want 75s", rollbackTimeout)
	}
}

func TestRollbackDuringUpdateHold(t *testing.T) {
	d := newDocAPI(t)
	path := "/v1/devices/" + testDevice + "/rollback"
	d.json("POST "+path, 409, map[string]any{"status": "refused", "reason": "workload_hold", "detail": "nav: on a mission"})
	code, _, e := cli(t, "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes")
	if code != 3 || !strings.Contains(e, "nav: on a mission") || !strings.Contains(e, "--force") {
		t.Fatalf("held: %d %s", code, e)
	}
	if _, sent := bodyJSON(t, d.one("POST", path).Body)["force"]; sent {
		t.Error("force sent without --force")
	}

	d.json("POST "+path, 202, map[string]any{"status": "accepted"})
	if code, _, e := cli(t, "rollback", "device", testDevice, "system", "--to", "2.3.1", "--force", "--yes"); code != 0 {
		t.Fatalf("forced: %d %s", code, e)
	}
	rs := d.requests("POST", path)
	if bodyJSON(t, rs[len(rs)-1].Body)["force"] != true {
		t.Error("--force was not sent")
	}
}

func TestRolloutCreateRollbackForce(t *testing.T) {
	d := newDocAPI(t)
	d.json("POST /v1/rollouts", 201, map[string]any{"data": map[string]any{"id": testRollout, "status": "in_progress"}})
	f := writeFleetFile(t, "latest")
	if code, _, e := cli(t, "rollout", "create", "-f", f, "--rollback", "system", "--force"); code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	spec, _ := bodyJSON(t, d.one("POST", "/v1/rollouts").Body)["rollback_spec"].(map[string]any)
	if spec["force"] != true {
		t.Errorf("rollback_spec = %v", spec)
	}
	if code, _, _ := cli(t, "rollout", "create", "-f", f, "--force"); code != 2 {
		t.Errorf("--force without --rollback: exit %d, want 2", code)
	}
}
