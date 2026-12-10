package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
)

const (
	attPolicyPath = "/v1/fleets/" + testFleet2 + "/security-policy"
	attDevPath    = "/v1/devices/" + testDevice
	attWaiverPath = attDevPath + "/attestation/waiver"
)

// attFleet is the security policy route of the backend, as built: a strict
// body, the four booleans set false when omitted, every other key kept when
// omitted, enforce behind the platform switch and a 422 preview for a change
// to or from enforce.
type attFleet struct {
	mu             sync.Mutex
	tpm, sb, disk  bool
	escrow         bool
	identity       string
	control        string
	attestation    string
	enforceEnabled bool
	oldBackend     bool // no attestation keys, unknown fields refused
	puts           []string
}

type attPutBody struct {
	RequireTPM               bool            `json:"require_tpm"`
	RequireSecureBoot        bool            `json:"require_secure_boot"`
	RequireDiskEncryption    bool            `json:"require_disk_encryption"`
	RequireRecoveryKeyEscrow bool            `json:"require_recovery_key_escrow"`
	WorkloadHostAccess       json.RawMessage `json:"workload_host_access"`
	Identity                 *string         `json:"identity"`
	Control                  *string         `json:"control"`
	Attestation              *string         `json:"attestation"`
	Confirm                  bool            `json:"confirm"`
}

type attOldBody struct {
	RequireTPM               bool            `json:"require_tpm"`
	RequireSecureBoot        bool            `json:"require_secure_boot"`
	RequireDiskEncryption    bool            `json:"require_disk_encryption"`
	RequireRecoveryKeyEscrow bool            `json:"require_recovery_key_escrow"`
	WorkloadHostAccess       json.RawMessage `json:"workload_host_access"`
	Identity                 *string         `json:"identity"`
	Control                  *string         `json:"control"`
}

func (f *attFleet) view() map[string]any {
	v := map[string]any{"fleet_id": testFleet2, "require_tpm": f.tpm, "require_secure_boot": f.sb,
		"require_disk_encryption": f.disk, "require_recovery_key_escrow": f.escrow,
		"workload_host_access": map[string]any{"privileged": true}, "identity": f.identity, "control": f.control,
		"enforced": true, "devices_total": 12, "can_manage": true}
	if !f.oldBackend {
		v["attestation"] = f.attestation
		v["attestation_counts"] = map[string]int{"attested": 7, "waived": 1, "failed": 2, "cannot_verify": 0,
			"unattestable": 1, "not_asked": 1, "restricted": 2}
	}
	return v
}

func (f *attFleet) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet {
		reply(w, 200, "Success", f.view())
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.puts = append(f.puts, string(body))
	var req attPutBody
	if f.oldBackend {
		var old attOldBody
		if decodeStrictJSON(body, &old) != nil {
			reply(w, 400, "Invalid request body: expected require_tpm, require_secure_boot, require_disk_encryption, require_recovery_key_escrow booleans", nil)
			return
		}
	} else if decodeStrictJSON(body, &req) != nil {
		reply(w, 400, "Invalid request body", nil)
		return
	}
	if req.Attestation != nil {
		to := *req.Attestation
		if to == "enforce" && !f.enforceEnabled {
			reply(w, 503, "boot attestation enforcement is not enabled on this platform", map[string]string{"error_code": "attestation_enforce_disabled"})
			return
		}
		if to != "off" && to != "report" && to != "enforce" && to != "" {
			reply(w, 400, `invalid security policy: attestation must be "off", "report" or "enforce"`, nil)
			return
		}
		if (to == "enforce") != (f.attestation == "enforce") && !req.Confirm {
			dir := "enable"
			if to != "enforce" {
				dir = "disable"
			}
			reply(w, 422, "this changes what happens to the fleet's devices that fail boot attestation: send confirm true to apply it",
				map[string]any{"error_code": "confirmation_required", "preview": map[string]any{"direction": dir, "would_restrict": 3, "attested": 7,
					"waived": 1, "cannot_verify": 0, "unattestable": 1, "not_asked": 0, "restricted": 2, "devices_total": 12}})
			return
		}
		f.attestation = to
	}
	// The four booleans are replaced by what the body says (false when
	// omitted); every other key is kept when omitted.
	f.tpm, f.sb, f.disk, f.escrow = req.RequireTPM, req.RequireSecureBoot, req.RequireDiskEncryption, req.RequireRecoveryKeyEscrow
	if req.Identity != nil {
		f.identity = *req.Identity
	}
	if req.Control != nil {
		f.control = *req.Control
	}
	reply(w, 200, "Fleet security policy updated", f.view())
}

func newAttFleet(t *testing.T, mode string) (*docAPI, *attFleet) {
	d := newDocAPI(t)
	d.devicesByName()
	f := &attFleet{tpm: true, disk: true, escrow: true, identity: "hybrid", control: testOrg + ":own", attestation: mode, enforceEnabled: true}
	d.on("GET "+attPolicyPath, f.serve)
	d.on("PUT "+attPolicyPath, f.serve)
	return d, f
}

func TestFleetAttestationGet(t *testing.T) {
	d, _ := newAttFleet(t, "report")
	code, out, e := cliIn(t, "", "fleet", "attestation", "get", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "get", out, "Fleet prod", "attestation  report", "12 devices: 7 attested, 1 waived, 2 failed, 1 unattestable, 1 not asked", "restricted   2")
	if strings.Contains(out, "cannot verify") {
		t.Errorf("a class with no device is shown: %s", out)
	}
	assertCommon(t, d.one("GET", attPolicyPath))

	code, out, _ = cliIn(t, "", "fleet", "attestation", "get", "prod", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["attestation"] != "report" || got["attestation_counts"] == nil {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

func TestFleetAttestationGetOffAndOldBackend(t *testing.T) {
	_, f := newAttFleet(t, "")
	_, out, _ := cliIn(t, "", "fleet", "attestation", "get", "prod")
	hasAll(t, "off", out, "attestation  off")

	f.oldBackend = true
	code, out, e := cliIn(t, "", "fleet", "attestation", "get", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "old backend", out, "Fleet prod", "not reported by this API")
	if strings.Contains(out, "devices") || strings.Contains(out, "restricted") {
		t.Errorf("an API without the keys shows counts: %s", out)
	}
}

// The set reads the policy and sends the four booleans back unchanged with the
// new mode and nothing else: the API sets an omitted boolean to false and
// keeps an omitted key.
func TestFleetAttestationSetKeepsThePolicy(t *testing.T) {
	d, f := newAttFleet(t, "")
	code, out, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "report")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "set", out, "Fleet prod: attestation report.", "12 devices: 7 attested")
	put := d.one("PUT", attPolicyPath)
	assertCommon(t, put)
	want := `{"require_tpm":true,"require_secure_boot":false,"require_disk_encryption":true,"require_recovery_key_escrow":true,"attestation":"report"}`
	if put.Body != want {
		t.Errorf("body %s, want %s", put.Body, want)
	}
	if !f.tpm || f.sb || !f.disk || !f.escrow || f.identity != "hybrid" || f.control != testOrg+":own" || f.attestation != "report" {
		t.Errorf("the policy changed: %+v", f)
	}

	code, out, _ = cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "off", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["attestation"] != "off" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
	if rs := d.requests("PUT", attPolicyPath); len(rs) != 2 || !strings.Contains(rs[1].Body, `"attestation":"off"`) {
		t.Errorf("puts %+v", rs)
	}
}

// A change to enforce without --yes sends no confirm, prints the preview of
// the 422 and exits 1 with nothing changed.
func TestFleetAttestationSetEnforcePreview(t *testing.T) {
	d, f := newAttFleet(t, "report")
	code, out, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "enforce")
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s %s", code, out, e)
	}
	hasAll(t, "preview", out, "to enforce", "12     devices in the fleet", "3      would be restricted", "2      are restricted now",
		"7      are attested", "1      are waived", "1      cannot be attested")
	if strings.Contains(out, "never asked") || strings.Contains(out, "cannot be verified") {
		t.Errorf("zero rows shown: %s", out)
	}
	hasAll(t, "stderr", e, "not changed", "--yes")
	if strings.Contains(d.one("PUT", attPolicyPath).Body, "confirm") {
		t.Errorf("body %s carries confirm", d.one("PUT", attPolicyPath).Body)
	}
	if f.attestation != "report" {
		t.Errorf("the preview changed the setting to %q", f.attestation)
	}

	code, out, _ = cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "enforce", "--json")
	var j struct {
		Changed bool
		Preview map[string]any
	}
	if err := json.Unmarshal([]byte(out), &j); code != 1 || err != nil || j.Changed || j.Preview["would_restrict"] != float64(3) || j.Preview["direction"] != "enable" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

func TestFleetAttestationSetEnforceYes(t *testing.T) {
	d, f := newAttFleet(t, "report")
	code, out, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "enforce", "--yes")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "set", out, "Fleet prod: attestation enforce.")
	want := `{"require_tpm":true,"require_secure_boot":false,"require_disk_encryption":true,"require_recovery_key_escrow":true,"attestation":"enforce","confirm":true}`
	if put := d.one("PUT", attPolicyPath); put.Body != want {
		t.Errorf("body %s, want %s", put.Body, want)
	}
	if f.attestation != "enforce" {
		t.Errorf("setting %q", f.attestation)
	}
}

// Leaving enforce is previewed as well, and with --yes a 422 is an error from
// the API, not a preview to confirm again.
func TestFleetAttestationLeaveEnforceAndRefusedYes(t *testing.T) {
	d, f := newAttFleet(t, "enforce")
	code, out, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "report")
	if code != 1 || !strings.Contains(out, "2      are restricted now") || !strings.Contains(e, "not changed") || f.attestation != "enforce" {
		t.Fatalf("exit %d out %q err %q setting %q", code, out, e, f.attestation)
	}
	code, out, e = cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "report", "--yes")
	if code != 0 || f.attestation != "report" || !strings.Contains(d.requests("PUT", attPolicyPath)[1].Body, `"confirm":true`) {
		t.Fatalf("exit %d out %q err %q setting %q", code, out, e, f.attestation)
	}

	// An API that answers 422 to a confirmed request: shown as the refusal it is.
	d2 := newDocAPI(t)
	d2.devicesByName()
	d2.json("GET "+attPolicyPath, 200, map[string]any{"data": map[string]any{"require_tpm": true}})
	d2.json("PUT "+attPolicyPath, 422, map[string]any{"success": false, "msg": "nope", "data": map[string]any{"error_code": "confirmation_required"}})
	code, out, e = cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "enforce", "--yes")
	if code != 1 || out != "" || strings.Contains(e, "run again with --yes") || !strings.Contains(e, "nope") {
		t.Errorf("exit %d out %q err %q", code, out, e)
	}
}

func TestFleetAttestationSetErrors(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(f *attFleet)
		mode string
		want string
	}{
		{"enforce off on the platform", func(f *attFleet) { f.enforceEnabled = false }, "enforce", "boot attestation enforcement is not enabled on this platform"},
		{"invalid", func(*attFleet) {}, "report", ""},
		{"old backend", func(f *attFleet) { f.oldBackend = true }, "report", "Invalid request body"},
	} {
		_, f := newAttFleet(t, "")
		c.do(f)
		code, out, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", c.mode, "--yes")
		if c.name == "invalid" {
			if code != 0 {
				t.Errorf("%s: exit %d %s", c.name, code, e)
			}
			continue
		}
		if code != 1 || out != "" || !strings.Contains(e, c.want) || strings.Contains(e, "server had a problem") {
			t.Errorf("%s: exit %d out %q err %q", c.name, code, out, e)
		}
		if f.attestation != "" {
			t.Errorf("%s: the setting changed to %q", c.name, f.attestation)
		}
	}

	d := newDocAPI(t)
	d.devicesByName()
	d.json("GET "+attPolicyPath, 200, map[string]any{"data": map[string]any{}})
	d.json("PUT "+attPolicyPath, 403, map[string]any{"success": false, "msg": "Access denied"})
	if code, _, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "report"); code != 1 || !strings.Contains(e, "permission denied") {
		t.Errorf("403: exit %d %q", code, e)
	}
	d.json("PUT "+attPolicyPath, 400, map[string]any{"success": false, "msg": `invalid security policy: attestation must be "off", "report" or "enforce"`})
	if code, _, e := cliIn(t, "", "fleet", "attestation", "set", "prod", "--mode", "report"); code != 1 || !strings.Contains(e, `attestation must be "off"`) {
		t.Errorf("400: exit %d %q", code, e)
	}
}

func TestFleetAttestationSetUsage(t *testing.T) {
	d, _ := newAttFleet(t, "")
	for _, args := range [][]string{{"set", "prod"}, {"set", "prod", "--mode", "block"}, {"set", "--mode", "report"}} {
		code, _, e := cliIn(t, "", append([]string{"fleet", "attestation"}, args...)...)
		if code != 2 || e == "" {
			t.Errorf("%v: exit %d %q, want 2", args, code, e)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.reqs {
		if strings.Contains(r.Path, "security-policy") {
			t.Errorf("a usage error sent %s %s", r.Method, r.Path)
		}
	}
}

// policyBody is what `control follow` and `control unfollow` send back: it
// must not name attestation (nor confirm), because the API keeps what is
// omitted and a stale copy would undo a change made since the read.
func TestPolicyBodyLeavesAttestationAlone(t *testing.T) {
	var p policyBody
	view := `{"require_tpm":true,"require_secure_boot":true,"require_disk_encryption":false,"require_recovery_key_escrow":true,` +
		`"workload_host_access":{"privileged":true},"identity":"hybrid","control":"c","attestation":"enforce",` +
		`"attestation_counts":{"attested":1},"devices_total":1}`
	if err := json.Unmarshal([]byte(view), &p); err != nil {
		t.Fatal(err)
	}
	p.Control = nil
	b, _ := json.Marshal(&p)
	if got, want := string(b), `{"require_tpm":true,"require_secure_boot":true,"require_disk_encryption":false,"require_recovery_key_escrow":true}`; got != want {
		t.Errorf("policyBody marshals as %s, want %s", got, want)
	}

	// Through the command: unfollow against a fleet that enforces.
	d, f := newAttFleet(t, "enforce")
	keys := t.TempDir()
	if err := os.Chmod(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMRL_CONTROL_KEYS", keys)
	code, out, e := cliIn(t, "", "control", "unfollow", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	put := d.one("PUT", attPolicyPath)
	if strings.Contains(put.Body, "attestation") || strings.Contains(put.Body, "confirm") {
		t.Errorf("unfollow sends %s", put.Body)
	}
	if f.attestation != "enforce" || f.control != "" {
		t.Errorf("setting %q control %q after unfollow", f.attestation, f.control)
	}
}

// ---- devices ----

const attDeviceFailed = `{"success":true,"msg":"Success","code":200,"data":{"id":"` + testDevice + `","name":"edge-1","status":"online",` +
	`"attestation":{"verdict":"failed","reason":"log_replay_mismatch","reason_text":"The boot log does not match the quote.","release_version":"1.4.0",` +
	`"checked_at":"2026-12-10T01:00:00Z","valid_until":"2026-12-12T01:00:00Z","ek_vendor":"lab",` +
	`"waiver":{"until":"2026-12-10T13:00:00Z","reason":"lab bring-up","by":"user-1"}},` +
	`"restricted":{"reason":"attestation","reason_text":"The device is restricted until its boot verifies.","since":"2026-12-10T02:00:00Z"}}}`

const attDeviceNever = `{"success":true,"msg":"Success","code":200,"data":{"id":"` + testDevice + `","name":"edge-1","status":"online"}}`

func attDevices(t *testing.T, routes map[string]blRoute) *docAPI { return blAPI(t, routes) }

func TestDeviceAttestationShow(t *testing.T) {
	d := attDevices(t, map[string]blRoute{"GET " + attDevPath: {200, attDeviceFailed}})
	code, out, e := cliIn(t, "", "device", "attestation", "show", "edge-1")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "show", out, "Device edge-1", "verdict      failed", "The boot log does not match the quote.", "release      1.4.0",
		"checked      2026-12-10T01:00:00Z", "valid until  2026-12-12T01:00:00Z", "lab root     lab",
		"The device is restricted until its boot verifies. since 2026-12-10T02:00:00Z",
		"until 2026-12-10T13:00:00Z by user-1: lab bring-up")
	assertCommon(t, d.one("GET", attDevPath))

	code, out, _ = cliIn(t, "", "device", "attestation", "show", "edge-1", "--json")
	var got struct {
		DeviceID    string `json:"device_id"`
		Attestation map[string]any
		Restricted  map[string]any
	}
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got.DeviceID != testDevice ||
		got.Attestation["verdict"] != "failed" || got.Restricted["reason"] != "attestation" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

// A device never asked, and an API that has no attestation keys: no verdict,
// not restricted, no waiver; nothing is invented.
func TestDeviceAttestationShowNeverAsked(t *testing.T) {
	attDevices(t, map[string]blRoute{"GET " + attDevPath: {200, attDeviceNever}})
	code, out, e := cliIn(t, "", "device", "attestation", "show", "edge-1")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "never", out, "verdict      not asked", "restricted   no", "waiver       none")
	for _, s := range []string{"reason", "release", "checked", "lab root"} {
		if strings.Contains(out, s) {
			t.Errorf("shows %q for a device never asked: %s", s, out)
		}
	}
	code, out, _ = cliIn(t, "", "device", "attestation", "show", "edge-1", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["attestation"] != nil || got["restricted"] != nil {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

// A waiver on a device that was never asked has no verdict.
func TestDeviceAttestationShowWaiverOnly(t *testing.T) {
	attDevices(t, map[string]blRoute{"GET " + attDevPath: {200,
		`{"success":true,"data":{"id":"` + testDevice + `","attestation":{"waiver":{"until":"2026-12-10T13:00:00Z","reason":"r","by":"u"}}}}`}})
	code, out, _ := cliIn(t, "", "device", "attestation", "show", "edge-1")
	hasAll(t, "waiver only", out, "verdict      not asked", "until 2026-12-10T13:00:00Z by u: r")
	if code != 0 {
		t.Errorf("exit %d", code)
	}
}

func TestDeviceAttestationShowTextHandling(t *testing.T) {
	attDevices(t, map[string]blRoute{"GET " + attDevPath: {200,
		`{"success":true,"data":{"id":"` + testDevice + `","attestation":{"verdict":"failed","reason":"future_code","checked_at":"x","valid_until":"y"},` +
			`"restricted":{"reason":"future","since":"z"}}}`}})
	_, out, _ := cliIn(t, "", "device", "attestation", "show", "edge-1")
	hasAll(t, "codes", out, "reason       future_code", "restricted   future since z")
	attDevices(t, map[string]blRoute{"GET " + attDevPath: {200,
		`{"success":true,"data":{"id":"` + testDevice + `","attestation":{"verdict":"failed","reason_text":"bad\u001b[2Jtext","waiver":{"until":"u","reason":"a\u001b[2Jb","by":"c"}}}}`}})
	_, out, _ = cliIn(t, "", "device", "attestation", "show", "edge-1")
	if strings.Contains(out, "\x1b") {
		t.Errorf("control character reached the terminal: %q", out)
	}
}

func TestDeviceAttestationWaive(t *testing.T) {
	const reply200 = `{"success":true,"msg":"attestation waiver set","code":200,"data":{"device_id":"` + testDevice + `","waiver":{"until":"2026-12-10T13:00:00Z","reason":"lab bring-up","by":"user-1"}}}`
	d := attDevices(t, map[string]blRoute{"POST " + attWaiverPath: {200, reply200}})
	code, out, e := cliIn(t, "", "device", "attestation", "waive", "edge-1", "--reason", "lab bring-up")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "waive", out, "Device edge-1: boot attestation waived until 2026-12-10T13:00:00Z.")
	post := d.one("POST", attWaiverPath)
	assertCommon(t, post)
	if post.Body != `{"reason":"lab bring-up"}` {
		t.Errorf("body %s", post.Body)
	}

	code, out, e = cliIn(t, "", "device", "attestation", "waive", "edge-1", "--reason", "lab bring-up", "--minutes", "240", "--json")
	var got struct{ Waiver map[string]any }
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got.Waiver["by"] != "user-1" {
		t.Fatalf("json: %d %v %s %s", code, err, out, e)
	}
	if rs := d.requests("POST", attWaiverPath); len(rs) != 2 || rs[1].Body != `{"minutes":240,"reason":"lab bring-up"}` {
		t.Errorf("posts %+v", rs)
	}
}

func TestDeviceAttestationWaiveErrors(t *testing.T) {
	for _, c := range []struct {
		name, body string
		status     int
		want       string
	}{
		{"validation", `{"success":false,"msg":"waiver minutes must be between 1 and 1440","code":400}`, 400, "waiver minutes must be between 1 and 1440"},
		{"denied", `{"success":false,"msg":"Access denied","code":403}`, 403, "permission denied"},
		{"other tenant", `{"success":false,"msg":"Resource not found","code":404}`, 404, "not found"},
		{"unavailable", `{"success":false,"msg":"attestation waivers are not available on this platform","code":503}`, 503, "attestation waivers are not available on this platform"},
	} {
		attDevices(t, map[string]blRoute{"POST " + attWaiverPath: {c.status, c.body}, "DELETE " + attWaiverPath: {c.status, c.body}})
		code, out, e := cliIn(t, "", "device", "attestation", "waive", "edge-1", "--reason", "x", "--minutes", "5000")
		if code != 1 || out != "" || !strings.Contains(e, c.want) || strings.Contains(e, "server had a problem") {
			t.Errorf("%s: exit %d out %q err %q", c.name, code, out, e)
		}
		code, out, e = cliIn(t, "", "device", "attestation", "unwaive", "edge-1")
		if code != 1 || out != "" || !strings.Contains(e, c.want) {
			t.Errorf("%s unwaive: exit %d out %q err %q", c.name, code, out, e)
		}
	}
}

func TestDeviceAttestationWaiveUsage(t *testing.T) {
	d := attDevices(t, nil)
	for _, args := range [][]string{
		{"waive", "edge-1"},
		{"waive", "edge-1", "--reason", "  "},
		{"waive", "edge-1", "--reason", "x", "--minutes", "0"},
		{"waive", "edge-1", "--reason", "x", "--minutes", "-3"},
		{"waive", "--reason", "x"},
		{"unwaive"},
	} {
		code, _, e := cliIn(t, "", append([]string{"device", "attestation"}, args...)...)
		if code != 2 || e == "" {
			t.Errorf("%v: exit %d %q, want 2", args, code, e)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.reqs {
		if strings.Contains(r.Path, "attestation") {
			t.Errorf("a usage error sent %s %s", r.Method, r.Path)
		}
	}
}

func TestDeviceAttestationUnwaive(t *testing.T) {
	d := attDevices(t, map[string]blRoute{"DELETE " + attWaiverPath: {200, `{"success":true,"msg":"attestation waiver ended","code":200,"data":{"device_id":"` + testDevice + `"}}`}})
	code, out, e := cliIn(t, "", "device", "attestation", "unwaive", "edge-1")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "unwaive", out, "Device edge-1: attestation waiver ended.")
	del := d.one("DELETE", attWaiverPath)
	assertCommon(t, del)
	if del.Body != "" {
		t.Errorf("body %q", del.Body)
	}
	code, out, _ = cliIn(t, "", "device", "attestation", "unwaive", "edge-1", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["device_id"] != testDevice {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

func TestAttestationCommandsDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	for _, g := range [][]string{{"fleet", "attestation"}, {"device", "attestation"}} {
		grp, _, err := e.newRoot().Find(g)
		if err != nil || len(grp.Commands()) < 2 {
			t.Fatalf("%v group: %v", g, err)
		}
		for _, c := range grp.Commands() {
			if !strings.Contains(string(readme), "`admrl "+g[0]+" attestation "+c.Name()) {
				t.Errorf("README does not document %q", c.CommandPath())
			}
		}
	}
}
