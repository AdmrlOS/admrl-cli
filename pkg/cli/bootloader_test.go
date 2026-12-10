package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Bodies copied from the backend's as-built table (tests of the backend
// routes), byte for byte.
const (
	blGetSet   = `{"success":true,"msg":"Success","code":200,"data":{"enabled":true,"bootloader":"admiral-boot","finalize":false,"updated_at":"2026-12-10T00:00:00Z","updated_by":"user-1","counts":{"total":12,"grub":3,"unsupported":1,"blocked":2,"pending":1,"hop":1,"record":3,"finalized":1,"failed":0}}}`
	blGetNever = `{"success":true,"msg":"Success","code":200,"data":{"enabled":false,"bootloader":"","finalize":false,"counts":{"total":0,"grub":0,"unsupported":0,"blocked":0,"pending":0,"hop":0,"record":0,"finalized":0,"failed":0}}}`
	blPut200   = `{"success":true,"msg":"Fleet bootloader setting updated","code":200,"data":{"enabled":true,"bootloader":"admiral-boot","finalize":true,"updated_at":"2026-12-10T00:00:00.123Z","updated_by":"user-1","counts":{"total":12,"grub":3,"unsupported":1,"blocked":2,"pending":1,"hop":1,"record":3,"finalized":1,"failed":0}}}`
	blPut422   = `{"success":false,"msg":"this changes the boot path of the fleet's devices: send confirm true to apply it","code":422,"data":{"error_code":"confirmation_required","preview":{"total":12,"will_move":9,"will_finalize":0,"will_return":0,"blocked":2,"unsupported":1,"stays_finalized":0}}}`
	blPut503   = `{"success":false,"msg":"the bootloader setting is not enabled on this platform","code":503,"data":{"error_code":"bootloader_policy_disabled"}}`
	blPut400   = `{"success":false,"msg":"invalid bootloader setting: finalize needs bootloader \"admiral-boot\"","code":400}`
	blPut403   = `{"success":false,"msg":"Access denied","code":403}`
	blDevices  = `{"success":true,"msg":"Success","code":200,"data":{"devices":[{"device_id":"d1","name":"edge-1","stage":"blocked","reason_code":"sealed_org","reason":"Disk key is sealed under organisation Secure Boot keys","agent_version":"1.0.0","loader_boots":0,"attempts":0,"retry_at":null,"last_error":""},{"device_id":"d2","name":"edge-2","stage":"failed","reason_code":"record_failed","reason":"Turning on the loader's own boot record failed","agent_version":"1.0.0","loader_boots":0,"attempts":3,"retry_at":"2026-12-11T01:00:00Z","last_error":"esp write failed"}],"total":2,"counts":{"total":2,"grub":0,"unsupported":0,"blocked":1,"pending":0,"hop":0,"record":0,"finalized":0,"failed":1}}}`
)

type blRoute struct {
	status int
	body   string
}

const blPath = "/v1/fleets/" + testFleet2 + "/bootloader"

// blAPI serves a body with a status on a route and records nothing itself:
// docAPI records every request.
func blAPI(t *testing.T, routes map[string]blRoute) *docAPI {
	d := newDocAPI(t)
	d.devicesByName()
	for k, r := range routes {
		d.on(k, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(r.status)
			_, _ = io.WriteString(w, r.body+"\n")
		})
	}
	return d
}

func TestFleetBootloaderGet(t *testing.T) {
	d := blAPI(t, map[string]blRoute{"GET " + blPath: {200, blGetSet}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "get", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "get", out, "Fleet prod", "bootloader   admiral-boot", "2026-12-10T00:00:00Z by user-1",
		"12 devices: 3 grub, 1 unsupported, 2 blocked, 1 pending, 1 hop, 3 record, 1 finalized")
	if strings.Contains(out, "not enabled") || strings.Contains(out, "failed") {
		t.Errorf("shows a note the data does not call for: %s", out)
	}
	assertCommon(t, d.one("GET", blPath))

	code, out, _ = cliIn(t, "", "fleet", "bootloader", "get", "prod", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["bootloader"] != "admiral-boot" || got["updated_by"] != "user-1" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

func TestFleetBootloaderGetNeverSetAndDisabled(t *testing.T) {
	blAPI(t, map[string]blRoute{"GET " + blPath: {200, blGetNever}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "get", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "get", out, "not set (devices stay as they are)", "not enabled on this platform", "0 devices")
	if strings.Contains(out, " by ") {
		t.Errorf("never-set fleet shows an author: %s", out)
	}
}

// A change without --yes sends confirm false, prints the preview from the 422
// and exits 1; the fake changes nothing unless confirm is true.
func TestFleetBootloaderSetNeedsYes(t *testing.T) {
	d := blAPI(t, map[string]blRoute{"PUT " + blPath: {422, blPut422}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot")
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s %s", code, out, e)
	}
	hasAll(t, "preview", out, "12     devices in the fleet", "9      will move to admiral-boot", "2      are blocked or failed and will not move", "1      cannot take the setting")
	if strings.Contains(out, "will finalize") || strings.Contains(out, "will return") {
		t.Errorf("zero rows shown: %s", out)
	}
	hasAll(t, "stderr", e, "not changed", "--yes")
	put := d.one("PUT", blPath)
	assertCommon(t, put)
	if put.Body != `{"bootloader":"admiral-boot","confirm":false,"finalize":false}` {
		t.Errorf("body %s", put.Body)
	}

	code, out, _ = cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot", "--json")
	var j struct {
		Changed bool
		Preview map[string]int
	}
	if err := json.Unmarshal([]byte(out), &j); code != 1 || err != nil || j.Changed || j.Preview["will_move"] != 9 {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

func TestFleetBootloaderSetYes(t *testing.T) {
	d := blAPI(t, map[string]blRoute{"PUT " + blPath: {200, blPut200}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot", "--finalize", "--yes")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "set", out, "Fleet prod: bootloader admiral-boot, finalize on.", "next allowed reboot", "fleet bootloader devices prod", "12 devices: 3 grub")
	if put := d.one("PUT", blPath); put.Body != `{"bootloader":"admiral-boot","confirm":true,"finalize":true}` {
		t.Errorf("body %s", put.Body)
	}

	code, out, _ = cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot", "--finalize", "--yes", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["finalize"] != true || got["updated_at"] != "2026-12-10T00:00:00.123Z" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

// With --yes a 422 is an error from the API, not a preview to confirm again.
func TestFleetBootloaderSetYesRefused(t *testing.T) {
	blAPI(t, map[string]blRoute{"PUT " + blPath: {422, blPut422}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot", "--yes")
	if code != 1 || out != "" || strings.Contains(e, "run again with --yes") || !strings.Contains(e, "send confirm true") {
		t.Errorf("exit %d out %q err %q", code, out, e)
	}
}

func TestFleetBootloaderSetKinds(t *testing.T) {
	for _, c := range []struct {
		kind, wire, want string
	}{
		{"grub", "grub", "return to GRUB"},
		{"none", "", "Devices stay where they are."},
	} {
		d := blAPI(t, map[string]blRoute{"PUT " + blPath: {200, blPut200}})
		code, out, e := cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", c.kind, "--yes")
		if code != 0 {
			t.Fatalf("%s: exit %d %s %s", c.kind, code, out, e)
		}
		hasAll(t, c.kind, out, c.want)
		if put := d.one("PUT", blPath); put.Body != `{"bootloader":"`+c.wire+`","confirm":true,"finalize":false}` {
			t.Errorf("%s: body %s", c.kind, put.Body)
		}
	}
}

func TestFleetBootloaderSetErrors(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"disabled", 503, blPut503, "the bootloader setting is not enabled on this platform"},
		{"validation", 400, blPut400, "finalize needs bootloader"},
		{"denied", 403, blPut403, "permission denied"},
		{"fleet of another organisation", 404, `{"success":false,"msg":"Resource not found","code":404}`, "not found"},
		{"server", 503, `{"success":false,"msg":"down","code":503}`, "the server had a problem"},
	} {
		blAPI(t, map[string]blRoute{"PUT " + blPath: {c.status, c.body}})
		code, out, e := cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot", "--yes")
		if code != 1 || out != "" || !strings.Contains(e, c.want) {
			t.Errorf("%s: exit %d out %q err %q", c.name, code, out, e)
		}
	}
	// The 503 of a platform without the switch is not shown as a server fault.
	blAPI(t, map[string]blRoute{"PUT " + blPath: {503, blPut503}})
	_, _, e := cliIn(t, "", "fleet", "bootloader", "set", "prod", "--kind", "admiral-boot", "--yes")
	if strings.Contains(e, "server had a problem") {
		t.Errorf("platform switch shown as a fault: %s", e)
	}
}

func TestFleetBootloaderSetUsage(t *testing.T) {
	d := blAPI(t, nil)
	for _, args := range [][]string{
		{"set", "prod"},
		{"set", "prod", "--kind", "lilo"},
		{"set", "prod", "--kind", "grub", "--finalize"},
		{"set", "prod", "--kind", "none", "--finalize"},
		{"devices", "prod", "--page", "0"},
		{"devices", "prod", "--limit", "201"},
		{"devices", "prod", "--limit", "0"},
	} {
		code, _, e := cliIn(t, "", append([]string{"fleet", "bootloader"}, args...)...)
		if code != 2 || e == "" {
			t.Errorf("%v: exit %d %q, want 2", args, code, e)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.reqs {
		if strings.Contains(r.Path, "bootloader") {
			t.Errorf("a usage error sent %s %s", r.Method, r.Path)
		}
	}
}

func TestFleetBootloaderDevices(t *testing.T) {
	d := blAPI(t, map[string]blRoute{"GET " + blPath + "/devices": {200, blDevices}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "devices", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "devices", out, "DEVICE", "STAGE", "REASON", "RETRY AT", "LAST ERROR",
		"edge-1  blocked", "Disk key is sealed under organisation Secure Boot keys",
		"edge-2  failed", "Turning on the loader's own boot record failed", "2026-12-11T01:00:00Z", "esp write failed",
		"2 of 2 matching devices shown", "2 devices: 1 blocked, 1 failed")
	if r := d.one("GET", blPath+"/devices"); r.Query != "" {
		t.Errorf("query %q, want none", r.Query)
	}

	code, out, e = cliIn(t, "", "fleet", "bootloader", "devices", "prod", "--stage", "blocked", "--search", "edge", "--page", "2", "--limit", "50")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	rs := d.requests("GET", blPath+"/devices")
	q, _ := url.ParseQuery(rs[len(rs)-1].Query)
	if q.Get("stage") != "blocked" || q.Get("search") != "edge" || q.Get("page") != "2" || q.Get("limit") != "50" || len(q) != 4 {
		t.Errorf("query %v", q)
	}

	code, out, _ = cliIn(t, "", "fleet", "bootloader", "devices", "prod", "--json")
	var j struct {
		Devices []map[string]any
		Total   int
	}
	if err := json.Unmarshal([]byte(out), &j); code != 0 || err != nil || len(j.Devices) != 2 || j.Total != 2 || j.Devices[0]["reason_code"] != "sealed_org" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

// The API's text is shown as it is; a code from a newer agent that has no
// text is shown as the code; device-supplied text cannot move the cursor.
func TestFleetBootloaderDevicesTextHandling(t *testing.T) {
	body := `{"success":true,"msg":"Success","code":200,"data":{"devices":[` +
		`{"device_id":"d3","name":"edge-3","stage":"blocked","reason_code":"future_code","reason":"","agent_version":"2.0.0","loader_boots":0,"attempts":0,"retry_at":null,"last_error":""},` +
		`{"device_id":"d4","name":"","stage":"grub","reason_code":"","reason":"","agent_version":"","loader_boots":0,"attempts":0,"retry_at":null,"last_error":"bad\u001b[2Jtext"}` +
		`],"total":2,"counts":{"total":2,"grub":1,"unsupported":0,"blocked":1,"pending":0,"hop":0,"record":0,"finalized":0,"failed":0}}}`
	blAPI(t, map[string]blRoute{"GET " + blPath + "/devices": {200, body}})
	code, out, e := cliIn(t, "", "fleet", "bootloader", "devices", "prod")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "devices", out, "future_code", "d4")
	if strings.Contains(out, "\x1b") {
		t.Errorf("control character reached the terminal: %q", out)
	}
	blAPI(t, map[string]blRoute{"GET " + blPath + "/devices": {200, `{"success":true,"msg":"Success","code":200,"data":{"devices":[],"total":0,"counts":{"total":5,"grub":5}}}`}})
	code, out, _ = cliIn(t, "", "fleet", "bootloader", "devices", "prod", "--stage", "failed")
	if code != 0 || !strings.Contains(out, "No devices match. Fleet prod: 5 devices: 5 grub") {
		t.Errorf("empty: %d %q", code, out)
	}
}

func TestFleetBootloaderGetErrors(t *testing.T) {
	blAPI(t, map[string]blRoute{"GET " + blPath: {404, `{"success":false,"msg":"Resource not found","code":404}`}})
	code, _, e := cliIn(t, "", "fleet", "bootloader", "get", "prod")
	if code != 1 || !strings.Contains(e, "not found") {
		t.Errorf("exit %d %q", code, e)
	}
}
