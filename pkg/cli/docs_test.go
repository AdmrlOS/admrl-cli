package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testOrg    = "0b9f1c2e-1111-4222-8333-944455556666"
	testDevice = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
	testFleet  = "f1ee7000-0000-4000-8000-000000000001"
	testFleet2 = "f1ee7000-0000-4000-8000-000000000002"
)

type recorded struct {
	Method, Path, Query string
	Header              http.Header
	Body                string
}

// docAPI is a fake backend for the document routes. Handlers are keyed
// "METHOD /path"; every request is recorded.
type docAPI struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []recorded
	routes map[string]http.HandlerFunc
	// fallback serves requests no route matches (nil: 404).
	fallback http.HandlerFunc
}

func newDocAPI(t *testing.T) *docAPI {
	d := &docAPI{t: t, routes: map[string]http.HandlerFunc{}}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.reqs = append(d.reqs, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(b)})
		h := d.routes[r.Method+" "+r.URL.Path]
		if h == nil {
			h = d.fallback
		}
		d.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(b))
		if h == nil {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"message":"no route"}`)
			return
		}
		h(w, r)
	}))
	t.Cleanup(d.srv.Close)
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	t.Setenv("ADMRL_API", d.srv.URL)
	t.Setenv("ADMRL_ORG", "")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("CLICOLOR_FORCE", "")
	creds := map[string]any{"api": d.srv.URL, "token": "admrl_cli_t", "user_id": "u1",
		"expires_at": time.Now().Add(time.Hour), "org": testOrg}
	b, _ := json.Marshal(creds)
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *docAPI) on(key string, h http.HandlerFunc) { d.mu.Lock(); d.routes[key] = h; d.mu.Unlock() }

func (d *docAPI) json(key string, status int, body any) {
	d.on(key, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})
}

func (d *docAPI) requests(method, path string) []recorded {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []recorded
	for _, r := range d.reqs {
		if r.Method == method && r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

func (d *docAPI) one(method, path string) recorded {
	d.t.Helper()
	rs := d.requests(method, path)
	if len(rs) != 1 {
		d.t.Fatalf("%s %s: %d requests, want 1 (all: %+v)", method, path, len(rs), d.reqs)
	}
	return rs[0]
}

// assertCommon checks the headers every document call carries.
func assertCommon(t *testing.T, r recorded) {
	t.Helper()
	if got := r.Header.Get("Authorization"); got != "Bearer admrl_cli_t" {
		t.Errorf("%s %s Authorization = %q", r.Method, r.Path, got)
	}
	if got := r.Header.Get("X-Organization-ID"); got != testOrg {
		t.Errorf("%s %s X-Organization-ID = %q", r.Method, r.Path, got)
	}
	if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "admrl-cli/") {
		t.Errorf("%s %s User-Agent = %q", r.Method, r.Path, got)
	}
}

func bodyJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("body %q: %v", s, err)
	}
	return m
}

func deviceDoc(rv string, gen int, fleet string) map[string]any {
	return map[string]any{
		"apiVersion": "admrl.co/v1", "kind": "Device",
		"metadata": map[string]any{"id": testDevice, "name": "edge-1", "generation": gen, "resourceVersion": rv,
			"labels": map[string]any{"site": "syd"}},
		"spec":   map[string]any{"fleet": fleet, "workload": map[string]any{"override": map[string]any{}}},
		"status": map[string]any{"observedGeneration": gen, "protocol": 1},
	}
}

// devicesByName answers the name lookup the way /v1/devices does today.
func (d *docAPI) devicesByName() {
	d.on("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		items := []map[string]any{{"id": testDevice, "name": "edge-1"}, {"id": "aaaaaaaa-0000-4000-8000-000000000009", "name": "edge-10"}}
		if n := r.URL.Query().Get("name"); n == "dup" {
			items = []map[string]any{{"id": testDevice, "name": "dup"}, {"id": testFleet, "name": "dup"}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "msg": "Success", "data": items,
			"pagination": map[string]any{"page": 1, "limit": 100, "total": len(items), "totalPages": 1}})
	})
	d.on("GET /v1/fleets", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "message": "Success",
			"data": []map[string]any{{"id": testFleet2, "name": "prod"}, {"id": testFleet, "name": "staging"}}})
	})
}

func TestGetDeviceListTablePaginationAndLabels(t *testing.T) {
	d := newDocAPI(t)
	d.on("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		items := []map[string]any{{"id": "d1", "name": "edge-1", "status": "online", "fleet": map[string]any{"name": "prod"},
			"ipAddress": "10.0.0.5", "hardwareType": "rpi5", "has_override": true, "compliance": "good",
			"tags": []map[string]any{{"key": "site", "value": "syd"}}}}
		if page == "2" {
			items = []map[string]any{{"id": "d2", "name": "edge-2", "status": "offline", "fleet": map[string]any{"name": "prod"},
				"tags": []map[string]any{{"key": "site", "value": "mel"}}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "msg": "Success", "data": items,
			"pagination": map[string]any{"page": page, "limit": 100, "total": 2, "totalPages": 2}})
	})
	code, out, e := cli(t, "get", "devices")
	if code != 0 {
		t.Fatalf("get devices: %d %s", code, e)
	}
	for _, want := range []string{"NAME", "edge-1", "edge-2", "online", "prod"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
	rs := d.requests("GET", "/v1/devices")
	if len(rs) != 2 || !strings.Contains(rs[0].Query, "page=1") || !strings.Contains(rs[1].Query, "page=2") || !strings.Contains(rs[0].Query, "limit=100") {
		t.Fatalf("pagination: %+v", rs)
	}
	assertCommon(t, rs[0])
	if rs[0].Header.Get("Accept") != "application/json" {
		t.Errorf("Accept = %q", rs[0].Header.Get("Accept"))
	}

	code, out, _ = cli(t, "get", "devices", "-o", "wide", "-l", "site=syd")
	if code != 0 || !strings.Contains(out, "10.0.0.5") || !strings.Contains(out, "rpi5") || strings.Contains(out, "edge-2") {
		t.Fatalf("wide+label: %d\n%s", code, out)
	}
	last := d.requests("GET", "/v1/devices")
	if q := last[len(last)-1].Query; !strings.Contains(q, "labelSelector=site%3Dsyd") {
		t.Errorf("labelSelector not sent: %s", q)
	}

	code, out, _ = cli(t, "get", "devices", "-o", "yaml")
	if code != 0 || !strings.Contains(out, "kind: List") || !strings.Contains(out, "name: edge-2") {
		t.Fatalf("yaml list: %d\n%s", code, out)
	}
}

func TestGetFleetsAndConfigurations(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/fleets", 200, map[string]any{"success": true, "message": "Success", "data": []map[string]any{
		{"id": testFleet, "name": "prod", "devices": 12, "online": 11, "configuration_id": "cfg-1", "config_version": 4}}})
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []map[string]any{
		{"id": "c1", "name": "kiosk", "latest_version": 7, "status": "active"}}})
	code, out, e := cli(t, "get", "fleets")
	if code != 0 || !strings.Contains(out, "prod") || !strings.Contains(out, "cfg-1@v4") || !strings.Contains(out, "12") {
		t.Fatalf("fleets: %d %s %s", code, out, e)
	}
	code, out, e = cli(t, "get", "configs", "-o", "json")
	if code != 0 || !strings.Contains(out, `"latest_version": 7`) || !strings.Contains(out, `"kind": "List"`) {
		t.Fatalf("configurations json: %d %s %s", code, out, e)
	}
	code, out, _ = cli(t, "get", "configurations")
	if code != 0 || !strings.Contains(out, "kiosk") || !strings.Contains(out, "LATEST") {
		t.Fatalf("configurations: %d %s", code, out)
	}
	assertCommon(t, d.one("GET", "/v1/fleets"))
}

func TestGetDeviceDocumentByName(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	d.on("GET /v1/devices/"+testDevice+"/document", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"rv-7"`)
		_ = json.NewEncoder(w).Encode(deviceDoc("rv-7", 7, testFleet)) // bare document
	})
	code, out, e := cli(t, "get", "device", "edge-1", "-o", "yaml")
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"apiVersion: admrl.co/v1", "kind: Device", "resourceVersion: rv-7", "fleet: " + testFleet} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	lookup := d.one("GET", "/v1/devices")
	if !strings.Contains(lookup.Query, "name=edge-1") {
		t.Errorf("name lookup query = %s", lookup.Query)
	}
	assertCommon(t, lookup)
	doc := d.one("GET", "/v1/devices/"+testDevice+"/document")
	assertCommon(t, doc)
	if doc.Header.Get("Accept") != "application/json" {
		t.Errorf("document Accept = %q", doc.Header.Get("Accept"))
	}

	// Enveloped answer and id argument (no lookup), json output.
	d.json("GET /v1/devices/"+testDevice+"/document", 200, map[string]any{"message": "ok", "data": deviceDoc("rv-8", 8, testFleet)})
	code, out, _ = cli(t, "get", "device", testDevice, "-o", "json")
	if code != 0 || !strings.Contains(out, `"resourceVersion": "rv-8"`) || len(d.requests("GET", "/v1/devices")) != 1 {
		t.Fatalf("enveloped: %d %s", code, out)
	}

	if code, _, e := cli(t, "get", "device", "nope"); code != 1 || !strings.Contains(e, `no device named "nope"`) {
		t.Fatalf("unknown name: %d %s", code, e)
	}
	if code, _, e := cli(t, "get", "device", "dup"); code != 2 || !strings.Contains(e, "use the id") {
		t.Fatalf("ambiguous name: %d %s", code, e)
	}
}

func TestUsageAndOrgErrors(t *testing.T) {
	d := newDocAPI(t)
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"get", "device"}, 2, "missing <id|name>"},
		{[]string{"get", "widgets"}, 2, "unknown command"},
		{[]string{"get", "devices", "-o", "xml"}, 2, "unknown output"},
		{[]string{"get", "devices", "--bogus"}, 2, "bogus"},
		{[]string{"move", "device", "edge-1"}, 2, "--fleet is required"},
		{[]string{"move", "fleet", "x", "--fleet", "y"}, 2, "unknown flag"},
		{[]string{"override", "device", "edge-1"}, 2, "nothing to change"},
		{[]string{"override", "device", "edge-1", "--clear", "--set", "a=b"}, 2, "--clear cannot"},
		{[]string{"override", "device", "edge-1", "--set", "novalue"}, 2, "want key=value"},
		{[]string{"apply"}, 2, "usage"},
		{[]string{"diff", "-f"}, 2, "flag needs an argument"},
		{[]string{"edit", "device"}, 2, "usage"},
		{[]string{"watch", "device"}, 2, "usage"},
		{[]string{"use-org", "not-a-uuid"}, 2, "usage"},
	}
	for _, c := range cases {
		code, _, e := cli(t, c.args...)
		if code != c.code || !strings.Contains(e, c.want) {
			t.Errorf("%v: code %d stderr %q, want %d %q", c.args, code, e, c.code, c.want)
		}
	}
	if len(d.reqs) != 0 {
		t.Errorf("usage errors reached the server: %+v", d.reqs)
	}
	// No organisation anywhere.
	b, _ := json.Marshal(map[string]any{"api": d.srv.URL, "token": "admrl_cli_t", "expires_at": time.Now().Add(time.Hour)})
	_ = os.WriteFile(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json"), b, 0o600)
	if code, _, e := cli(t, "get", "devices"); code != 2 || !strings.Contains(e, "no organisation selected") {
		t.Fatalf("no org: %d %s", code, e)
	}
	// --org flag and ADMRL_ORG both work; use-org persists.
	d.json("GET /v1/fleets", 200, map[string]any{"data": []any{}, "message": "ok"})
	if code, _, e := cli(t, "get", "fleets", "--org", testOrg); code != 0 {
		t.Fatalf("--org: %d %s", code, e)
	}
	if code, _, e := cli(t, "use-org", strings.ToUpper(testOrg)); code != 0 {
		t.Fatalf("use-org: %d %s", code, e)
	}
	if code, out, _ := cli(t, "use-org"); code != 0 || strings.TrimSpace(out) != testOrg {
		t.Fatalf("use-org show: %d %q", code, out)
	}
	if code, _, _ := cli(t, "get", "fleets"); code != 0 {
		t.Fatal("saved org not used")
	}
	for _, r := range d.requests("GET", "/v1/fleets") {
		assertCommon(t, r)
	}
}

func Test401DoesNotSignOut(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/fleets", 401, map[string]any{"message": "Unauthorized"})
	code, _, e := cli(t, "get", "fleets")
	if code != 1 || !strings.Contains(e, "did not accept your login") {
		t.Fatalf("%d %s", code, e)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json")); err != nil {
		t.Fatal("a 401 on a document route cleared the login")
	}
}

// fakeEditor installs an $EDITOR that rewrites the fleet id in the file.
func fakeEditor(t *testing.T, from, to string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell editor script")
	}
	script := filepath.Join(t.TempDir(), "ed.sh")
	body := fmt.Sprintf("#!/bin/sh\nsed 's/%s/%s/' \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n", from, to)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", script)
}

func renderReply(from, to string) map[string]any {
	return map[string]any{"revision": "abcdef0123456789", "bundle": map[string]any{},
		"diff": []map[string]any{{"path": "spec.fleet", "from": from, "to": to}}}
}

func TestEditRenderConfirmPut(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	docPath := "/v1/devices/" + testDevice + "/document"
	d.json("GET "+docPath, 200, deviceDoc("rv-7", 7, testFleet))
	d.json("POST "+docPath+":render", 200, renderReply(testFleet, testFleet2))
	d.json("PUT "+docPath, 200, deviceDoc("rv-8", 8, testFleet2))
	fakeEditor(t, testFleet, testFleet2)

	code, out, e := cli(t, "edit", "device", "edge-1", "--yes")
	if code != 0 {
		t.Fatalf("edit: %d %s", code, e)
	}
	if !strings.Contains(out, "~ spec.fleet: "+testFleet+" -> "+testFleet2) || !strings.Contains(out, "device/edge-1 edited (generation 8)") {
		t.Fatalf("edit output:\n%s", out)
	}
	ren := d.one("POST", docPath+":render")
	assertCommon(t, ren)
	if ren.Query != "dryRun=1" || ren.Header.Get("Content-Type") != "application/json" {
		t.Errorf("render request: %+v", ren)
	}
	rb := bodyJSON(t, ren.Body)
	if rb["spec"].(map[string]any)["fleet"] != testFleet2 || rb["status"] != nil {
		t.Errorf("render body: %s", ren.Body)
	}
	put := d.one("PUT", docPath)
	assertCommon(t, put)
	if put.Header.Get("If-Match") != "rv-7" || put.Header.Get("Content-Type") != "application/json" {
		t.Errorf("PUT headers: %v", put.Header)
	}
	pb := bodyJSON(t, put.Body)
	if pb["spec"].(map[string]any)["fleet"] != testFleet2 || pb["status"] != nil || pb["kind"] != "Device" {
		t.Errorf("PUT body: %s", put.Body)
	}
}

func TestEditDeclineConflictAndNoChange(t *testing.T) {
	d := newDocAPI(t)
	docPath := "/v1/devices/" + testDevice + "/document"
	d.on("GET "+docPath, func(w http.ResponseWriter, r *http.Request) {
		doc := deviceDoc("", 7, testFleet) // no metadata.resourceVersion: ETag is used
		w.Header().Set("ETag", `W/"rv-etag"`)
		_ = json.NewEncoder(w).Encode(doc)
	})
	d.json("POST "+docPath+":render", 200, renderReply(testFleet, testFleet2))
	d.json("PUT "+docPath, 409, map[string]any{"message": "resourceVersion mismatch"})
	fakeEditor(t, testFleet, testFleet2)

	// Declined at the prompt: nothing is written.
	var outb, errb strings.Builder
	code := run([]string{"edit", "device", testDevice}, io.NopCloser(strings.NewReader("n\n")), &outb, &errb)
	if code != 0 || !strings.Contains(errb.String(), "Not applied") || len(d.requests("PUT", docPath)) != 0 {
		t.Fatalf("decline: %d %s", code, errb.String())
	}
	// Accepted, server reports a conflict: exit 3, edits kept.
	outb.Reset()
	errb.Reset()
	code = run([]string{"edit", "device", testDevice}, io.NopCloser(strings.NewReader("y\n")), &outb, &errb)
	if code != 3 || !strings.Contains(errb.String(), "conflict") || !strings.Contains(errb.String(), "your edits are in") {
		t.Fatalf("conflict: %d %s", code, errb.String())
	}
	if got := d.one("PUT", docPath).Header.Get("If-Match"); got != "rv-etag" {
		t.Errorf("If-Match from ETag = %q", got)
	}
	// Editor that changes nothing: no render, no PUT.
	fakeEditor(t, "zzz-no-match", "yyy")
	before := len(d.requests("POST", docPath+":render"))
	if code, _, e := cli(t, "edit", "device", testDevice); code != 0 || !strings.Contains(e, "no changes") {
		t.Fatalf("no-op edit: %d %s", code, e)
	}
	if len(d.requests("POST", docPath+":render")) != before {
		t.Error("no-op edit rendered")
	}
}

func TestEditValidationError(t *testing.T) {
	d := newDocAPI(t)
	docPath := "/v1/devices/" + testDevice + "/document"
	d.json("GET "+docPath, 200, deviceDoc("rv-7", 7, testFleet))
	d.json("POST "+docPath+":render", 400, map[string]any{"message": "validation failed",
		"data": map[string]any{"errors": []map[string]any{{"path": "spec.fleet", "message": "fleet not found"}}}})
	fakeEditor(t, testFleet, testFleet2)
	code, _, e := cli(t, "edit", "device", testDevice, "--yes")
	if code != 1 || !strings.Contains(e, "validation failed") || !strings.Contains(e, "spec.fleet: fleet not found") {
		t.Fatalf("%d %s", code, e)
	}
	if len(d.requests("PUT", docPath)) != 0 {
		t.Fatal("PUT after a failed render")
	}
}

const applyYAML = `# a device and a fleet
apiVersion: admrl.co/v1
kind: Device
metadata:
  id: ` + testDevice + `
  name: edge-1
  resourceVersion: "rv-7"
spec:
  fleet: ` + testFleet2 + `
status:
  protocol: 1
---
apiVersion: admrl.co/v1
kind: Fleet
metadata:
  name: prod
spec:
  configuration: {id: cfg-1, version: 5}
`

func TestApply(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	devPath := "/v1/devices/" + testDevice + "/document"
	fleetPath := "/v1/fleets/" + testFleet2 + "/document"
	d.json("PUT "+devPath, 200, map[string]any{"message": "ok", "data": deviceDoc("rv-8", 8, testFleet2)})
	d.json("PUT "+fleetPath, 200, map[string]any{"apiVersion": "admrl.co/v1", "kind": "Fleet", "metadata": map[string]any{"id": testFleet2, "name": "prod", "generation": 3}})
	file := filepath.Join(t.TempDir(), "docs.yaml")
	_ = os.WriteFile(file, []byte(applyYAML), 0o600)

	code, out, e := cli(t, "apply", "-f", file)
	if code != 0 {
		t.Fatalf("apply: %d %s", code, e)
	}
	if !strings.Contains(out, "device/edge-1 configured (generation 8)") || !strings.Contains(out, "fleet/prod configured (generation 3)") {
		t.Fatalf("apply output:\n%s", out)
	}
	dp := d.one("PUT", devPath)
	assertCommon(t, dp)
	if dp.Header.Get("If-Match") != "rv-7" {
		t.Errorf("device If-Match = %q", dp.Header.Get("If-Match"))
	}
	if b := bodyJSON(t, dp.Body); b["status"] != nil || b["spec"].(map[string]any)["fleet"] != testFleet2 {
		t.Errorf("device body: %s", dp.Body)
	}
	fp := d.one("PUT", fleetPath)
	if _, has := fp.Header["If-Match"]; has {
		t.Errorf("fleet without resourceVersion sent If-Match %q", fp.Header.Get("If-Match"))
	}
	if !strings.Contains(d.one("GET", "/v1/fleets").Query, "name=prod") {
		t.Error("fleet name not resolved via ?name=")
	}
	if b := bodyJSON(t, fp.Body); b["spec"].(map[string]any)["configuration"].(map[string]any)["version"] != float64(5) {
		t.Errorf("fleet body: %s", fp.Body)
	}

	// stdin, conflict -> 3.
	d.json("PUT "+devPath, 409, map[string]any{"message": "stale resourceVersion"})
	var outb, errb strings.Builder
	code = run([]string{"apply", "-f", "-"}, io.NopCloser(strings.NewReader(strings.Split(applyYAML, "---")[0])), &outb, &errb)
	if code != 3 || !strings.Contains(errb.String(), "conflict") || !strings.Contains(errb.String(), "rv-7") {
		t.Fatalf("apply conflict: %d %s", code, errb.String())
	}

	// --dry-run renders and does not PUT.
	puts := len(d.requests("PUT", devPath))
	d.json("POST "+devPath+":render", 200, renderReply(testFleet, testFleet2))
	d.json("POST "+fleetPath+":render", 200, map[string]any{"revision": "r2", "diff": []any{}})
	code, out, e = cli(t, "apply", "-f", file, "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run exit %d %s", code, e)
	}
	if !strings.Contains(out, "device/edge-1 (dry run)") || !strings.Contains(out, "~ spec.fleet") {
		t.Fatalf("dry-run output:\n%s", out)
	}
	if len(d.requests("PUT", devPath)) != puts {
		t.Fatal("--dry-run wrote")
	}
	if r := d.requests("POST", devPath+":render"); len(r) != 1 || r[0].Query != "dryRun=1" {
		t.Fatalf("dry-run render: %+v", r)
	}

	// Bad documents.
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("apiVersion: admrl.co/v1\nkind: Widget\nmetadata: {id: x}\n"), 0o600)
	if code, _, e := cli(t, "apply", "-f", bad); code != 1 || !strings.Contains(e, `unsupported kind "Widget"`) {
		t.Fatalf("bad kind: %d %s", code, e)
	}
	_ = os.WriteFile(bad, []byte("kind: Device\nspec: [unclosed\n"), 0o600)
	if code, _, _ := cli(t, "apply", "-f", bad); code != 1 {
		t.Fatalf("bad yaml: %d", code)
	}
}

func TestDiffFleetRolloutPreview(t *testing.T) {
	d := newDocAPI(t)
	fleetPath := "/v1/fleets/" + testFleet + "/document"
	d.json("POST "+fleetPath+":render", 200, map[string]any{"revision": "r1", "diff": []any{},
		"devices": []map[string]any{
			{"deviceId": testDevice, "name": "edge-1", "diff": []map[string]any{{"path": "workload.image", "from": "app:1", "to": "app:2"}}},
			{"deviceId": "d2", "name": "edge-2", "diff": []map[string]any{}},
		}})
	file := filepath.Join(t.TempDir(), "f.yaml")
	_ = os.WriteFile(file, []byte("apiVersion: admrl.co/v1\nkind: Fleet\nmetadata: {id: "+testFleet+", name: prod}\nspec: {configuration: {id: c, version: 2}}\n"), 0o600)
	code, out, e := cli(t, "diff", "-f", file)
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"fleet/prod (revision r1)", "device/edge-1:", "~ workload.image: app:1 -> app:2", "device/edge-2:", "No changes."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	r := d.one("POST", fleetPath+":render")
	assertCommon(t, r)
	if r.Query != "dryRun=1" || bodyJSON(t, r.Body)["kind"] != "Fleet" {
		t.Errorf("render request: %+v", r)
	}
	if len(d.requests("PUT", fleetPath)) != 0 {
		t.Fatal("diff wrote")
	}
}

func TestMove(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	devPath := "/v1/devices/" + testDevice + "/document"
	d.json("PATCH "+devPath, 200, deviceDoc("rv-9", 9, testFleet2))
	code, out, e := cli(t, "move", "device", "edge-1", "--fleet", "prod")
	if code != 0 || !strings.Contains(out, "device/edge-1 moved to fleet prod") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	p := d.one("PATCH", devPath)
	assertCommon(t, p)
	if p.Header.Get("Content-Type") != "application/merge-patch+json" {
		t.Errorf("Content-Type = %q", p.Header.Get("Content-Type"))
	}
	if p.Body != `{"spec":{"fleet":"`+testFleet2+`"}}` {
		t.Errorf("body = %s", p.Body)
	}
	if !strings.Contains(d.one("GET", "/v1/fleets").Query, "name=prod") {
		t.Error("fleet not resolved by name")
	}
	d.json("PATCH "+devPath, 409, map[string]any{"error": "device_busy"})
	if code, _, e := cli(t, "move", "device", testDevice, "--fleet", testFleet); code != 3 || !strings.Contains(e, "conflict") {
		t.Fatalf("409: %d %s", code, e)
	}
	if _, _, e := cli(t, "move", "device", testDevice, "--fleet", testFleet); strings.Contains(e, "--acknowledge") {
		t.Fatalf("a conflict that is not a refused move offers to acknowledge it: %s", e)
	}
	d.json("PATCH "+devPath, 409, map[string]any{"data": map[string]any{
		"error": "fleet_move_unacknowledged", "message": "m", "reasons": []string{"os_downgrade", "security_downgrade"},
		"preview": map[string]any{
			"os": map[string]any{"current_version": "1.2.9", "target_version": "1.2.3"},
			"changes": []map[string]any{
				{"setting": "policy.security.workloadConfinement", "from": "enforce", "security_downgrade": true},
				{"setting": "power.mode", "from": "7W", "to": "15W"},
			},
		},
	}})
	code, _, e = cli(t, "move", "device", testDevice, "--fleet", testFleet)
	for _, want := range []string{"1.2.9 to 1.2.3", "workloadConfinement: enforce to not set", "--acknowledge os_downgrade,security_downgrade"} {
		if code != 3 || !strings.Contains(e, want) {
			t.Errorf("refused move: %d, no %q in %s", code, want, e)
		}
	}
	if strings.Contains(e, "power.mode") {
		t.Errorf("a harmless change is listed as a loss: %s", e)
	}
	d.json("PATCH "+devPath, 200, deviceDoc("rv-10", 10, testFleet2))
	if code, _, e := cli(t, "move", "device", testDevice, "--fleet", testFleet, "--acknowledge", "os_downgrade,security_downgrade"); code != 0 {
		t.Fatalf("acknowledged: %d %s", code, e)
	}
	reqs := d.requests("PATCH", devPath)
	if h := reqs[len(reqs)-1].Header.Get("X-Admrl-Acknowledge"); h != "os_downgrade,security_downgrade" {
		t.Errorf("acknowledge header = %q", h)
	}
	if h := reqs[0].Header.Get("X-Admrl-Acknowledge"); h != "" {
		t.Errorf("a plain move acknowledges %q", h)
	}
	if code, _, e := cli(t, "move", "device", testDevice, "--fleet", "nowhere"); code != 1 || !strings.Contains(e, `no fleet named "nowhere"`) {
		t.Fatalf("unknown fleet: %d %s", code, e)
	}
}

func TestOverride(t *testing.T) {
	d := newDocAPI(t)
	devPath := "/v1/devices/" + testDevice + "/document"
	d.json("PATCH "+devPath, 200, map[string]any{"message": "ok"})
	start := time.Now()
	code, out, e := cli(t, "override", "device", testDevice, "--set", "env.LOG_LEVEL=debug", "--set", "env.PORT=8080",
		"--set", "desiredState=stopped", "--unset", "env.OLD", "--expires", "2h")
	if code != 0 || !strings.Contains(out, "override updated (expires ") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	p := d.one("PATCH", devPath)
	assertCommon(t, p)
	if p.Header.Get("Content-Type") != "application/merge-patch+json" {
		t.Errorf("Content-Type = %q", p.Header.Get("Content-Type"))
	}
	wl := bodyJSON(t, p.Body)["spec"].(map[string]any)["workload"].(map[string]any)
	ov := wl["override"].(map[string]any)
	env := ov["environment"].(map[string]any)
	if env["LOG_LEVEL"] != "debug" || env["PORT"] != "8080" || ov["desiredState"] != "stopped" {
		t.Errorf("override = %v", ov)
	}
	if v, has := env["OLD"]; !has || v != nil {
		t.Errorf("--unset did not null env.OLD: %v", env)
	}
	exp, err := time.Parse(time.RFC3339, wl["expiresAt"].(string))
	if err != nil || exp.Before(start.Add(2*time.Hour-time.Minute)) || exp.After(time.Now().Add(2*time.Hour+time.Minute)) {
		t.Errorf("expiresAt = %v (%v)", wl["expiresAt"], err)
	}

	code, out, _ = cli(t, "override", "device", testDevice, "--clear")
	if code != 0 || !strings.Contains(out, "override cleared") {
		t.Fatalf("clear: %d %s", code, out)
	}
	rs := d.requests("PATCH", devPath)
	if got := rs[len(rs)-1].Body; got != `{"spec":{"workload":{"expiresAt":null,"override":null}}}` {
		t.Errorf("clear body = %s", got)
	}
}

func TestOverrideSparseReset(t *testing.T) {
	d := newDocAPI(t)
	path := "/v1/devices/" + testDevice + "/document"
	d.json("PATCH "+path, 200, map[string]any{"message": "ok"})
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--set", "env.LOG_LEVEL=debug"}, `{"spec":{"workload":{"override":{"environment":{"LOG_LEVEL":"debug"}}}}}`},
		{[]string{"--set", "options.exposeDBus=true"}, `{"spec":{"workload":{"override":{"options":{"exposeDBus":true}}}}}`},
		{[]string{"--reset", "environment.LOG_LEVEL", "--reset", "options.exposeDBus"}, `{"spec":{"workload":{"override":{"environment":{"LOG_LEVEL":null},"options":{"exposeDBus":null}}}}}`},
	}
	for _, tc := range cases {
		args := append([]string{"override", "device", testDevice}, tc.args...)
		code, _, stderr := cli(t, args...)
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, stderr)
		}
		rs := d.requests("PATCH", path)
		if got := rs[len(rs)-1].Body; got != tc.want {
			t.Fatalf("got %s want %s", got, tc.want)
		}
	}
}

func TestWatchSSE(t *testing.T) {
	d := newDocAPI(t)
	d.on("GET /v1/devices/"+testDevice+"/state/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, ": keepalive\n\n")
		_, _ = io.WriteString(w, `event: state
data: {"deviceId":"`+testDevice+`","conditions":[{"type":"WorkloadReady","status":"True","lastTransition":"2026-10-05T01:00:00Z"},{"type":"Online","status":"True"}],"workload":{"state":"RUNNING"}}

`)
		fl.Flush()
		// Same state again: nothing printed.
		_, _ = io.WriteString(w, `data: {"conditions":[{"type":"WorkloadReady","status":"True"}],"workload":{"state":"RUNNING"}}

`)
		_, _ = io.WriteString(w, `event: update
data: {"deviceId":"`+testDevice+`","kind":"state","state":{"conditions":[{"type":"WorkloadReady","status":"False","reason":"CrashLoop","message":"exit 137","lastTransition":"2026-10-05T01:05:00Z"},{"type":"Online","status":"True"}],
data: "workload":{"state":"CRASHING","transition":{"state":"starting"},"error":"oom"}}}

`)
		fl.Flush()
	})
	code, out, e := cli(t, "watch", "device", testDevice)
	if code != 1 || !strings.Contains(e, "closed the state stream") {
		t.Fatalf("exit %d %s", code, e)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 {
		t.Fatalf("want 5 transitions, got %d:\n%s", len(lines), out)
	}
	for i, want := range []string{
		"2026-10-05T01:00:00Z  WorkloadReady   True",
		"Online          True",
		"Workload        RUNNING",
		"2026-10-05T01:05:00Z  WorkloadReady   True -> False  CrashLoop  exit 137",
		"Workload        RUNNING -> CRASHING (starting)  oom",
	} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("line %d = %q, want %q", i, lines[i], want)
		}
	}
	r := d.one("GET", "/v1/devices/"+testDevice+"/state/stream")
	assertCommon(t, r)
	if r.Header.Get("Accept") != "text/event-stream" {
		t.Errorf("Accept = %q", r.Header.Get("Accept"))
	}
	d.json("GET /v1/devices/"+testDevice+"/state/stream", 503, map[string]any{"error": "device_offline", "device_id": testDevice})
	if code, _, e := cli(t, "watch", "device", testDevice); code != 1 || !strings.Contains(e, "offline") {
		t.Fatalf("503: %d %s", code, e)
	}
}

func TestDiagnose(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/devices/"+testDevice+"/diagnose", 200, map[string]any{"message": "ok", "data": map[string]any{
		"verdict": map[string]any{"online": true, "since": "2026-10-05T00:00:00Z", "workloadState": "CRASHING",
			"transitionAge": "12m", "healthScore": 41, "topIssue": map[string]any{"code": "crash_loop", "title": "Workload is crash looping"}},
		"issues": []map[string]any{
			{"code": "crash_loop", "severity": "critical", "title": "Workload is crash looping", "detail": "7 restarts in 10m",
				"evidence": []any{"exit 137", "oom_kill 3"}, "since": "2026-10-05T00:50:00Z"},
			{"code": "disk_warn", "severity": "warning", "title": "/app at 88%"},
		},
		"lastReboot": map[string]any{"kind": "watchdog_no_backend", "at": "2026-10-04T22:00:00Z", "detail": "1h without backend"},
		"signals":    map[string]any{},
	}})
	code, out, e := cli(t, "diagnose", "device", testDevice)
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"Online:      true (since 2026-10-05T00:00:00Z)", "Workload:    CRASHING (in transition 12m)",
		"Health:      41", "Top issue:   crash_loop: Workload is crash looping", "Last reboot: watchdog_no_backend at 2026-10-04T22:00:00Z (1h without backend)",
		"SEVERITY", "critical", "crash_loop", "disk_warn", "7 restarts in 10m", "- oom_kill 3"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	assertCommon(t, d.one("GET", "/v1/devices/"+testDevice+"/diagnose"))
	code, out, _ = cli(t, "diagnose", "device", testDevice, "-o", "json")
	if code != 0 || !strings.Contains(out, `"healthScore": 41`) {
		t.Fatalf("json: %s", out)
	}
}

func TestState(t *testing.T) {
	d := newDocAPI(t)
	d.on("GET /v1/devices/"+testDevice+"/state", func(w http.ResponseWriter, r *http.Request) {
		src := "stored"
		if r.URL.Query().Get("live") == "1" {
			src = "live"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "ok", "data": map[string]any{
			"deviceId": testDevice, "bootId": src, "conditions": []any{}, "storage": []any{},
			"transport": map[string]any{"kind": "wss", "latencyMs": 80}}})
	})
	code, out, e := cli(t, "state", "device", testDevice)
	if code != 0 || !strings.Contains(out, "bootId: stored") || !strings.Contains(out, "kind: wss") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	code, out, _ = cli(t, "state", "device", testDevice, "--live")
	if code != 0 || !strings.Contains(out, "bootId: live") {
		t.Fatalf("live: %d %s", code, out)
	}
	rs := d.requests("GET", "/v1/devices/"+testDevice+"/state")
	if rs[0].Query != "" || rs[1].Query != "live=1" {
		t.Errorf("queries: %q %q", rs[0].Query, rs[1].Query)
	}
	assertCommon(t, rs[1])
	d.json("GET /v1/devices/"+testDevice+"/state", 504, map[string]any{"error": "device_timeout"})
	if code, _, e := cli(t, "state", "device", testDevice, "--live"); code != 1 || !strings.Contains(e, "did not answer in time") {
		t.Fatalf("504: %d %s", code, e)
	}
}

func TestProbe(t *testing.T) {
	d := newDocAPI(t)
	report := map[string]any{"generatedAt": "2026-10-05T01:00:00Z", "durationMs": 1234, "worst": "error", "sections": []map[string]any{
		{"key": "network", "title": "Network", "items": []map[string]any{
			{"key": "dns.resolve", "label": "DNS", "value": "ok", "level": "ok"},
			{"key": "tcp.latency.avg", "label": "Backend RTT", "value": "950 ms", "level": "warn", "hint": "check uplink"},
			{"key": "wifi.ssid", "label": "SSID", "value": "[redacted]", "level": "info", "sensitive": true},
		}},
		{"key": "storage", "title": "Storage", "items": []map[string]any{{"key": "app.ro", "label": "/app", "value": "rw (expected ro)", "level": "error"}}},
	}}
	d.json("POST /v1/devices/"+testDevice+"/diagnostics/probe", 200, report)
	code, out, e := cli(t, "probe", "device", testDevice, "--section", "network", "--section", "storage", "--timeout", "5s")
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"Network", "OK     DNS: ok", "WARN   Backend RTT: 950 ms", "hint: check uplink", "SSID: [redacted]",
		"ERROR  /app: rw (expected ro)", "Worst: error (1234 ms)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("colour with NO_COLOR set")
	}
	p := d.one("POST", "/v1/devices/"+testDevice+"/diagnostics/probe")
	assertCommon(t, p)
	if p.Body != `{"sections":["network","storage"],"timeoutMs":5000}` || p.Header.Get("Content-Type") != "application/json" {
		t.Errorf("probe request: %s %v", p.Body, p.Header)
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "1")
	_, out, _ = cli(t, "probe", "device", testDevice)
	if !strings.Contains(out, "\x1b[31mERROR") || !strings.Contains(out, "\x1b[33mWARN") || !strings.Contains(out, "\x1b[32mOK") {
		t.Errorf("no level colours:\n%q", out)
	}
	rs := d.requests("POST", "/v1/devices/"+testDevice+"/diagnostics/probe")
	if rs[len(rs)-1].Body != `{}` {
		t.Errorf("default probe body = %s", rs[len(rs)-1].Body)
	}

	d.json("POST /v1/devices/"+testDevice+"/diagnostics/probe", 503, map[string]any{"error": "device_offline", "device_id": testDevice})
	if code, _, e := cli(t, "probe", "device", testDevice); code != 1 || !strings.Contains(e, "the device is offline") {
		t.Fatalf("offline: %d %s", code, e)
	}
	d.json("POST /v1/devices/"+testDevice+"/diagnostics/probe", 409, map[string]any{"error": "device_busy"})
	if code, _, e := cli(t, "probe", "device", testDevice); code != 3 || !strings.Contains(e, "busy") {
		t.Fatalf("busy: %d %s", code, e)
	}
}
