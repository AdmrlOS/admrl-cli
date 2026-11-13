package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Shapes follow the backend controller (configuration_compose_roundtrip.go):
// HTTPRes envelopes {success, message, data}; ComposeUpdateResult; the 409
// BaseVersionConflictBody and ComposeExportUnsupportedBody.

const cfgPath = "/v1/configurations/" + testConfigID

func composeCfgDoc(latest int) map[string]any {
	return map[string]any{"apiVersion": "admrl.co/v1", "kind": "Configuration",
		"metadata": map[string]any{"id": testConfigID, "name": "shop", "generation": latest, "resourceVersion": "9"},
		"spec":     map[string]any{"version": 2},
		"status": map[string]any{"latestVersion": latest, "fleetUsage": []any{
			map[string]any{"id": testFleet, "name": "prod", "followsLatest": true, "devices": 12},
			map[string]any{"id": testFleet2, "name": "lab", "followsLatest": false, "version": 2, "devices": 1}}}}
}

func envOK(data any) map[string]any {
	return map[string]any{"success": true, "message": "ok", "data": data}
}

func updateResult(m map[string]any) map[string]any {
	r := map[string]any{"spec": importedSpec, "diff": []any{}, "warnings": []any{}, "errors": []any{}, "carriedOver": []any{},
		"baseVersion": 7, "currentVersion": 7, "unchanged": false, "version": nil}
	for k, v := range m {
		r[k] = v
	}
	return r
}

// exportedFile is what `get configuration -o compose` writes: provenance first.
func exportedFile(version int) string {
	return fmt.Sprintf("# Admiral configuration shop (%s) version %d.\nname: shop\nx-admrl:\n  version: 1\n  configuration:\n    id: %s\n    name: shop\n    version: %d\nservices:\n  web:\n    image: ghcr.io/acme/web:1.4\n    restart: always\n",
		testConfigID, version, testConfigID, version)
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func queryOf(t *testing.T, r recorded) url.Values {
	t.Helper()
	q, err := url.ParseQuery(r.Query)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// updateAPI serves the document, the check and the save of shop at version latest.
func updateAPI(t *testing.T, latest int, check, save map[string]any) *docAPI {
	d := newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{map[string]any{"id": testConfigID, "name": "shop"}}})
	d.json("GET "+cfgPath+"/document", 200, composeCfgDoc(latest))
	d.on("POST "+cfgPath+":importCompose", func(w http.ResponseWriter, r *http.Request) {
		res := save
		if r.URL.Query().Get("dryRun") == "true" {
			res = check
		}
		_ = json.NewEncoder(w).Encode(envOK(res))
	})
	return d
}

func stdinOf(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }

// ---- get -o compose ----

func TestGetConfigurationComposeExport(t *testing.T) {
	d := newDocAPI(t)
	file := exportedFile(7)
	d.json("GET "+cfgPath+":exportCompose", 200, envOK(map[string]any{"compose": file, "version": 7,
		"warnings": []any{map[string]any{"path": "services.db.environment.POSTGRES_PASSWORD", "message": "looks like a credential; move it to a secret file"}}}))
	code, out, e := cli(t, "get", "configuration", testConfigID, "-o", "compose", "--version", "7")
	if code != 0 || out != file {
		t.Fatalf("%d %q %s", code, out, e)
	}
	if !strings.Contains(e, "warning: services.db.environment.POSTGRES_PASSWORD: looks like a credential") {
		t.Errorf("stderr: %s", e)
	}
	r := d.one("GET", cfgPath+":exportCompose")
	assertCommon(t, r)
	if q := queryOf(t, r); q.Get("version") != "7" || len(q) != 1 {
		t.Errorf("query %v", q)
	}
	if r.Header.Get("Accept") != "application/json" {
		t.Errorf("Accept %q", r.Header.Get("Accept"))
	}
	// Without --version the latest is meant: no query at all.
	d = newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{map[string]any{"id": testConfigID, "name": "shop"}}})
	d.on("GET "+cfgPath+":exportCompose", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = io.WriteString(w, "services: {}") // a server that ignores Accept: raw YAML
	})
	code, out, e = cli(t, "get", "config", "shop", "-o", "compose")
	if code != 0 || out != "services: {}\n" || d.one("GET", cfgPath+":exportCompose").Query != "" {
		t.Fatalf("%d %q %s", code, out, e)
	}
}

func TestGetConfigurationComposeErrors(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET "+cfgPath+":exportCompose", 409, map[string]any{"success": false, "message": "this version cannot be written as compose",
		"data": map[string]any{"error": "compose_export_unsupported", "issues": []any{map[string]any{"path": "x-admrl.options.namespaces", "message": "host pid namespace"}}}})
	code, out, e := cli(t, "get", "configuration", testConfigID, "-o", "compose")
	if code != 1 || out != "" || !strings.Contains(e, "cannot be written as compose") || !strings.Contains(e, "x-admrl.options.namespaces: host pid namespace") {
		t.Errorf("unsupported: %d %q %s", code, out, e)
	}
	d.json("GET "+cfgPath+":exportCompose", 404, map[string]any{"success": false, "message": "Configuration version not found"})
	if code, _, e := cli(t, "get", "configuration", testConfigID, "-o", "compose", "--version", "99"); code != 1 || !strings.Contains(e, "version 99") || !strings.Contains(e, "not found") {
		t.Errorf("404: %d %s", code, e)
	}
	for _, args := range [][]string{
		{"get", "configurations", "-o", "compose"},
		{"get", "device", testDevice, "-o", "compose"},
		{"get", "configuration", testConfigID, "--version", "3"},
		{"get", "configuration", testConfigID, "-o", "compose", "--version", "-1"},
	} {
		if code, _, e := cli(t, args...); code != 2 {
			t.Errorf("%v: code=%d %s", args, code, e)
		}
	}
}

// ---- apply --compose: update ----

func TestApplyComposeUpdateFromExportedFile(t *testing.T) {
	check := updateResult(map[string]any{
		"diff": []any{
			map[string]any{"path": "services.web.image", "from": "ghcr.io/acme/web:1.3", "to": "ghcr.io/acme/web:1.4"},
			map[string]any{"path": "services.cache", "from": nil, "to": map[string]any{"image": "redis:7"}}},
		"warnings":    []any{map[string]any{"path": "services.web.restart", "message": "unless-stopped becomes always"}},
		"carriedOver": []any{map[string]any{"path": "x-admrl.edgewire", "from": "version 7"}}})
	d := updateAPI(t, 7, check, updateResult(map[string]any{"version": 8, "currentVersion": 8}))
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	var out strings.Builder
	code, e := runWith(t, stdinOf("y\n"), &out, "apply", "--compose", "-f", p, "--reason", "bump web")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out.String(), e)
	}
	for _, w := range []string{"configuration/shop: the file against version 7", "Kept from the base version", "x-admrl.edgewire  (from version 7)",
		"~ services.web.image: ghcr.io/acme/web:1.3 -> ghcr.io/acme/web:1.4", "+ services.cache:", "Fleet prod (12 devices) follows the latest version",
		"configuration/shop updated to version 8 (based on version 7)"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("stdout lacks %q:\n%s", w, out.String())
		}
	}
	if strings.Contains(out.String(), "lab") {
		t.Errorf("a pinned fleet was listed:\n%s", out.String())
	}
	for _, w := range []string{"note: comparing with version 7, the version this file was exported from", "warning: services.web.restart: unless-stopped becomes always", "Save as version 8 of configuration/shop? [y/N]"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr lacks %q:\n%s", w, e)
		}
	}
	// The id in the file names the configuration: no name lookup.
	if len(d.requests("GET", "/v1/configurations")) != 0 {
		t.Error("looked the name up although the file carries the id")
	}
	posts := d.requests("POST", cfgPath+":importCompose")
	if len(posts) != 2 {
		t.Fatalf("%d posts", len(posts))
	}
	assertCommon(t, posts[0])
	if q := queryOf(t, posts[0]); q.Get("dryRun") != "true" || q.Get("baseVersion") != "7" {
		t.Errorf("check query %v", q)
	}
	if q := queryOf(t, posts[1]); q.Get("dryRun") != "false" || q.Get("baseVersion") != "7" {
		t.Errorf("save query %v", q)
	}
	b0, b1 := bodyJSON(t, posts[0].Body), bodyJSON(t, posts[1].Body)
	if b0["compose"] != exportedFile(7) || b0["changeReason"] != nil || b1["compose"] != exportedFile(7) || b1["changeReason"] != "bump web" {
		t.Errorf("bodies: %s | %s", posts[0].Body, posts[1].Body)
	}
}

func TestApplyComposeUpdateDeclined(t *testing.T) {
	d := updateAPI(t, 7, updateResult(map[string]any{"diff": []any{map[string]any{"path": "services.web.image", "from": "a", "to": "b"}}}), nil)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))
	for _, in := range []string{"n\n", "", "\n"} {
		var out strings.Builder
		code, e := runWith(t, stdinOf(in), &out, "apply", "--compose", "-f", p)
		if code != 0 || !strings.Contains(e, "Not saved.") {
			t.Fatalf("%q: %d %s", in, code, e)
		}
	}
	if n := len(d.requests("POST", cfgPath+":importCompose")); n != 3 {
		t.Errorf("%d posts, want one check per run and no save", n)
	}
	for _, r := range d.requests("POST", cfgPath+":importCompose") {
		if queryOf(t, r).Get("dryRun") != "true" {
			t.Errorf("saved after a no: %+v", r)
		}
	}
}

func TestApplyComposeUpdateDryRunAndYes(t *testing.T) {
	check := updateResult(map[string]any{"diff": []any{map[string]any{"path": "services.web.image", "from": "a", "to": "b"}}})
	d := updateAPI(t, 7, check, updateResult(map[string]any{"version": 8, "currentVersion": 8}))
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	code, out, e := cli(t, "apply", "--compose", "-f", p, "--dry-run")
	if code != 0 || !strings.Contains(out, "Dry run: nothing was saved. Applying would create version 8.") || strings.Contains(e, "[y/N]") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if len(d.requests("POST", cfgPath+":importCompose")) != 1 {
		t.Error("--dry-run must stop after the check")
	}
	// --yes still checks first, then saves without asking.
	code, out, e = cli(t, "apply", "--compose", "-f", p, "--yes")
	if code != 0 || !strings.Contains(out, "updated to version 8") || strings.Contains(e, "[y/N]") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if posts := d.requests("POST", cfgPath+":importCompose"); len(posts) != 3 || queryOf(t, posts[1]).Get("dryRun") != "true" || queryOf(t, posts[2]).Get("dryRun") != "false" {
		t.Errorf("posts: %+v", posts)
	}
}

func TestApplyComposeUpdateUnchanged(t *testing.T) {
	d := updateAPI(t, 7, updateResult(map[string]any{"unchanged": true}), nil)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))
	code, out, e := cli(t, "apply", "--compose", "-f", p)
	if code != 0 || !strings.Contains(out, "configuration/shop already matches the file (version 7); nothing to save") || strings.Contains(e, "[y/N]") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if len(d.requests("POST", cfgPath+":importCompose")) != 1 {
		t.Error("saved an unchanged file")
	}
}

func TestApplyComposeUpdateBaseVersionChoice(t *testing.T) {
	check := updateResult(map[string]any{"unchanged": true})
	d := updateAPI(t, 9, check, nil)
	dir := t.TempDir()
	hand := writeFile(t, dir, "hand.yml", composeYAML)
	other := writeFile(t, dir, "other.yml", strings.Replace(exportedFile(4), testConfigID, "c0f16000-0000-4000-8000-0000000000bb", -1))
	base := func(i int) string {
		return queryOf(t, d.requests("POST", cfgPath+":importCompose")[i]).Get("baseVersion")
	}

	// A hand-written file has no provenance: the current version, with a notice.
	if code, _, e := cli(t, "apply", "--compose", "-f", hand, "--configuration", "shop"); code != 0 ||
		!strings.Contains(e, "does not say which version it is based on; comparing with the current version 9") || base(0) != "9" {
		t.Fatalf("hand-written: %d %s base=%s", code, e, base(0))
	}
	// A file exported from another configuration is not provenance for this one.
	if code, _, e := cli(t, "apply", "--compose", "-f", other, "--configuration", "shop"); code != 0 ||
		!strings.Contains(e, "exported from another configuration") || base(1) != "9" {
		t.Fatalf("other config: %d %s base=%s", code, e, base(1))
	}
	// --base wins over the file; latest is explicit.
	exported := writeFile(t, dir, "shop.yml", exportedFile(7))
	if code, _, e := cli(t, "apply", "--compose", "-f", exported, "--configuration", "shop", "--base", "5"); code != 0 || base(2) != "5" {
		t.Fatalf("--base 5: %d %s base=%s", code, e, base(2))
	}
	if code, _, e := cli(t, "apply", "--compose", "-f", exported, "--configuration", "shop", "--base", "latest"); code != 0 || base(3) != "9" {
		t.Fatalf("--base latest: %d %s base=%s", code, e, base(3))
	}
	if code, _, e := cli(t, "apply", "--compose", "-f", exported, "--configuration", "shop"); code != 0 || base(4) != "7" {
		t.Fatalf("provenance: %d %s base=%s", code, e, base(4))
	}
}

func TestApplyComposeBaseVersionConflict(t *testing.T) {
	conflict := map[string]any{"success": false, "message": "base_version_conflict: the change is based on version 7 but the configuration is at version 9",
		"data": map[string]any{"error": "base_version_conflict", "baseVersion": 7, "currentVersion": 9, "updatedBy": "alice@acme.test", "updatedAt": "2026-11-04T01:02:03Z"}}
	d := updateAPI(t, 9, nil, nil)
	d.json("POST "+cfgPath+":importCompose", 409, conflict)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	// On the check.
	code, out, e := cli(t, "apply", "--compose", "-f", p, "--resolve", "--profiles", "debug")
	if code != 3 || out != "" {
		t.Fatalf("%d %q %s", code, out, e)
	}
	for _, w := range []string{"conflict: configuration/shop is at version 9 but the file is based on version 7", "saved by alice@acme.test at 2026-11-04T01:02:03Z",
		"Nothing was changed", "--configuration shop --resolve --profiles debug --base latest", "admrl get configuration shop -o compose"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr lacks %q:\n%s", w, e)
		}
	}
	// Someone saved while the prompt was open: the check passed, the save conflicts.
	n := 0
	d.on("POST "+cfgPath+":importCompose", func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Query().Get("dryRun") == "true" {
			_ = json.NewEncoder(w).Encode(envOK(updateResult(map[string]any{"diff": []any{map[string]any{"path": "a", "from": 1, "to": 2}}})))
			return
		}
		w.WriteHeader(409)
		_ = json.NewEncoder(w).Encode(conflict)
	})
	if code, _, e := cli(t, "apply", "--compose", "-f", p, "--yes"); code != 3 || n != 2 || !strings.Contains(e, "alice@acme.test") {
		t.Fatalf("save conflict: %d n=%d %s", code, n, e)
	}
}

func TestApplyComposeHostAccessRefusal(t *testing.T) {
	d := updateAPI(t, 7, updateResult(map[string]any{"diff": []any{map[string]any{"path": "a", "from": 1, "to": 2}}}), nil)
	d.on("POST "+cfgPath+":importCompose", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dryRun") == "true" {
			_ = json.NewEncoder(w).Encode(envOK(updateResult(map[string]any{"diff": []any{map[string]any{"path": "a", "from": 1, "to": 2}}})))
			return
		}
		w.WriteHeader(409)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": "configuration shop v8 uses host access that fleet prod does not allow",
			"data": map[string]any{"error": "host_access_not_allowed", "fleetName": "prod", "hint": "allow it in the fleet security policy (workload_host_access)",
				"uses": []any{map[string]any{"service": "frigate", "kind": "privileged"}, map[string]any{"service": "frigate", "kind": "device", "detail": "/dev/apex_0"}}}})
	})
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))
	code, _, e := cli(t, "apply", "--compose", "-f", p, "--yes")
	if code != 3 {
		t.Fatalf("%d %s", code, e)
	}
	for _, w := range []string{"does not allow", "service frigate: privileged", "service frigate: device /dev/apex_0", "workload_host_access"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr lacks %q:\n%s", w, e)
		}
	}
}

func TestApplyComposeUpdateErrorsSaveNothing(t *testing.T) {
	d := updateAPI(t, 7, updateResult(map[string]any{"spec": nil, "errors": []any{
		map[string]any{"path": "services.web.env_file", "message": "env_file cannot be read by the server"}}}), nil)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))
	code, out, e := cli(t, "apply", "--compose", "-f", p, "--yes")
	if code != 1 || out != "" || !strings.Contains(e, "error: services.web.env_file: env_file cannot be read") ||
		!strings.Contains(e, "1 error(s); nothing was changed") || !strings.Contains(e, "only with --resolve") {
		t.Fatalf("%d %q %s", code, out, e)
	}
	if len(d.requests("POST", cfgPath+":importCompose")) != 1 {
		t.Error("saved after errors")
	}
}

func TestApplyComposeConfigurationFlag(t *testing.T) {
	d := updateAPI(t, 3, updateResult(map[string]any{"unchanged": true}), nil)
	p := writeCompose(t)
	if code, _, e := cli(t, "apply", "--compose", "-f", p, "--configuration", testConfigID); code != 0 {
		t.Fatalf("by id: %d %s", code, e)
	}
	if len(d.requests("GET", "/v1/configurations")) != 0 {
		t.Error("an id needs no lookup")
	}
	if code, _, e := cli(t, "apply", "--compose", "-f", p, "--configuration", "shop"); code != 0 {
		t.Fatalf("by name: %d %s", code, e)
	}
	// An unknown name is an error that says how to create it; it never creates.
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	code, _, e := cli(t, "apply", "--compose", "-f", p, "--configuration", "nope")
	if code != 1 || !strings.Contains(e, `no configuration named "nope"`) || !strings.Contains(e, "--name nope") || len(d.requests("POST", "/v1/configurations")) != 0 {
		t.Fatalf("unknown: %d %s", code, e)
	}
	// --name of an existing configuration updates it the same way.
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{map[string]any{"id": testConfigID, "name": "shop"}}})
	before := len(d.requests("POST", cfgPath+":importCompose"))
	if code, _, e := cli(t, "apply", "--compose", "-f", p, "--name", "shop"); code != 0 || len(d.requests("POST", cfgPath+":importCompose")) != before+1 {
		t.Fatalf("--name existing: %d %s", code, e)
	}
}

func TestApplyComposeProfilesAndUsage(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	d.json("POST /v1/configurations:importCompose", 200, map[string]any{"spec": importedSpec})
	d.json("POST /v1/configurations", 201, map[string]any{"code": 201, "msg": "created", "data": map[string]any{"id": testConfigID}})
	p := writeCompose(t)
	if code, _, e := cli(t, "apply", "--compose", "-f", p, "--name", "shop", "--profiles", "debug,tools", "--profiles", "extra"); code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	b := bodyJSON(t, d.one("POST", "/v1/configurations:importCompose").Body)
	if got := fmt.Sprint(b["profiles"]); got != "[debug tools extra]" {
		t.Errorf("profiles = %v", b["profiles"])
	}
	// The contract's singular spelling works too.
	if code, _, e := cli(t, "apply", "--compose", "-f", p, "--name", "shop", "--profile", "debug", "--dry-run"); code != 0 {
		t.Fatalf("--profile: %d %s", code, e)
	}

	for _, args := range [][]string{
		{"apply", "--compose", "-f", p, "--name", "a", "--configuration", "b"},
		{"apply", "--compose", "-f", p, "--configuration", "shop", "--base", "zero"},
		{"apply", "--compose", "-f", p, "--configuration", "shop", "--base", "0"},
		{"apply", "-f", p, "--configuration", "shop"},
		{"apply", "-f", p, "--profiles", "x"},
		{"apply", "-f", p, "--resolve"},
		{"apply", "-f", p, "--yes"},
	} {
		if code, _, e := cli(t, args...); code != 2 {
			t.Errorf("%v: code=%d %s", args, code, e)
		}
	}
}

func TestApplyComposeStdinNeedsYes(t *testing.T) {
	d := updateAPI(t, 7, updateResult(map[string]any{"unchanged": true}), nil)
	var out strings.Builder
	code, e := runWith(t, stdinOf(exportedFile(7)), &out, "apply", "--compose", "-f", "-")
	if code != 2 || !strings.Contains(e, "--yes") {
		t.Fatalf("%d %s", code, e)
	}
	if len(d.requests("POST", cfgPath+":importCompose")) != 0 {
		t.Error("posted before refusing")
	}
	// --dry-run needs no answer.
	code, e = runWith(t, stdinOf(exportedFile(7)), &out, "apply", "--compose", "-f", "-", "--dry-run")
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
}

func TestApplyComposeResolveUploadsTheResolvedFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "TAG=1.4\n")
	writeFile(t, dir, "app.env", "MODE=prod\nLOG=info\n")
	writeFile(t, dir, "mosquitto.conf", "listener 1883\npassword_file /x$y\n")
	p := writeFile(t, dir, "docker-compose.yml", `name: shop
services:
  web:
    image: ghcr.io/acme/web:${TAG}
    restart: no
    env_file: ./app.env
    environment:
      LOG: debug
    volumes:
      - ./mosquitto.conf:/etc/mosquitto/mosquitto.conf:ro
      - ./data:/data
`)
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	d := newDocAPI(t)
	d.json("GET /v1/configurations", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	d.json("POST /v1/configurations:importCompose", 200, map[string]any{"spec": importedSpec})
	d.json("POST /v1/configurations", 201, map[string]any{"code": 201, "msg": "created", "data": map[string]any{"id": testConfigID}})
	t.Setenv("TAG", "") // the shell value wins over .env only when set; unset it for this test
	os.Unsetenv("TAG")
	code, out, e := cli(t, "apply", "--compose", "-f", p, "--resolve")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, e)
	}
	for _, w := range []string{"note: .env loaded", "note: services.web.env_file ./app.env inlined into environment (2 variables)",
		"file ./mosquitto.conf inlined as config mosquitto.conf -> /etc/mosquitto/mosquitto.conf"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr lacks %q:\n%s", w, e)
		}
	}
	sent := bodyJSON(t, d.one("POST", "/v1/configurations:importCompose").Body)["compose"].(string)
	for _, w := range []string{"image: ghcr.io/acme/web:1.4", "mosquitto.conf:", "listener 1883", "/x$$y", "MODE: prod", "LOG: debug", "- ./data:/data", `restart: "no"`} {
		if !strings.Contains(sent, w) {
			t.Errorf("resolved file lacks %q:\n%s", w, sent)
		}
	}
	for _, gone := range []string{"env_file", "${TAG}", "./mosquitto.conf:/etc"} {
		if strings.Contains(sent, gone) {
			t.Errorf("resolved file still has %q:\n%s", gone, sent)
		}
	}
}

func TestApplyComposeResolveFailureStopsBeforeTheServer(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "docker-compose.yml", "name: shop\nservices:\n  web:\n    image: x\n    env_file: ./missing.env\n")
	d := newDocAPI(t)
	code, _, e := cli(t, "apply", "--compose", "-f", p, "--resolve")
	if code != 1 || !strings.Contains(e, "--resolve") || !strings.Contains(e, "missing.env") || len(d.reqs) != 0 {
		t.Fatalf("%d %s reqs=%d", code, e, len(d.reqs))
	}
}

func TestHelpMentionsRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"apply", "--help"}, []string{"--configuration", "--resolve", "--profiles", "--base", "--yes", "--dry-run", "x-admrl.configuration"}},
		{[]string{"get", "configuration", "--help"}, []string{"-o compose", "--version", "x-admrl"}},
	} {
		_, out, _ := cli(t, tc.args...)
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v help lacks %q:\n%s", tc.args, w, out)
			}
		}
	}
}
