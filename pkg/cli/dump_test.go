package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func dumpFixture(docErr bool) map[string]any {
	doc := map[string]any{"source": "stored", "collectedAt": "2026-10-30T00:00:00Z", "data": map[string]any{"kind": "Device", "newField": "kept"}}
	if docErr {
		doc = map[string]any{"source": "stored", "error": "timeout"}
	}
	return map[string]any{
		"apiVersion": "admrl.co/v1", "kind": "DeviceDump",
		"metadata": map[string]any{"deviceId": testDevice, "name": "edge-1", "redaction": "customer", "sealKeyId": "k1",
			"sections": []any{"document", "usb", "memtest"}},
		"sections": map[string]any{
			"document": doc,
			"usb":      map[string]any{"source": "live", "error": "device offline"},
			"memtest":  map[string]any{"source": "live", "error": "not supported by agent"},
		},
	}
}

const dumpPath = "GET /v1/devices/" + testDevice + "/dump"

func TestDumpYAMLAndQuery(t *testing.T) {
	d := newDocAPI(t)
	d.json(dumpPath, 200, dumpFixture(false))
	code, out, e := cli(t, "dump", "device", testDevice, "--section", "document", "--section", "usb", "--live", "--probe")
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"kind: DeviceDump", "newField: kept", "source: live", "error: device offline"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("escape in output")
	}
	if want := "admrl: 2 of 3 sections unavailable: usb (device offline), memtest (not supported by agent)"; !strings.Contains(e, want) {
		t.Errorf("stderr %q want %q", e, want)
	}
	r := d.one("GET", "/v1/devices/"+testDevice+"/dump")
	assertCommon(t, r)
	for _, w := range []string{"sections=document%2Cusb", "live=1", "probe=1"} {
		if !strings.Contains(r.Query, w) {
			t.Errorf("query %q missing %s", r.Query, w)
		}
	}
	d2 := (&dumpFlags{}).query()
	if len(d2) != 0 {
		t.Errorf("default query not empty: %v", d2)
	}
}

func TestDumpJSONAndNameAlias(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/devices", 200, map[string]any{"data": []any{map[string]any{"id": testDevice, "name": "edge-1"}}, "pagination": map[string]any{"totalPages": 1}})
	d.json(dumpPath, 200, dumpFixture(false))
	code, out, e := cli(t, "dump", "dev", "edge-1", "-o", "json")
	if code != 0 || !strings.Contains(out, `"kind": "DeviceDump"`) || !strings.HasPrefix(out, "{") {
		t.Fatalf("%d %s %s", code, out, e)
	}
}

func TestDumpFileMode(t *testing.T) {
	d := newDocAPI(t)
	d.json(dumpPath, 200, dumpFixture(false))
	p := filepath.Join(t.TempDir(), "out.yaml")
	if err := os.WriteFile(p, []byte(strings.Repeat("old", 1000)), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, e := cli(t, "dump", "device", testDevice, "-f", p)
	if code != 0 || out != "" || !strings.Contains(e, "wrote "+p) {
		t.Fatalf("%d out=%q err=%q", code, out, e)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "kind: DeviceDump") || strings.Contains(string(b), "old") {
		t.Errorf("file: %s", b)
	}
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	p2 := filepath.Join(t.TempDir(), "new.json")
	if code, _, _ := cli(t, "dump", "device", testDevice, "-f", p2, "-o", "json"); code != 0 {
		t.Fatal(code)
	}
	if st, _ := os.Stat(p2); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("new mode %v", st.Mode())
	}
}

func TestDumpDocumentFailureExit1(t *testing.T) {
	d := newDocAPI(t)
	d.json(dumpPath, 200, dumpFixture(true))
	code, out, e := cli(t, "dump", "device", testDevice)
	if code != 1 || !strings.Contains(out, "kind: DeviceDump") || !strings.Contains(e, "3 of 3 sections unavailable: document (timeout)") {
		t.Fatalf("%d %s %s", code, out, e)
	}
}

func TestDumpAllOK(t *testing.T) {
	d := newDocAPI(t)
	f := dumpFixture(false)
	f["sections"] = map[string]any{"document": map[string]any{"source": "stored", "data": map[string]any{}}}
	d.json(dumpPath, 200, f)
	if code, _, e := cli(t, "dump", "device", testDevice); code != 0 || e != "" {
		t.Fatalf("%d %q", code, e)
	}
}

func TestDump403(t *testing.T) {
	d := newDocAPI(t)
	d.json(dumpPath, 403, map[string]any{"message": "forbidden"})
	if code, _, e := cli(t, "dump", "device", testDevice); code != 1 || !strings.Contains(e, "permission denied") {
		t.Errorf("403: %d %q", code, e)
	}
}

func TestDumpOffline(t *testing.T) {
	d := newDocAPI(t)
	d.srv.Close()
	code, out, e := cli(t, "dump", "device", testDevice)
	if code != 1 || out != "" || !strings.HasPrefix(e, "admrl: ") || strings.Contains(e, "dial tcp") || strings.Contains(e, "Get ") {
		t.Fatalf("%d %q", code, e)
	}
}

func TestDumpBadArgs(t *testing.T) {
	newDocAPI(t)
	if code, _, e := cli(t, "dump", "device", testDevice, "-o", "xml"); code != 2 || !strings.Contains(e, "xml") {
		t.Errorf("bad -o: %d %s", code, e)
	}
	if code, _, _ := cli(t, "dump", "device"); code != 2 {
		t.Errorf("missing arg: %d", code)
	}
	if code, _, e := cli(t, "dump", "devce", "x"); code != 2 || !strings.Contains(e, "device") {
		t.Errorf("typo: %d %s", code, e)
	}
}

func TestDumpCompletionAndHelp(t *testing.T) {
	newDocAPI(t)
	_, out, _ := cli(t, "__complete", "dump", "device", "x", "--section", "")
	for _, s := range dumpSections {
		if !strings.Contains(out, s+"\n") {
			t.Errorf("section %s not completed: %q", s, out)
		}
	}
	_, out, _ = cli(t, "__complete", "dump", "device", "x", "-o", "")
	if !strings.HasPrefix(out, "yaml\njson\n") {
		t.Errorf("-o: %q", out)
	}
	for _, args := range [][]string{{"dump"}, {"dump", "--help"}, {"dump", "device", "?"}, {"dump", "device", "-?"}, {"dump", "device", "--help"}} {
		code, out, e := cli(t, args...)
		if code != 0 || !strings.Contains(out+e, "dump") {
			t.Errorf("%v: %d %q %q", args, code, out, e)
		}
	}
}

func TestDumpSectionWithoutDocumentExit0(t *testing.T) {
	d := newDocAPI(t)
	f := dumpFixture(true)
	f["sections"] = map[string]any{"usb": map[string]any{"source": "live", "error": "device offline"}}
	d.json(dumpPath, 200, f)
	if code, _, e := cli(t, "dump", "device", testDevice, "--section", "usb"); code != 0 || !strings.Contains(e, "usb (device offline)") {
		t.Fatalf("%d %q", code, e)
	}
	d.json(dumpPath, 200, f)
	if code, _, _ := cli(t, "dump", "device", testDevice, "--section", "document", "--section", "usb"); code != 1 {
		t.Fatalf("document requested but missing: %d", code)
	}
}

func TestDumpProbeSectionImpliesProbe(t *testing.T) {
	q := (&dumpFlags{sections: stringList{"usb", "probe"}}).query()
	if q.Get("probe") != "1" {
		t.Errorf("query %v", q)
	}
	if q := (&dumpFlags{sections: stringList{"usb"}}).query(); q.Get("probe") != "" {
		t.Errorf("unexpected probe: %v", q)
	}
}
