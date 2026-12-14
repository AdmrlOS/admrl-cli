package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/qdynamicsco/admrl-core/api/consolecontrol"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/device"
)

// inj erases the line, returns the cursor, starts a forged row and flips
// the text direction.
const inj = "\x1b[2K\r\n  message     fake\u202e"

// injShown is inj as approve prints it.
const injShown = `\x1b[2K\r\n  message     fake\u202e`

// noRaw fails when s carries a terminal control other than the line
// breaks approve writes itself, invalid UTF-8, or a forged row.
func noRaw(t *testing.T, what, s string) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Errorf("%s: invalid UTF-8 reaches the terminal", what)
	}
	for _, r := range s {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("%s: raw %U reaches the terminal:\n%s", what, r, s)
			return
		}
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "  message     fake") {
			t.Errorf("%s: a value starts a row of its own:\n%s", what, s)
		}
	}
}

func TestInert(t *testing.T) {
	for in, want := range map[string]string{
		"plain ascii, é and 日本": "plain ascii, é and 日本",
		inj:                     injShown,
		"a\tb\x7fc\u0085d":      `a\tb\x7fc\u0085d`,
		"zero\u200bwidth\u2066": `zero\u200bwidth\u2066`,
		"bad \xff\xfe utf8":     `bad \xff\xfe utf8`,
		"\U000e0041 tag":        `\U000e0041 tag`,
	} {
		if got := inert(in); got != want {
			t.Errorf("inert(%q) = %q, want %q", in, got, want)
		}
	}
	if got := inertLines("one\x1b\ntwo\r"); got != "one\\x1b\ntwo\\r" {
		t.Errorf("inertLines: %q", got)
	}
}

// F1: values from a hostile backend (image names, console text, device
// names and ids, withheld reasons, errors, API messages) are printed
// visible and inert by show, sign, list, status and watch.
func TestApproveTerminalInjection(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	cfg := af.add("config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: &container.Configuration{
		ConfigurationName: "app", Image: "ghcr.io/acme/app:1" + inj}}), testDevice)
	con := af.add("command", "console.control", kindBody, mustCBOR(t, &consolecontrol.Request{Op: consolecontrol.OpInput, SessionID: "cc_1",
		UserID: "u1", UserLabel: "ops", Events: []consolecontrol.Event{{Kind: consolecontrol.KindText, Text: "ls" + inj}}}), testDevice)
	bundle := func(name string) []byte {
		view, err := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Identity: &device.IdentityMessage{Identity: &device.Identification{
			DeviceId: testDevice, DeviceName: name, FleetId: testFleet}}}))
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	old := af.add("config", "desired", kindBundle, bundle("edge-1"), testDevice)
	bun := af.add("config", "desired", kindBundle, bundle("edge-1"+inj), testDevice)
	held := af.add("config", "container", kindBody, nil, testDevice)
	af.mu.Lock()
	old.State = "approved"
	held.DeviceID, held.Withheld, held.Error, held.Bytes = "edge"+inj, "secrets"+inj, "failed"+inj, nil
	af.refuseMsg = "no" + inj
	af.mu.Unlock()

	check := func(what string, code int, out, e string, want ...string) {
		t.Helper()
		noRaw(t, what+" stdout", out)
		noRaw(t, what+" stderr", e)
		hasAll(t, what, out+e, want...)
		_ = code
	}
	code, out, e := a.approve("", "show", cfg.ID)
	check("show container", code, out, e, "image ghcr.io/acme/app:1"+injShown)
	code, out, e = a.approve("", "show", cfg.ID, "--full")
	check("show --full", code, out, e, `\u202e`)
	code, out, e = a.approve("", "show", con.ID)
	check("show console", code, out, e, `type "ls\x1b[2K\r\n  message     fake\u202e"`)
	code, out, e = a.approve("", "show", bun.ID)
	check("show bundle", code, out, e, "(edge-1"+injShown+")", "earlier bundle: item "+old.ID, "  + identity: device")
	code, out, e = a.approve("", "show", held.ID)
	check("show withheld", code, out, e, "secrets"+injShown)
	code, out, e = a.approve("", "list")
	check("list", code, out, e, "edge"+injShown, "withheld: secrets"+injShown)
	code, out, e = a.approve("", "status", held.ID)
	check("status", code, out, e, "edge"+injShown, "failed"+injShown)

	af.mu.Lock()
	af.putRefuse = 1
	af.mu.Unlock()
	code, out, e = a.approve("yes\n", "sign", cfg.ID, con.ID, bun.ID)
	check("sign", code, out, e, "ghcr.io/acme/app:1"+injShown, "refused (odd"+"no"+injShown+") at item 0: no"+injShown)
	if code != 1 {
		t.Errorf("sign with a refused upload: exit %d", code)
	}

	// The watcher logs every value inert, and a 422 is logged, not fatal.
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"devices":[],"max_batch":10,
		"config":{"subject_classes":["container"],"images":["ghcr.io/other/"]},"command":{"operations":{"console.control":["input"]}}}`)
	af.mu.Lock()
	af.putRefuse = 1
	af.mu.Unlock()
	watchFor(t, 1)
	code, out, e = a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	check("watch", code, out, e, "edge"+injShown+" config/container withheld: secrets"+injShown,
		`refused by policy rule "config.images": image ghcr.io/acme/app:1`+injShown, con.ID+" "+testDevice+" command/console.control upload the command approval: refused (odd")
	if code != 0 {
		t.Errorf("watch: a 422 stopped it: exit %d\n%s\n%s", code, out, e)
	}
}

// F2: --full prints the complete decoded message, including what the
// outline leaves out; sign says the rows are an outline; a bundle whose
// outline equals the earlier one points to --full.
func TestApproveShowFull(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	bundleWith := func(env, opt string) []byte {
		view, err := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Services: &container.ServiceSet{ConfigurationName: "shop", Version: 1,
			Services: []container.Service{{Name: "web", Image: "ghcr.io/acme/web:1", Environment: map[string]string{"MODE": env},
				Mounts: []container.Mount{{Type: "bind", Source: "/data", Destination: "/srv", Options: []string{opt}}}}}}}))
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	old := af.add("config", "desired", kindBundle, bundleWith("env-value-x9", "rbind-opt-old"), testDevice)
	bun := af.add("config", "desired", kindBundle, bundleWith("env-value-x9", "rbind-opt-q7"), testDevice)
	cfg := af.add("config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: &container.Configuration{
		ConfigurationName: "app", Image: "ghcr.io/acme/app:1", Environment: map[string]string{"K": "env-value-y8"},
		NFSMounts: []container.NFSMount{{Server: "nas", Path: "/x", Destination: "/mnt", Options: []string{"nolock-opt-z6"}}}}}), testDevice)
	af.mu.Lock()
	old.State = "sent"
	af.mu.Unlock()
	for _, tc := range []struct {
		id      string
		details []string
	}{{bun.ID, []string{"env-value-x9", "rbind-opt-q7"}}, {cfg.ID, []string{"env-value-y8"}}} {
		out := a.ok2("show", tc.id)
		for _, d := range tc.details {
			if strings.Contains(out, d) {
				t.Fatalf("the outline shows %q; pick a detail it does not show", d)
			}
		}
		out = a.ok2("show", tc.id, "--full")
		hasAll(t, "full", out, append([]string{"complete message, as decoded here:"}, tc.details...)...)
		var j struct {
			Decoded json.RawMessage `json:"decoded"`
		}
		if err := json.Unmarshal([]byte(a.ok2("show", tc.id, "--full", "--json")), &j); err != nil {
			t.Fatal(err)
		}
		hasAll(t, "json decoded", string(j.Decoded), tc.details...)
		j.Decoded = nil
		if err := json.Unmarshal([]byte(a.ok2("show", tc.id, "--json")), &j); err != nil || j.Decoded != nil {
			t.Errorf("decoded without --full: %v %s", err, j.Decoded)
		}
	}
	hasAll(t, "same outline", a.ok2("show", bun.ID), "the outline is the same but the content differs: 'admrl approve show "+bun.ID+" --full'")
	_, out, _ := a.approve("no\n", "sign", cfg.ID)
	hasAll(t, "sign", out, "The rows above are an outline; 'admrl approve show ITEM --full' prints the complete message.\nApprove 1 config")
}

// F3: a WebAssembly module's URL is held to config.images, and to
// require_digest through its sha256.
func TestApprovePolicyModule(t *testing.T) {
	sum := strings.Repeat("cd", 32)
	img := "ghcr.io/acme/app@sha256:" + sum
	withModule := func(url, sha string) *checkedItem {
		c := &container.Configuration{Image: img, Module: &container.WasmModule{URL: url, SHA256: sha, Size: 1, AOTTarget: "xtensa"}}
		return checkItem(mkView("config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: c}), testDevice, testFleet), testOrg)
	}
	inBundle := func(url string) *checkedItem {
		view, _ := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Workload: &container.Configuration{Image: img,
			Module: &container.WasmModule{URL: url, SHA256: sum, Size: 1, AOTTarget: "xtensa"}}}))
		return checkItem(mkView("config", "desired", kindBundle, view, testDevice, testFleet), testOrg)
	}
	strict := testPolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,
		"config":{"subject_classes":["container","desired"],"images":["ghcr.io/acme/","https://modules.example.com/"],"require_digest":true}}`)
	loose := testPolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,
		"config":{"subject_classes":["container"],"images":["ghcr.io/acme/","https://modules.example.com/m.aot"]}}`)
	for _, tc := range []struct {
		name string
		p    *approvePolicy
		ci   *checkedItem
		want string
	}{
		{"allowed module", strict, withModule("https://modules.example.com/m.aot", sum), ""},
		{"module from elsewhere", strict, withModule("https://evil.example/m.aot", sum), `"config.images": WebAssembly module https://evil.example/m.aot`},
		{"module without sha256", strict, withModule("https://modules.example.com/m.aot", ""), `"config.require_digest": WebAssembly module`},
		{"module with a short sha256", strict, withModule("https://modules.example.com/m.aot", "abc"), `"config.require_digest"`},
		{"exact entry, no digest rule", loose, withModule("https://modules.example.com/m.aot", ""), ""},
		{"exact entry is not a prefix", loose, withModule("https://modules.example.com/m.aot2", ""), `"config.images"`},
		{"bundle workload module", strict, inBundle("https://evil.example/m.aot"), `"config.images": WebAssembly module`},
	} {
		if !tc.ci.ok() {
			t.Fatalf("%s: %v %s", tc.name, tc.ci.problems, tc.ci.refusal)
		}
		got := tc.p.allow(tc.ci, time.Now())
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A WebAssembly module's peripheral grants are host access: refused without
// config.allow_host_access, named in the outline, allowed with it.
func TestApprovePolicyModuleGrantsAreHostAccess(t *testing.T) {
	sum := strings.Repeat("cd", 32)
	ci := checkItem(mkView("config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: &container.Configuration{
		Image: "ghcr.io/acme/app@sha256:" + sum,
		Module: &container.WasmModule{URL: "https://modules.example.com/m.aot", SHA256: sum, Size: 1, AOTTarget: "xtensa",
			Grants: []string{"gpio:4", "i2c:0"}}}}), testDevice, testFleet), testOrg)
	if !ci.ok() {
		t.Fatalf("item: %v %s", ci.problems, ci.refusal)
	}
	hasAll(t, "outline", strings.Join(ci.lines, "\n"), "HOST ACCESS peripheral gpio:4", "HOST ACCESS peripheral i2c:0")
	base := `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,"config":{"subject_classes":["container"],"images":["ghcr.io/acme/","https://modules.example.com/"]%s}}`
	if got := testPolicy(t, fmt.Sprintf(base, "")).allow(ci, time.Now()); !strings.Contains(got, `"config.allow_host_access": host access peripheral gpio:4, peripheral i2c:0`) {
		t.Errorf("without allow_host_access: %q", got)
	}
	if got := testPolicy(t, fmt.Sprintf(base, `,"allow_host_access":true`)).allow(ci, time.Now()); got != "" {
		t.Errorf("with allow_host_access: %q", got)
	}
}

// An NFS mount is refused unless the policy allows it, and the outline
// names the export.
func TestApprovePolicyNFS(t *testing.T) {
	ci := checkItem(mkView("config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: &container.Configuration{
		Image: "ghcr.io/acme/app:1", NFSMounts: []container.NFSMount{{Server: "nas", Path: "/x", Destination: "/mnt"}}}}), testDevice, testFleet), testOrg)
	if !ci.ok() {
		t.Fatalf("item: %v %s", ci.problems, ci.refusal)
	}
	hasAll(t, "outline", strings.Join(ci.lines, "\n"), "mount nfs nas:/x -> /mnt")
	pol := func(allow string) *approvePolicy {
		return testPolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"config":{"subject_classes":["container"],"images":["*"]`+allow+`}}`)
	}
	if r := pol("").allow(ci, time.Now()); !strings.Contains(r, `"config.allow_nfs"`) || !strings.Contains(r, "nas:/x") {
		t.Errorf("refusal %q", r)
	}
	if r := pol(`,"allow_nfs":true`).allow(ci, time.Now()); r != "" {
		t.Errorf("allowed policy refused: %s", r)
	}
}

// A signer must see what a device policy changes without --full.
func TestApproveOutlinePolicyValues(t *testing.T) {
	d := &decoded{}
	describeSystem(d, &desired.SystemSpec{Policy: &desired.DevicePolicy{
		Connectivity: &desired.ConnectivityPolicy{HighLatency: "11s"},
		Health:       &desired.HealthPolicy{MaxOffline: "3d"},
	}})
	want := []string{
		"system device policy set (boot health, offline limits, heartbeat, telemetry, maintenance)",
		`  policy connectivity.highLatency="11s"`,
		`  policy health.maxOffline="3d"`,
	}
	if !slices.Equal(d.lines, want) {
		t.Fatalf("outline = %q, want %q", d.lines, want)
	}
}
