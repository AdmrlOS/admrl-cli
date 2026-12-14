package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/standalone"
)

func TestLocalTrustStatusAndPins(t *testing.T) {
	w := newLocalWorld(t)
	// Without --trust-new and without a terminal a new device is refused
	// and the message says what to do.
	code, _, errs := cli(t, "local", "trust", w.addr(), "--root", w.root.KID)
	if code == 0 || !strings.Contains(errs, "compare it with the device console") || !strings.Contains(errs, "--trust-new") {
		t.Fatalf("untrusted: %d %q", code, errs)
	}
	if code, out, _ := cli(t, "local", "ls"); code != 0 || strings.Contains(out, "lab") {
		t.Fatalf("nothing may be saved: %q", out)
	}
	w.trust(t)
	code, out, _ := cli(t, "local", "ls")
	if code != 0 || !strings.Contains(out, "lab-1") || !strings.Contains(out, localTestDev) || !strings.Contains(out, "local") {
		t.Fatalf("ls: %q", out)
	}
	// status goes over the LAN and says where.
	code, out, errs = cli(t, "local", "status", "-o", "json")
	if code != 0 || !strings.Contains(out, `"configurationName": "shop"`) || !strings.Contains(errs, "lab-1 over the local network (127.0.0.1:") {
		t.Fatalf("status: %d %q %q", code, out, errs)
	}
	// the normal verbs resolve the saved name locally, with no login.
	code, out, _ = cli(t, "state", "device", "lab-1")
	if code != 0 || !strings.Contains(out, "RUNNING") {
		t.Fatalf("state device: %d %q", code, out)
	}
	code, out, _ = cli(t, "get", "device", "lab-1.admrl", "-o", "json")
	if code != 0 || !strings.Contains(out, "RUNNING") {
		t.Fatalf("get device: %d %q", code, out)
	}
	// File mode of the key material.
	for _, p := range []string{filepath.Join("local", "id"), filepath.Join("local", "roots", w.root.KID, "root.key"), filepath.Join("local", "devices.json")} {
		fi, err := os.Stat(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), p))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	// A changed key is an error that names the fix; nothing is overwritten.
	devs, _ := w.st.Devices()
	other := devs[0]
	nk, _ := identity.Generate()
	other.Pub = nk.Public()
	_ = w.st.Save(localstore.Devices{other})
	code, _, errs = cli(t, "local", "status", "lab-1")
	if code != 1 || !strings.Contains(errs, "key of lab-1 changed") || !strings.Contains(errs, "local forget lab-1") {
		t.Fatalf("changed key: %d %q", code, errs)
	}
	if code, _, e := cli(t, "local", "forget", "lab-1"); code != 0 {
		t.Fatal(e)
	}
	if code, out, _ := cli(t, "local", "status", "lab-1"); code == 0 || strings.Contains(out, "RUNNING") {
		t.Fatalf("forgotten device still reachable: %q", out)
	}
}

func TestLocalApplyLogsRevoke(t *testing.T) {
	w := newLocalWorld(t)
	w.trust(t)
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("compose.yaml", []byte("name: Shop\nservices:\n  web:\n    image: ghcr.io/acme/web:1\n    restart: always\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("admiral.yaml", []byte("board: x86\nroot: "+w.root.KID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// dry run: diff, nothing applied.
	code, out, errs := cli(t, "local", "apply", "--dry-run")
	if code != 0 || !strings.Contains(out, "+ service web") || len(w.appliedNow()) != 0 {
		t.Fatalf("dry run: %d %q %q applied=%d", code, out, errs, len(w.appliedNow()))
	}
	// no terminal and no --yes: refuses, says what to do.
	if code, _, errs := cli(t, "local", "apply"); code != 2 || !strings.Contains(errs, "--yes") {
		t.Fatalf("apply w/o yes: %d %q", code, errs)
	}
	code, _, errs = cli(t, "local", "apply", "--yes")
	applied := w.appliedNow()
	if code != 0 || len(applied) != 1 || !strings.Contains(errs, "Applied to lab-1 (local version 1)") {
		t.Fatalf("apply: %d %q %d", code, errs, len(applied))
	}
	a := applied[0]
	var set map[string]any
	if json.Unmarshal(a.Services, &set) != nil || set["configurationName"] != "shop" || !strings.Contains(a.Compose, "ghcr.io/acme/web:1") {
		t.Fatalf("apply body: %s %q", a.Services, a.Compose)
	}
	code, out, _ = cli(t, "local", "logs", "--tail", "5")
	if code != 0 || !strings.Contains(out, "web  hello from web") {
		t.Fatalf("logs: %d %q", code, out)
	}
	// revoke-all sends a root-signed floor the device can verify.
	code, out, errs = cli(t, "local", "revoke-all")
	if code != 0 || !strings.Contains(out, "lab-1  revoked") {
		t.Fatalf("revoke-all: %d %q %q", code, out, errs)
	}
	var floor local.Signed
	if err := cbor.Unmarshal(w.floorNow(), &floor); err != nil {
		t.Fatal(err)
	}
	if n, err := local.VerifyMinNBF(w.rootK.Public(), floor); err != nil || n > time.Now().Unix() || n < time.Now().Unix()-120 {
		t.Fatalf("floor %d %v", n, err)
	}
}

func TestLocalClaimedFallsBackToCloud(t *testing.T) {
	w := newLocalWorld(t)
	w.trust(t)
	w.setEnabled(false) // the device was claimed: local mode is off
	code, _, errs := cli(t, "local", "status", "lab-1")
	if code != 1 || !strings.Contains(errs, "was claimed into an organisation") || !strings.Contains(errs, "cloud") {
		t.Fatalf("claimed: %d %q", code, errs)
	}
	devs, _ := w.st.Devices()
	if len(devs) != 1 || !devs[0].Claimed {
		t.Fatalf("not marked claimed: %+v", devs)
	}
	// From now on the name is a cloud name: no LAN dial at all.
	n := noLAN(t)
	t.Setenv("ADMRL_API", "http://127.0.0.1:1")
	cli(t, "state", "device", "lab-1")
	if n.Load() != 0 {
		t.Fatal("LAN used for a claimed device")
	}
	if _, out, _ := cli(t, "local", "ls"); !strings.Contains(out, "claimed (cloud)") {
		t.Fatalf("ls: %q", out)
	}
}

// N4: cloud targets never touch the LAN, with an empty store, with a
// store holding other devices, and inside a build folder.
func TestCloudTargetsNeverTouchTheLAN(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	n := noLAN(t)
	srv, _ := fakeAPI(t)
	t.Setenv("ADMRL_API", srv.URL)
	cloud := [][]string{
		{"get", "device", "edge-1"}, {"state", "device", "edge-1"}, {"shell", "edge-1"}, {"exec", "edge-1", "--", "true"},
		{"cp", "x", "edge-1:data"}, {"dev", "status", "edge-1"}, {"get", "devices"}, {"whoami"},
		{"exec", "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", "--no-login", "--", "true"},
	}
	t.Chdir(t.TempDir())
	_ = os.WriteFile("admiral.yaml", []byte("board: x86\nroot: lr_0123456789abcdef\n"), 0o600) // a build folder
	for round := 0; round < 2; round++ {
		for _, a := range cloud {
			cli(t, append(a, "--no-login")...)
		}
		// round 2: the store knows an unrelated local device
		if round == 0 {
			e := &Env{}
			st, _ := e.localStore()
			_ = st.Save(localstore.Devices{{Name: "lab-1", ID: localTestDev, RootKID: "lr_0123456789abcdef"}})
		}
	}
	if n.Load() != 0 {
		t.Fatalf("%d LAN calls for cloud targets", n.Load())
	}
}

func TestLocalGrantAcrossMachines(t *testing.T) {
	w := newLocalWorld(t)
	owner := os.Getenv("ADMRL_CONFIG_DIR")
	// Another machine: its own config dir and holder key.
	other := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", other)
	code, key, _ := cli(t, "local", "id")
	if code != 0 || !strings.Contains(key, ".") {
		t.Fatalf("id: %d %q", code, key)
	}
	// Without a grant the other machine says how to get one.
	if code, _, errs := cli(t, "local", "trust", w.addr(), "--root", w.root.KID, "--trust-new"); code == 0 || !strings.Contains(errs, "not known on this machine") {
		t.Fatalf("no grant: %d %q", code, errs)
	}
	t.Setenv("ADMRL_CONFIG_DIR", owner)
	grantFile := filepath.Join(t.TempDir(), "g.json")
	if code, _, e := cli(t, "local", "grant", strings.TrimSpace(key), "--root", w.root.KID, "--ttl", "48h", "-o", grantFile); code != 0 {
		t.Fatal(e)
	}
	if fi, _ := os.Stat(grantFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("grant mode %v", fi.Mode())
	}
	t.Setenv("ADMRL_CONFIG_DIR", other)
	if code, _, e := cli(t, "local", "import", grantFile); code != 0 {
		t.Fatalf("import: %s", e)
	}
	if code, out, e := cli(t, "local", "trust", w.addr(), "--root", w.root.KID, "--name", "lab-1", "--trust-new"); code != 0 || !strings.Contains(out, "lab-1") {
		t.Fatalf("trust with grant: %d %q %q", code, out, e)
	}
	if code, out, _ := cli(t, "local", "status", "lab-1"); code != 0 || !strings.Contains(out, "RUNNING") {
		t.Fatalf("status with grant: %q", out)
	}
	// A grant made for another key is refused with the fix.
	other2 := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", other2)
	if code, _, e := cli(t, "local", "import", grantFile); code == 0 || !strings.Contains(e, "another machine's key") {
		t.Fatalf("wrong holder: %d %q", code, e)
	}
	// Only the builder can grant.
	if code, _, e := cli(t, "local", "grant", strings.TrimSpace(key), "--root", w.root.KID); code == 0 || !strings.Contains(e, "not known on this machine") {
		t.Fatalf("non-builder grant: %d %q", code, e)
	}
}

func TestBuildCarriesLocalRootAndConfigName(t *testing.T) {
	w := newBuildWorld(t)
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	api := []string{"--api", w.api(), "--board", "x86", "--pair-url", "https://dash.example/devices/create"}
	if code, _, e := w.run(append([]string{"build"}, api...)...); code != 0 {
		t.Fatalf("build: %s", e)
	}
	spec := w.runner.spec
	if spec.LocalRoot == nil || spec.LocalRoot.Validate() != nil {
		t.Fatalf("no valid local root in the spec: %+v", spec.LocalRoot)
	}
	if spec.Seed.Bundle.Services.ConfigurationName != "shop-floor" {
		t.Fatalf("seed configurationName %q", spec.Seed.Bundle.Services.ConfigurationName)
	}
	// The private key is in the config dir, never in the folder or the spec.
	if _, err := os.Stat(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "local", "roots", spec.LocalRoot.KID, "root.key")); err != nil {
		t.Fatal(err)
	}
	yaml, _ := os.ReadFile(filepath.Join(w.dir, "admiral.yaml"))
	if !strings.Contains(string(yaml), "root: "+spec.LocalRoot.KID) {
		t.Fatalf("admiral.yaml: %q", yaml)
	}
	if strings.Contains(string(yaml), "seed") || strings.Contains(string(yaml), "BEGIN") {
		t.Fatal("key material in the folder")
	}
	// A second build is the same build.
	if code, _, e := w.run(append([]string{"build"}, api...)...); code != 0 {
		t.Fatalf("build 2: %s", e)
	}
	if w.runner.spec.LocalRoot.KID != spec.LocalRoot.KID || string(w.runner.spec.LocalRoot.DiscBuild) != string(spec.LocalRoot.DiscBuild) {
		t.Fatal("second build made a new root")
	}
	// lan: false: no root, no key made.
	w.writeFile("admiral.yaml", "board: x86\nlan: false\n")
	if code, _, e := w.run(append([]string{"build"}, api...)...); code != 0 || w.runner.spec.LocalRoot != nil {
		t.Fatalf("lan false: %d %s %+v", code, e, w.runner.spec.LocalRoot)
	}
	// A root: the machine does not have is an error that says what to do.
	w.writeFile("admiral.yaml", "board: x86\nroot: lr_0123456789abcdef\n")
	if code, _, e := w.run(append([]string{"build"}, api...)...); code != 1 || !strings.Contains(e, "not on this machine") {
		t.Fatalf("missing key: %d %s", code, e)
	}
}

func TestAdmiralYAMLLocalKeys(t *testing.T) {
	ok, err := build.ParseConfig([]byte("board:\n  base: nvidia-orin-nx-16gb-devkit\n  dts: |\n    /dts-v1/;\n    / {};\n  modules: [a, b]\nroot: lr_0123456789abcdef\ndevices: [192.168.1.40, edge-2.local]\nlan: true\n"), "admiral.yaml")
	if err != nil || ok.Board != "nvidia-orin-nx-16gb-devkit" || !ok.DTSInline || len(ok.Modules) != 2 || len(ok.Devices) != 2 || ok.Root != "lr_0123456789abcdef" {
		t.Fatalf("%+v %v", ok, err)
	}
	for src, want := range map[string]string{
		"board:\n  dts: x.dts\n":              "board.base is required",
		"board:\n  base: x86\n  extra: 1\n":   `unknown key "board.extra"`,
		"root: abc\n":                         "not a build root id",
		"devices: 192.168.1.1\n":              "must be a list",
		"lan: maybe\n":                        "true or false",
		"board:\n  base: x86\n  modules: a\n": "list of module names",
	} {
		if _, err := build.ParseConfig([]byte(src), "admiral.yaml"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", src, err, want)
		}
	}
}

func TestDiscoverUsesFolderAddressesFirst(t *testing.T) {
	w := newLocalWorld(t)
	dir := t.TempDir()
	t.Chdir(dir)
	_ = os.WriteFile("admiral.yaml", []byte("board: x86\nroot: "+w.root.KID+"\ndevices: ["+w.addr()+"]\n"), 0o600)
	calls := 0
	old := localDiscover
	localDiscover = func(context.Context, []byte, time.Duration) ([]netip.Addr, error) { calls++; return nil, nil }
	t.Cleanup(func() { localDiscover = old })
	code, out, _ := cli(t, "local", "discover")
	if code != 0 || calls != 0 || !strings.Contains(out, localTestDev) || !strings.Contains(out, "no") {
		t.Fatalf("discover: %d calls=%d %q", code, calls, out)
	}
	// Without devices: mDNS runs once, bounded, and says what to do when empty.
	_ = os.WriteFile("admiral.yaml", []byte("board: x86\nroot: "+w.root.KID+"\n"), 0o600)
	code, _, errs := cli(t, "local", "discover")
	if code != 1 || calls != 1 || !strings.Contains(errs, "no device of build") || !strings.Contains(errs, "local trust <address>") {
		t.Fatalf("empty discover: %d calls=%d %q", code, calls, errs)
	}
}

func TestLocalExecRoutesThroughLocalStreams(t *testing.T) {
	w := newLocalWorld(t)
	w.trust(t)
	t.Setenv("ADMRL_NO_AUTO_LOGIN", "1")
	// The scripted device accepts the stream and closes: the point is routing
	// (no login, no API) and the local target.
	cli(t, "exec", "lab-1", "--", "true")
	w.mu.Lock()
	defer w.mu.Unlock()
	found := false
	for _, tg := range w.targets {
		found = found || tg == local.TargetExec
	}
	if !found {
		t.Fatalf("no exec stream reached the device: %v", w.targets)
	}
}

var _ = desired.SeedVersion
var _ = standalone.SpecVersion
var _ = localmode.RootVersion

// ---- board check, claim ----

type checkFake struct {
	argv   []string
	report string
	code   int
	out    io.Writer
	files  map[string]string
}

func (c *checkFake) Run(_ context.Context, argv []string, _ []byte, _ func(string)) (int, error) {
	c.argv = argv
	for i, a := range argv {
		if a == "-v" && i+1 < len(argv) {
			src, _, _ := strings.Cut(argv[i+1], ":")
			c.files = map[string]string{}
			_ = filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					b, _ := os.ReadFile(p)
					rel, _ := filepath.Rel(src, p)
					c.files[rel] = string(b)
				}
				return nil
			})
		}
	}
	_, _ = io.WriteString(c.out, c.report)
	return c.code, nil
}

func TestBoardCheck(t *testing.T) {
	w := newBuildWorld(t)
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	w.tamper = func(x *mediaindex.Index) {
		x.Board, x.Target = "nvidia-orin-nx-16gb-devkit", "nvidia-tegra234"
		x.System = w.signed(map[string]any{"schema": "admiral.system-manifest/v1", "component": "system", "target": "nvidia-tegra234", "architecture": "amd64", "version": "2026.11.1",
			"media": map[string]any{x.Format: map[string]any{"sha256": sha(w.media), "size": len(w.media)}}})
		x.BoardSDK = &mediaindex.Artifact{URL: w.srv.URL + "/dl/media", SHA256: sha(w.media), Size: int64(len(w.media))}
		x.BoardArtifact = json.RawMessage(fmt.Sprintf(`{"url":%q,"sha256":%q,"size":%d}`, w.srv.URL+"/dl/agent", sha(w.agent), len(w.agent)))
	}
	w.boards.Boards = append(w.boards.Boards, mediaindex.Board{ID: "nvidia-orin-nx-16gb-devkit", Target: "nvidia-tegra234", Architecture: "arm64", Formats: []string{"img"}})
	w.writeFile("admiral.yaml", "board:\n  base: nvidia-orin-nx-16gb-devkit\n  dts: board.dts\n  modules: [m1]\n")
	w.writeFile("board.dts", "/dts-v1/;\n#include \"extra.dtsi\"\n/ {};\n")
	w.writeFile("extra.dtsi", "&i2c1 { status = \"okay\"; };\n")
	fake := &checkFake{out: io.Discard}
	d := buildTestDeps
	d.checkRunner = func(_ build.Tools, _ string, out io.Writer) build.Runner { fake.out = out; return fake }
	fake.report = `{"checks":[{"rule":"V1","status":"pass","message":"syntax"},{"rule":"V4","status":"fail","message":"compatible not in kernel","file":"board.dts","line":3}],"dtb_size_bytes":100,"headroom_bytes":900}`
	fake.code = 1
	code, out, errs := w.run("board", "check", "--api", w.api())
	if code != 1 || !strings.Contains(out, "V4") || !strings.Contains(out, "board.dts:3") || !strings.Contains(errs, "1 check(s) failed") {
		t.Fatalf("failing report: %d %q %q", code, out, errs)
	}
	a := strings.Join(fake.argv, " ")
	for _, want := range []string{"--user 10001:10001", "--reference /in/ref.dtb", "--network none", "--read-only", "board-check", "--top board.dts", "--base nvidia-orin-nx-16gb-devkit", "--extra-modules m1", "--sdk-sha " + sha(w.media)} {
		if !strings.Contains(a, want) {
			t.Errorf("argv lacks %q: %s", want, a)
		}
	}
	if !strings.Contains(fake.files["src/extra.dtsi"], "i2c1") || !strings.Contains(fake.files["src/board.dts"], "dts-v1") || fake.files["ref.dtb"] == "" || fake.files["sdk.tar.gz"] == "" {
		t.Errorf("input files: %v", fake.files)
	}
	fake.code, fake.report = 0, `{"checks":[{"rule":"V1","status":"pass","message":"syntax"}],"dtb_size_bytes":100,"headroom_bytes":900}`
	if code, _, errs := w.run("board", "check", "--api", w.api()); code != 0 || !strings.Contains(errs, "passes every check") {
		t.Fatalf("passing report: %d %q", code, errs)
	}
	// No report at all (the container died): an error, not a pass.
	fake.report = ""
	if code, _, errs := w.run("board", "check", "--api", w.api()); code != 1 || !strings.Contains(errs, "no report") {
		t.Fatalf("no report: %d %q", code, errs)
	}
	// A folder without board.dts says what to do.
	w.writeFile("admiral.yaml", "board: x86\n")
	if code, _, errs := w.run("board", "check", "--api", w.api()); code != 2 || !strings.Contains(errs, "board: {base:") {
		t.Fatalf("no dts: %d %q", code, errs)
	}
}

func TestClaimSignsProofWithOrg(t *testing.T) {
	w := newLocalWorld(t)
	w.trust(t)
	var gotPath, gotOrg string
	var gotBody []byte
	var hdr http.Header
	srv, _ := fakeAPI(t)
	_ = srv
	api := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/cli/whoami":
			reply(rw, 200, "ok", map[string]any{"user_id": "u1", "expires_at": time.Now().Add(time.Hour)})
		case "/v1" + localmode.PathClaimBuild:
			gotPath, gotOrg, hdr = r.URL.Path, r.Header.Get("X-Organization-ID"), r.Header.Clone()
			gotBody, _ = io.ReadAll(r.Body)
			reply(rw, 200, "ok", nil)
		default:
			reply(rw, 404, "no", nil)
		}
	}))
	t.Cleanup(api.Close)
	cd := os.Getenv("ADMRL_CONFIG_DIR")
	_ = os.WriteFile(filepath.Join(cd, "credentials.json"), []byte(fmt.Sprintf(`{"api":%q,"token":"admrl_cli_t","user_id":"u1","expires_at":%q}`, api.URL, time.Now().Add(time.Hour).Format(time.RFC3339))), 0o600)
	code, out, errs := cli(t, "claim", "--api", api.URL, "--org", "org-1", "--root", w.root.KID)
	if code != 0 || !strings.Contains(out, "lab-1  claimed") {
		t.Fatalf("claim: %d %q %q", code, out, errs)
	}
	var proof localmode.ClaimProof
	if err := json.Unmarshal(gotBody, &proof); err != nil || proof.DeviceID != localTestDev || proof.OrgID != "org-1" || proof.Workload != "keep" || proof.Name != "lab-1" || gotOrg != "org-1" {
		t.Fatalf("proof %+v %v org=%q", proof, err, gotOrg)
	}
	sigEd, _ := base64.RawURLEncoding.DecodeString(hdr.Get(localmode.HeaderSigEd))
	sigML, _ := base64.RawURLEncoding.DecodeString(hdr.Get(localmode.HeaderSigML))
	ts, _ := strconv.ParseInt(hdr.Get(localmode.HeaderTimestamp), 10, 64)
	if hdr.Get(localmode.HeaderKID) != w.root.KID || gotPath != "/v1"+localmode.PathClaimBuild {
		t.Fatalf("headers %v", hdr)
	}
	if err := identity.Verify(w.rootK.Public(), localmode.RequestBytes(http.MethodPost, localmode.PathClaimBuild, gotBody, ts), identity.Signature{Ed25519: sigEd, MLDSA65: sigML}); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	devs, _ := w.st.Devices()
	if !devs[0].Claimed {
		t.Fatal("not marked claimed")
	}
}

// A device trusted before its first online boot is saved under its local id;
// after it got its backend id, the pinned key carries the saved name over,
// and claim refuses only while the device still has no backend id (D5.3).
func TestLocalIDBecomesBackendID(t *testing.T) {
	key, _ := identity.Generate()
	pub := key.Public()
	lid := localmode.LocalDeviceID(pub.Ed25519, pub.MLDSA65)
	w := newLocalWorldAs(t, lid, key, 0, false)
	w.trust(t)
	devs, _ := w.st.Devices()
	if len(devs) != 1 || devs[0].ID != lid {
		t.Fatalf("saved %+v, want the local id", devs)
	}
	// Claim before the first online boot: refused with what to do.
	code, _, errs := cli(t, "claim", "--api", "http://127.0.0.1:1", "--org", "org-1", "--root", w.root.KID, "--no-login")
	if code == 0 || !strings.Contains(errs, "has not been online yet") {
		t.Fatalf("claim of a never-online device: %d %q", code, errs)
	}
	// First online boot: same key, backend id, same port.
	port := w.port
	w.host.Close()
	w2 := newLocalWorldAs(t, localTestDev, key, port, true)
	code, out, errs := cli(t, "local", "status", "lab-1", "-o", "json")
	if code != 0 || !strings.Contains(out, localTestDev) {
		t.Fatalf("status after the first online boot: %d %q %q", code, out, errs)
	}
	devs, _ = w2.st.Devices()
	if len(devs) != 1 || devs[0].ID != localTestDev || devs[0].Name != "lab-1" {
		t.Fatalf("saved %+v, want lab-1 under the backend id", devs)
	}
	// Another key under the saved name is still refused.
	other, _ := identity.Generate()
	w2.host.Close()
	newLocalWorldAs(t, localTestDev, other, port, true)
	if code, _, errs := cli(t, "local", "status", "lab-1"); code == 0 || !strings.Contains(errs, "key of lab-1 changed") {
		t.Fatalf("changed key: %d %q", code, errs)
	}
}

// board try --board on a claimed device runs through the cloud: board try is
// a local-first command without the login store opened up front, so the
// cloud path opens it (a nil store panicked on the Orin Nano lab run).
func TestBoardTryCloud(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	pt, tt := revisionPoll, tryPoll
	revisionPoll, tryPoll = time.Millisecond, time.Millisecond
	t.Cleanup(func() { revisionPoll, tryPoll = pt, tt })
	const dev, board = "0c7b1b50-bda5-4b39-9261-3f7b9b785256", "c-3a204815-32cc-4db7-81f0-259a08e439c4"
	var mu sync.Mutex
	var upload map[string]any
	tried, polls, pending := false, 0, 2
	api := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v1/cli/whoami":
			reply(rw, 200, "ok", map[string]any{"user_id": "u1", "expires_at": time.Now().Add(time.Hour)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+board+"/revisions":
			_ = json.NewDecoder(r.Body).Decode(&upload)
			reply(rw, 200, "ok", map[string]any{"revisions": []map[string]any{{"revision": 1}, {"revision": 2}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+board:
			polls++
			st := "validating"
			if polls > 1 {
				st = "ready"
			}
			reply(rw, 200, "ok", map[string]any{"revisions": []map[string]any{{"revision": 1, "status": "ready"}, {"revision": 2, "status": st}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+board+"/revisions/2/try":
			if pending > 0 { // the device's release is still compiling
				pending--
				reply(rw, http.StatusConflict, "no signed dev artifact for the release this device runs yet",
					map[string]string{"reason": "board_artifact_pending", "detail": "no signed dev artifact for the release this device runs yet"})
				return
			}
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			tried = b["device_id"] == dev
			reply(rw, 200, "ok", nil)
		case r.URL.Path == "/v1/devices/"+dev+"/state":
			bt := map[string]any{"revision": 2, "outcome": "pending"}
			if tried {
				bt["outcome"], bt["reason"], bt["removed"] = "rolled_back", "hardware regression: NIC 58:02:05:de:51:b3/rtl88x2ce missing", []string{"nic 58:02:05:de:51:b3/rtl88x2ce"}
			}
			// The real shape of GET /devices/{id}/state (the Orin run).
			reply(rw, 200, "ok", map[string]any{"device": map[string]any{"id": dev}, "summary": map[string]any{}, "state": map[string]any{"boardTry": bt}})
		default:
			reply(rw, 404, "no", nil)
		}
	}))
	t.Cleanup(api.Close)
	_ = os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(fmt.Sprintf(`{"api":%q,"token":"admrl_cli_t","user_id":"u1","expires_at":%q}`, api.URL, time.Now().Add(time.Hour).Format(time.RFC3339))), 0o600)
	t.Chdir(t.TempDir())
	_ = os.WriteFile("admiral.yaml", []byte("board:\n  base: nvidia-orin-nano-super-devkit\n  dts: ./carrier.dts\n"), 0o600)
	_ = os.WriteFile("carrier.dts", []byte("/dts-v1/;\n/ { model = \"lab\"; };\n"), 0o600)
	code, out, errs := cli(t, "board", "try", dev, "--board", board, "--api", api.URL, "--org", "org-1")
	if code != 1 || !tried || pending != 0 || !strings.Contains(out, "rolled back") || !strings.Contains(out, "removed hardware:\n  nic 58:02:05:de:51:b3/rtl88x2ce") {
		t.Fatalf("board try: %d %q %q tried=%v pending=%d", code, out, errs, tried, pending)
	}
	if upload["dev"] != true || fmt.Sprint(upload["devices"]) != "["+dev+"]" || upload["top_level"] != "carrier.dts" {
		t.Fatalf("upload %v", upload)
	}
}

// A claimed device closes its local port, so another machine of the build
// (a grant holder) sees it as unreachable. With a stored login the CLI asks
// the cloud once, marks the entry claimed and the next command goes to the
// cloud; signed out, or a device the organisation does not have, keeps the
// plain unreachable message.
func TestLocalUnreachableClaimedDevice(t *testing.T) {
	w := newLocalWorld(t)
	w.trust(t)
	dir := os.Getenv("ADMRL_CONFIG_DIR")
	w.host.Close() // claimed: the device stops answering on the LAN
	oldR := localResolve
	localResolve = func(context.Context, []byte, string) ([]netip.Addr, error) { return nil, nil }
	t.Cleanup(func() { localResolve = oldR })

	// Signed out: no cloud question, the old message plus the forget hint.
	code, _, errs := cli(t, "local", "status", "lab-1")
	if code != 1 || !strings.Contains(errs, "cannot reach lab-1") || !strings.Contains(errs, "local forget lab-1") {
		t.Fatalf("signed out: %d %q", code, errs)
	}

	var mu sync.Mutex
	known := false
	asked := 0
	api := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/devices/"+localTestDev {
			asked++
			if r.Header.Get("X-Organization-ID") != "org-1" {
				t.Errorf("org header %q", r.Header.Get("X-Organization-ID"))
			}
			if known {
				reply(rw, 200, "ok", map[string]any{"id": localTestDev})
				return
			}
		}
		reply(rw, 404, "not found", nil)
	}))
	t.Cleanup(api.Close)
	_ = os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(fmt.Sprintf(`{"api":%q,"token":"admrl_cli_t","user_id":"u1","org":"org-1","expires_at":%q}`, api.URL, time.Now().Add(time.Hour).Format(time.RFC3339))), 0o600)

	// Not in the organisation: still just unreachable.
	if code, _, errs := cli(t, "local", "status", "lab-1"); code != 1 || !strings.Contains(errs, "cannot reach lab-1") || asked != 1 {
		t.Fatalf("unknown to the org: %d %q asked=%d", code, errs, asked)
	}
	// Claimed into the organisation: said once, entry marked.
	mu.Lock()
	known = true
	mu.Unlock()
	code, _, errs = cli(t, "local", "status", "lab-1")
	if code != 1 || !strings.Contains(errs, "was claimed into an organisation") {
		t.Fatalf("claimed: %d %q", code, errs)
	}
	devs, _ := w.st.Devices()
	if len(devs) != 1 || !devs[0].Claimed {
		t.Fatalf("not marked claimed: %+v", devs)
	}
}

// A build claim the server refuses as bad_signature also names the case a
// lab trial hit: the device was claimed before (unpaired since), so only its
// pairing key claims it again.
func TestClaimRefusedSaysPairingKey(t *testing.T) {
	w := newLocalWorld(t)
	w.trust(t)
	api := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/cli/whoami":
			reply(rw, 200, "ok", map[string]any{"user_id": "u1", "expires_at": time.Now().Add(time.Hour)})
		case "/v1" + localmode.PathClaimBuild:
			rw.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(rw, `{"error":"bad_signature","message":"the build signature, key or timestamp is invalid"}`)
		default:
			reply(rw, 404, "no", nil)
		}
	}))
	t.Cleanup(api.Close)
	cd := os.Getenv("ADMRL_CONFIG_DIR")
	_ = os.WriteFile(filepath.Join(cd, "credentials.json"), []byte(fmt.Sprintf(`{"api":%q,"token":"admrl_cli_t","user_id":"u1","expires_at":%q}`, api.URL, time.Now().Add(time.Hour).Format(time.RFC3339))), 0o600)
	code, _, errs := cli(t, "claim", "--api", api.URL, "--org", "org-1", "--root", w.root.KID)
	if code == 0 || !strings.Contains(errs, "build key's signature") || !strings.Contains(errs, "claimed before") || !strings.Contains(errs, "pairing key") {
		t.Fatalf("refused claim: %d %q", code, errs)
	}
}
