package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// ---- fixtures: a signed public media index and a fake tools container ----

type buildWorld struct {
	t       *testing.T
	srv     *httptest.Server
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	media   []byte
	agent   []byte
	boards  mediaindex.Boards
	tamper  func(*mediaindex.Index)
	runner  *fakeRunner
	dir     string // working directory with the compose file
	cache   string
	authCfg string
	helper  map[string][2]string
	hits    map[string]int
	mu      sync.Mutex
	noMedia bool
	engines []string
	direct  bool // the host runs the assembler without a container
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func newBuildWorld(t *testing.T) *buildWorld {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &buildWorld{
		t: t, priv: priv, pub: pub,
		media: bytes.Repeat([]byte("ISO!"), 4096), agent: []byte("agent-binary"),
		boards: mediaindex.Boards{Boards: []mediaindex.Board{
			{ID: "x86", Name: "x86-64 PC", Target: "x86", Architecture: "amd64", Formats: []string{"iso", "img"}, Standalone: true},
			{ID: "nvidia-tegra234", Name: "Jetson Orin", Target: "nvidia-tegra234", Architecture: "arm64", Formats: []string{"img"}, Note: "needs a board image; use the dashboard"},
		}},
		hits:    map[string]int{},
		engines: []string{"docker"},
	}
	w.runner = &fakeRunner{w: w}
	w.srv = httptest.NewTLSServer(http.HandlerFunc(w.serve))
	t.Cleanup(w.srv.Close)
	w.dir = t.TempDir()
	w.cache = filepath.Join(t.TempDir(), "admrl", "media")
	w.authCfg = filepath.Join(t.TempDir(), "config.json")
	w.writeFile("compose.yaml", "name: Shop Floor\nservices:\n  web:\n    image: ghcr.io/acme/web:1\n    restart: always\n  cache:\n    image: redis:7\n    restart: always\n")
	t.Chdir(w.dir)
	// A build saves a local build key in the config directory: never the user's.
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	t.Setenv("ADMRL_API", "")
	t.Setenv("ADMRL_API_URL", "")
	t.Setenv("ADMRL_BUILD_USAGE", "")
	deps := buildDeps{
		tools: func(_ context.Context, cacheDir string, _ build.Purpose, _ io.Writer) (build.Tools, error) {
			asm := filepath.Join(cacheDir, "tools", "admrl-assemble-test")
			if w.direct {
				return build.Tools{Assembler: asm}, nil
			}
			engine, err := build.FindEngine(func(n string) (string, error) {
				for _, e := range w.engines {
					if e == n {
						return "/usr/bin/" + n, nil
					}
				}
				return "", exec.ErrNotFound
			})
			if err != nil {
				return build.Tools{}, err
			}
			return build.Tools{Assembler: asm, Engine: &engine, Image: "admrl-build-tools:test"}, nil
		},
		runner: func(build.Tools, string) build.Runner { return w.runner },
		auth: func() build.AuthSources {
			return build.AuthSources{DockerConfig: w.authCfg, Helper: func(_ context.Context, _, server string) ([]byte, error) {
				c, ok := w.helper[server]
				if !ok {
					return nil, errors.New("credentials not found")
				}
				return json.Marshal(map[string]string{"Username": c[0], "Secret": c[1]})
			}}
		},
		cacheDir: func() (string, error) { return w.cache, nil },
		http:     w.srv.Client(),
		keys:     func(string) map[string]ed25519.PublicKey { return map[string]ed25519.PublicKey{"test-v1": w.pub} },
		now:      time.Now,
		usageEnv: "ADMRL_BUILD_USAGE",
	}
	buildTestDeps = &deps
	t.Cleanup(func() { buildTestDeps = nil })
	return w
}

func (w *buildWorld) writeFile(name, content string) {
	w.t.Helper()
	p := filepath.Join(w.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *buildWorld) signed(m map[string]any) mediaindex.Signed {
	b, _ := json.Marshal(m)
	return mediaindex.Signed{KeyID: "test-v1", Manifest: b, Signature: ed25519.Sign(w.priv, b)}
}

func (w *buildWorld) index(format string) *mediaindex.Index {
	asize := len(w.agent)
	x := &mediaindex.Index{
		Board: "x86", Target: "x86", Architecture: "amd64", Format: format,
		SystemVersion: "2026.11.1",
		Media:         mediaindex.Artifact{URL: w.srv.URL + "/dl/media?X-Amz-Signature=s3cret", SHA256: sha(w.media), Size: int64(len(w.media))},
		System: w.signed(map[string]any{"schema": "admiral.system-manifest/v1", "component": "system", "target": "x86", "architecture": "amd64", "version": "2026.11.1",
			"media": map[string]any{format: map[string]any{"sha256": sha(w.media), "size": len(w.media)}}}),
		AgentVersion: "1.40.0",
		Agent:        mediaindex.Artifact{URL: w.srv.URL + "/dl/agent?X-Amz-Signature=s3cret", SHA256: sha(w.agent), Size: int64(asize)},
		AgentRelease: w.signed(map[string]any{"schema": "admiral.system-manifest/v1", "component": "initram", "architecture": "amd64", "version": "1.40.0",
			"files": []any{map[string]any{"path": "admrl", "sha256": sha(w.agent), "size": asize}}}),
		Features: []string{},
		Expires:  time.Now().Add(30 * time.Minute),
	}
	if w.tamper != nil {
		w.tamper(x)
	}
	return x
}

func (w *buildWorld) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.hits[r.URL.Path]++
	w.mu.Unlock()
	switch r.URL.Path {
	case "/v1" + mediaindex.PathBoards:
		_ = json.NewEncoder(rw).Encode(w.boards)
	case "/v1" + mediaindex.PathIndex:
		if w.noMedia {
			rw.WriteHeader(http.StatusNotFound)
			_, _ = rw.Write([]byte(`{"error":"no_media","message":"no released img media for board x86"}`))
			return
		}
		_ = json.NewEncoder(rw).Encode(w.index(r.URL.Query().Get("format")))
	case "/dl/media":
		http.ServeContent(rw, r, "m", time.Time{}, bytes.NewReader(w.media))
	case "/dl/agent":
		http.ServeContent(rw, r, "a", time.Time{}, bytes.NewReader(w.agent))
	default:
		http.NotFound(rw, r)
	}
}

func (w *buildWorld) api() string { return w.srv.URL }

func (w *buildWorld) run(args ...string) (int, string, string) {
	w.t.Helper()
	return cli(w.t, args...)
}

// fakeRunner plays shipwright assemble: it checks the mounts, reads the
// spec and stdin, emits progress and writes the output.
type fakeRunner struct {
	w      *buildWorld
	argv   []string
	stdin  []byte
	spec   *standalone.BuildSpec
	inMode os.FileMode
	code   int
	lines  []string
}

func (f *fakeRunner) Run(ctx context.Context, argv []string, stdin []byte, line func(string)) (int, error) {
	f.argv, f.stdin = argv, append([]byte(nil), stdin...)
	var in, out string
	for i, a := range argv {
		if i+1 >= len(argv) {
			break
		}
		switch a {
		case "-v":
			src, dst, _ := strings.Cut(argv[i+1], ":")
			switch {
			case strings.HasPrefix(dst, "/in"):
				in = src
			case strings.HasPrefix(dst, "/out"):
				out = src
			}
		case "--spec": // a direct run names host paths
			if !strings.HasPrefix(argv[i+1], "/in/") {
				in = filepath.Dir(argv[i+1])
			}
		case "--out":
			out = argv[i+1]
		}
	}
	b, err := os.ReadFile(filepath.Join(in, "build.json"))
	if err != nil {
		return 1, err
	}
	var spec standalone.BuildSpec
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return 1, err
	}
	if err := spec.Validate(); err != nil {
		f.w.t.Errorf("spec does not validate: %v", err)
	}
	f.spec = &spec
	for _, n := range []string{spec.BaseMedia.Name, spec.Agent.Name} {
		data, err := os.ReadFile(filepath.Join(in, n))
		if err != nil {
			f.w.t.Errorf("IN lacks %s: %v", n, err)
		}
		if n == spec.BaseMedia.Name && sha(data) != spec.BaseMedia.SHA256 {
			f.w.t.Error("base media sha")
		}
	}
	if fi, err := os.Stat(filepath.Dir(in)); err == nil {
		f.inMode = fi.Mode().Perm()
	}
	for _, l := range f.lines {
		line(l)
	}
	if f.lines == nil {
		line(`{"stage":"verify","percent":100,"message":"base media and agent verified"}`)
		line(`{"stage":"pull","percent":100,"message":"pulled redis:7"}`)
		line(`{"stage":"assemble","percent":100}`)
		line(`{"stage":"done","percent":100,"output":"` + spec.Output + `"}`)
	}
	if f.code != 0 {
		return f.code, nil
	}
	if err := os.WriteFile(filepath.Join(out, spec.Output), []byte("MEDIA"), 0o644); err != nil { // #nosec G306 -- test output
		return 1, err
	}
	return 0, nil
}

// ---- end to end ----

func TestBuildEndToEnd(t *testing.T) {
	w := newBuildWorld(t)
	w.writeFile("admiral.yaml", "board: x86\nformat: iso\ntelemetry: off\nnetwork:\n  clientNetworks: [{ssid: plant, psk: pw}]\ninstall:\n  requireTPM: true\n")
	if err := os.WriteFile(w.authCfg, []byte(`{"auths":{"ghcr.io":{"auth":"dTpnaGNyLXB3"},"other.io":{"auth":"eDp5"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := w.run("build", "--api", w.api(), "--pair-url", "https://dash.example/devices/create")
	if code != 0 {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	want := filepath.Join(w.dir, "admiral-x86-shop-floor.iso")
	if strings.TrimSpace(out) != want {
		t.Errorf("stdout %q, want the output path %q", out, want)
	}
	fi, err := os.Stat(want)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("output: %v %v", fi, err)
	}
	r := w.runner
	// The container command line.
	if r.argv[0] != "/usr/bin/docker" || r.argv[1] != "run" || !contains(r.argv, "--read-only") || !contains(r.argv, "admrl-build-tools:test") ||
		!contains(r.argv, filepath.Join(w.cache, "tools", "admrl-assemble-test")+":/usr/local/bin/admrl-assemble:ro") {
		t.Errorf("argv %q", r.argv)
	}
	if r.inMode != 0o700 {
		t.Errorf("IN work dir mode %v, want 0700", r.inMode)
	}
	// Spec content.
	s := r.spec
	if s.Board != "x86" || s.Target != "x86" || s.Architecture != "amd64" || s.Format != "iso" || s.AgentVersion != "1.40.0" || s.Output != "admiral-x86-shop-floor.iso" {
		t.Errorf("spec %+v", s)
	}
	if s.Endpoints == nil || s.Endpoints.API != w.api()+"/v1/device-auth/v2" || s.Endpoints.Pair != "https://dash.example/devices/create" {
		t.Errorf("endpoints %+v", s.Endpoints)
	}
	if s.InstallPolicy["require_tpm"] != true || s.InstallPolicy["fleet_id"] != "" {
		t.Errorf("install policy %v", s.InstallPolicy)
	}
	seed := s.Seed
	if seed.Bundle.Source != desired.SourceSeed || len(seed.Bundle.Services.Services) != 2 || seed.Network == nil || seed.Network.ClientNetworks[0].SSID != "plant" {
		t.Errorf("seed %+v", seed)
	}
	if !strings.Contains(seed.Compose, "ghcr.io/acme/web:1") || seed.Build == nil || seed.Build.ComposeName != "shop-floor" {
		t.Errorf("seed compose/build %+v", seed.Build)
	}
	tp := seed.Bundle.System.Policy.Telemetry
	if tp.MetricsAndLogs == nil || *tp.MetricsAndLogs || tp.Usage != nil {
		t.Errorf("telemetry policy %+v", tp)
	}
	// Registry auth: exactly the registries the set names, never others.
	var ra standalone.RegistryAuth
	if err := json.Unmarshal(r.stdin, &ra); err != nil {
		t.Fatal(err)
	}
	if len(ra.Auths) != 1 || ra.Auths["ghcr.io"].Password != "ghcr-pw" {
		t.Errorf("auth %+v", ra)
	}
	if strings.Contains(errs, "ghcr-pw") || strings.Contains(out, "ghcr-pw") || strings.Contains(errs, "s3cret") {
		t.Error("a secret was printed")
	}
	// Telemetry lines, one per tier.
	if !strings.Contains(errs, "telemetry: off") || !strings.Contains(errs, "usage: on") || !strings.Contains(errs, "serial numbers, MAC and IP addresses") {
		t.Errorf("telemetry lines missing:\n%s", errs)
	}
	if !strings.Contains(errs, "pulling images 100%") {
		t.Errorf("progress not rendered:\n%s", errs)
	}
	// Work directories are gone; the cache holds both files.
	if m, _ := filepath.Glob(filepath.Join(w.dir, ".admrl-build-*")); len(m) != 0 {
		t.Errorf("OUT work dir left: %v", m)
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(w.cache), "build-*")); len(m) != 0 {
		t.Errorf("IN work dir left: %v", m)
	}
	for _, b := range [][]byte{w.media, w.agent} {
		if _, err := os.Stat(filepath.Join(w.cache, sha(b))); err != nil {
			t.Errorf("cache: %v", err)
		}
	}

	// Second run: the cache is reused (no download), -o names the output,
	// ADMRL_BUILD_USAGE=off turns the usage tier off.
	t.Setenv("ADMRL_BUILD_USAGE", "off")
	o := filepath.Join(t.TempDir(), "plant.iso")
	code, out, errs = w.run("build", "--api", w.api(), "--pair-url", "https://dash.example/x", "-o", o)
	if code != 0 || strings.TrimSpace(out) != o {
		t.Fatalf("second run %d %s %s", code, out, errs)
	}
	if w.hits["/dl/media"] != 1 || w.hits["/dl/agent"] != 1 {
		t.Errorf("downloads %v: cache not reused", w.hits)
	}
	if u := w.runner.spec.Seed.Bundle.System.Policy.Telemetry.Usage; u == nil || *u {
		t.Errorf("usage switch not in the seed: %v", u)
	}
	if w.runner.spec.Output != "plant.iso" || !strings.Contains(errs, "usage: off") {
		t.Errorf("output %s / %s", w.runner.spec.Output, errs)
	}
}

func TestBuildDefaultsAndProduction(t *testing.T) {
	w := newBuildWorld(t)
	// The test server stands in for production: no endpoints in the spec.
	defer func(f func(string) bool) { isProductionAPI = f }(isProductionAPI)
	isProductionAPI = func(string) bool { return true }
	code, _, errs := w.run("build", "--api", w.api(), "--board", "x86")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	s := w.runner.spec
	if s.Endpoints != nil {
		t.Errorf("production media got endpoints %+v", s.Endpoints)
	}
	if s.Format != "iso" {
		t.Errorf("default format %s, want the board's first", s.Format)
	}
	if s.Seed.Bundle.System != nil {
		t.Errorf("default telemetry put a policy in the seed: %+v", s.Seed.Bundle.System)
	}
	if !strings.Contains(errs, "telemetry: on") || !strings.Contains(errs, "usage: on") {
		t.Errorf("tier lines: %s", errs)
	}
	if code, _, e := w.run("build", "--api", w.api(), "--board", "x86", "--pair-url", "https://x"); code != 2 || !strings.Contains(e, "only for a non-production") {
		t.Errorf("pair-url on production: %d %s", code, e)
	}
}

func TestBuildRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(w *buildWorld)
		args  []string
		code  int
		want  string
	}{
		{"wrong key", func(w *buildWorld) {
			_, other, _ := ed25519.GenerateKey(nil)
			w.tamper = func(x *mediaindex.Index) {
				b := x.System.Manifest
				x.System.Signature = ed25519.Sign(other, b)
			}
		}, nil, 1, "system release manifest signature does not verify"},
		{"sha mismatch", func(w *buildWorld) {
			w.tamper = func(x *mediaindex.Index) { x.Media.SHA256 = sha([]byte("evil")) }
		}, nil, 1, "is not the signed one"},
		{"board artifact", nil, []string{"--board", "nvidia-tegra234"}, 1, "needs a board image; use the dashboard"},
		{"unknown board", nil, []string{"--board", "pi9"}, 1, `no released media for board "pi9"`},
		{"no media", func(w *buildWorld) { w.noMedia = true }, nil, 1, "no released img media for board x86"},
		{"no engine", func(w *buildWorld) { w.engines = nil }, nil, 1, "install Docker (docker) or Podman (podman)"},
		{"podman", func(w *buildWorld) { w.engines = []string{"podman"} }, nil, 0, ""},
		{"container error", func(w *buildWorld) {
			w.runner.code = 1
			w.runner.lines = []string{`{"stage":"pull","message":"pulling 2 image(s)"}`, `{"stage":"error","code":"pull","message":"ghcr.io/acme/web:1: unauthorized"}`}
		}, nil, 1, "an image could not be pulled: ghcr.io/acme/web:1: unauthorized"},
		{"engine cannot start image", func(w *buildWorld) {
			w.runner.code = 125
			w.runner.lines = []string{"Unable to find image locally", "docker: Error response from daemon: denied"}
		}, nil, 1, "docker could not run the build tools (admrl-build-tools:test, exit 125): Unable to find image locally; docker: Error response from daemon: denied"},
		{"direct", func(w *buildWorld) { w.direct, w.engines = true, nil }, nil, 0, ""},
		{"features", func(w *buildWorld) {
			w.tamper = func(x *mediaindex.Index) { x.Features = []string{"labels"} }
			w.writeFile("compose.yaml", "services:\n  web:\n    image: nginx\n    restart: always\n    init: true\n")
		}, nil, 1, `cannot run this compose file: service "web" needs init`},
		{"secret files", func(w *buildWorld) {
			w.writeFile("compose.yaml", "services:\n  web:\n    image: nginx\n    restart: always\n    secrets: [db]\nsecrets:\n  db:\n    file: ./secrets/db\n")
		}, nil, 1, "secret files need a claimed device"},
		{"compose errors", func(w *buildWorld) {
			w.writeFile("compose.yaml", "services:\n  web:\n    build: .\n")
		}, nil, 1, "nothing was built"},
		{"encrypted disk image", func(w *buildWorld) {
			w.writeFile("admiral.yaml", "board: x86\ninstall:\n  requireDiskEncryption: true\n")
		}, []string{"--format", "img"}, 2, "install.requireDiskEncryption needs --format iso"},
		{"encrypted installer", func(w *buildWorld) {
			w.writeFile("admiral.yaml", "board: x86\ninstall:\n  requireDiskEncryption: true\n")
		}, []string{"--format", "iso"}, 0, ""},
		{"no board", nil, []string{"--board", ""}, 2, "which board?"},
		{"bad format", nil, []string{"--format", "vmdk"}, 2, "--format must be iso or img"},
		{"admiral.yaml unknown key", func(w *buildWorld) { w.writeFile("admiral.yaml", "board: x86\nwifi: on\n") }, nil, 2, `unknown key "wifi"`},
		{"missing -f", nil, []string{"-f", "nope.yaml"}, 2, "nope.yaml does not exist"},
		{"output is a dir", nil, []string{"-o", "."}, 2, "is a directory"},
		{"no compose", func(w *buildWorld) { _ = os.Remove(filepath.Join(w.dir, "compose.yaml")) }, nil, 2, "no compose file in"},
		{"non-production needs pair", func(w *buildWorld) {}, []string{"--pair-url", ""}, 2, "need --pair-url"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newBuildWorld(t)
			if c.setup != nil {
				c.setup(w)
			}
			args := []string{"build", "--api", w.api()}
			if c.name != "non-production needs pair" {
				args = append(args, "--pair-url", "https://dash.example/p")
			}
			board := true
			for _, a := range c.args {
				if a == "--board" {
					board = false
				}
			}
			if board && c.name != "admiral.yaml unknown key" {
				args = append(args, "--board", "x86")
			}
			args = append(args, c.args...)
			if c.name == "no media" {
				args = append(args, "--format", "img")
			}
			code, out, errs := w.run(args...)
			if code != c.code || !strings.Contains(errs, c.want) {
				t.Errorf("exit %d, want %d; stderr:\n%s", code, c.code, errs)
			}
			if code != 0 && out != "" {
				t.Errorf("stdout on failure: %q", out)
			}
			if strings.Contains(errs, "panic") || strings.Contains(errs, "goroutine") {
				t.Errorf("stack trace: %s", errs)
			}
		})
	}
}

func TestBuildCheckWritesNothing(t *testing.T) {
	w := newBuildWorld(t)
	w.writeFile("app/docker-compose.yml", "services:\n  web:\n    image: nginx\n")
	w.writeFile("admiral.yaml", "board: x86\ncompose: app/docker-compose.yml\n")
	code, out, errs := w.run("build", "--check")
	if code != 0 || !strings.Contains(out, "app/docker-compose.yml: ok, 1 service(s), 1 image(s)") || !strings.Contains(errs, "warning: services.web.restart") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if len(w.hits) != 0 || w.runner.argv != nil {
		t.Errorf("--check reached the network (%v) or the container", w.hits)
	}
	if code, _, e := w.run("build", "--check", "-o", "x.iso"); code != 2 || !strings.Contains(e, "-o does nothing with --check") {
		t.Errorf("--check -o: %d %s", code, e)
	}
	w.writeFile("app/docker-compose.yml", "services:\n  web:\n    build: .\n")
	code, out, errs = w.run("build", "--check")
	if code != 1 || out != "" || !strings.Contains(errs, "error: services.web") {
		t.Errorf("errors: %d %q %q", code, out, errs)
	}
	// The resolver runs first: env interpolation and include.
	w.writeFile("app/.env", "TAG=1.25\n")
	w.writeFile("app/docker-compose.yml", "services:\n  web:\n    image: nginx:${TAG}\n    restart: always\n")
	if code, out, errs := w.run("build", "--check"); code != 0 || !strings.Contains(out, "ok") {
		t.Errorf("resolve: %d %q %q", code, out, errs)
	}
}

func TestBuildBoards(t *testing.T) {
	w := newBuildWorld(t)
	code, out, errs := w.run("build", "boards", "--api", w.api())
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "BOARD") || !strings.Contains(lines[1], "x86") || !strings.Contains(lines[1], "iso,img") ||
		!strings.Contains(lines[2], "no") || !strings.Contains(lines[2], "needs a board image") {
		t.Errorf("table:\n%s", out)
	}
	// A backend without the route.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	buildTestDeps.http = srv.Client()
	if code, _, e := w.run("build", "boards", "--api", srv.URL); code != 1 || !strings.Contains(e, "does not serve standalone media yet") {
		t.Errorf("404: %d %s", code, e)
	}
}

func TestBuildHelpHidesDevKnobs(t *testing.T) {
	for _, args := range [][]string{{"build", "--help"}, {"build", "boards", "--help"}, {"--help"}} {
		_, out, _ := cli(t, args...)
		for _, w := range []string{"ADMRL_BUILD_USAGE", "--api", "--pair-url"} {
			if strings.Contains(out, w) && !(w == "--api" && args[0] == "--help") {
				t.Errorf("%v help mentions %s", args, w)
			}
		}
	}
	_, out, _ := cli(t, "completion", "zsh")
	if strings.Contains(out, "ADMRL_BUILD_USAGE") {
		t.Error("completion mentions ADMRL_BUILD_USAGE")
	}
}

func TestComposeName(t *testing.T) {
	cases := map[[2]string]string{
		{"Shop Floor", "/x"}:  "shop-floor",
		{"", "/srv/My_App"}:   "my_app",
		{"../../etc", "/x"}:   "etc",
		{"", "/"}:             "compose",
		{"Ünïcode app", "/x"}: "n-code-app",
	}
	for in, want := range cases {
		if got := composeName(in[0], in[1]); got != want {
			t.Errorf("%v: %q want %q", in, got, want)
		}
	}
}
