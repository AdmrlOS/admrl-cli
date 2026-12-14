package build

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func containerTools() Tools {
	return Tools{Assembler: "/c/tools/admrl-assemble-00", Engine: &Engine{Name: "docker", Path: "/usr/bin/docker"}, Image: "admrl-build-tools:abc-arm64"}
}

func TestAssembleArgvContainer(t *testing.T) {
	got := containerTools().AssembleArgv("admrl-build-abc", "/c/in", "/o/out", "/c/scratch", 6*gib)
	want := []string{
		"/usr/bin/docker", "run", "--rm", "-i", "--name", "admrl-build-abc", "--platform", Platform(),
		"--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
		"--tmpfs", "/tmp:rw,exec,size=6g",
		"-v", "/c/tools/admrl-assemble-00:/usr/local/bin/admrl-assemble:ro",
		"-v", "/c/in:/in:ro", "-v", "/o/out:/out",
		"admrl-build-tools:abc-arm64", "/usr/local/bin/admrl-assemble", "assemble", "--spec", "/in/build.json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv\n got %q\nwant %q", got, want)
	}
	for _, a := range got {
		if a == "--privileged" || strings.Contains(a, "docker.sock") || strings.Contains(a, ".docker") || strings.Contains(a, "ghcr.io") {
			t.Errorf("forbidden argument %q", a)
		}
	}
}

func TestAssembleArgvDirect(t *testing.T) {
	got := Tools{Assembler: "/c/tools/admrl-assemble-00"}.AssembleArgv("n", "/c/in", "/o/out", "/c/scratch", 6*gib)
	want := []string{"/c/tools/admrl-assemble-00", "assemble", "--spec", filepath.Join("/c/in", "build.json"), "--out", "/o/out", "--scratch-dir", "/c/scratch"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv\n got %q\nwant %q", got, want)
	}
}

func TestCheckArgv(t *testing.T) {
	got := containerTools().CheckArgv("admrl-check-1", "/c/in", "/c", "aa", "board.dts", "nvidia-orin-nano-devkit", []string{"m1", "m2"})
	s := strings.Join(got, " ")
	for _, want := range []string{"--network none", "--user 10001:10001", "--read-only", "--cap-drop ALL", "-v /c/in:/in:ro",
		"admrl-build-tools:abc-arm64 /usr/local/bin/admrl-assemble board-check", "--sdk /in/sdk.tar.gz", "--src /in/src", "--reference /in/ref.dtb",
		"--top board.dts", "--base nvidia-orin-nano-devkit", "--sdk-sha aa", "--extra-modules m1 m2"} {
		if !strings.Contains(s, want) {
			t.Errorf("container argv lacks %q: %s", want, s)
		}
	}
	got = Tools{Assembler: "/a"}.CheckArgv("n", "/c/in", "/c/work", "aa", "board.dts", "b", nil)
	want := []string{"/a", "board-check", "--work", "/c/work", "--sdk", filepath.Join("/c/in", "sdk.tar.gz"), "--sdk-sha", "aa",
		"--src", filepath.Join("/c/in", "src"), "--top", "board.dts", "--base", "b", "--reference", filepath.Join("/c/in", "ref.dtb")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("direct argv\n got %q\nwant %q", got, want)
	}
}

// The image builds from public packages that are the same on every machine:
// the base by digest, the packages from one snapshot.debian.org date.
func TestToolsDockerfilePinned(t *testing.T) {
	df := string(toolsDockerfile)
	from := regexp.MustCompile(`(?m)^FROM (\S+)`).FindAllStringSubmatch(df, -1)
	if len(from) != 1 || !regexp.MustCompile(`^debian:[a-z0-9.-]+@sha256:[0-9a-f]{64}$`).MatchString(from[0][1]) {
		t.Errorf("FROM %v: one debian base pinned by @sha256", from)
	}
	srcs := regexp.MustCompile(`deb (\S+) `).FindAllStringSubmatch(df, -1)
	if len(srcs) == 0 {
		t.Fatal("no apt sources")
	}
	for _, s := range srcs {
		if !regexp.MustCompile(`^http://snapshot\.debian\.org/archive/debian(-security)?/\d{8}T\d{6}Z$`).MatchString(s[1]) {
			t.Errorf("apt source %s is not a dated snapshot", s[1])
		}
	}
	for _, bad := range []string{"COPY", "ADD", "curl", "wget", "ghcr.io", "admrlos"} {
		if strings.Contains(df, bad) {
			t.Errorf("the Dockerfile uses %q: it may install only Debian packages", bad)
		}
	}
	if !regexp.MustCompile(`^admrl-build-tools:[0-9a-f]{12}-` + runtime.GOARCH + `$`).MatchString(ToolsImage()) {
		t.Errorf("ToolsImage %s", ToolsImage())
	}
}

// Nothing in the CLI may name a private Admiral registry: customers cannot
// pull from it (the build ran the private Shipwright image before).
func TestNoPrivateRegistry(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", ".git", "bin", "dist", "assembler":
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(p); ext != ".go" && ext != ".md" && ext != ".yaml" && ext != ".yml" && ext != ".Dockerfile" && d.Name() != "Makefile" {
			return nil
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the repository tree
		if err != nil {
			return err
		}
		for _, bad := range []string{"ghcr.io/" + "admrlos", "shipwright" + "@sha256"} {
			if bytes.Contains(bytes.ToLower(b), []byte(bad)) {
				t.Errorf("%s names %s", p, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractAssembler(t *testing.T) {
	cache := t.TempDir()
	if _, err := ExtractAssembler(cache, nil); !errors.Is(err, ErrNoAssembler) {
		t.Fatalf("empty: %v", err)
	}
	gz := gzipped(t, []byte("#!/bin/sh\necho assembler\n"))
	p, err := ExtractAssembler(cache, gz)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p, filepath.Join(cache, "tools", "admrl-assemble-")) {
		t.Errorf("path %s", p)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v %v", fi, err)
	}
	// A changed file is replaced; an intact one is kept.
	if err := os.WriteFile(p, []byte("tampered"), 0o755); err != nil { // #nosec G306 -- test
		t.Fatal(err)
	}
	if p2, err := ExtractAssembler(cache, gz); err != nil || p2 != p {
		t.Fatalf("again: %s %v", p2, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "#!/bin/sh\necho assembler\n" {
		t.Errorf("not restored: %q", b)
	}
	if _, err := ExtractAssembler(cache, []byte("not gzip")); err == nil {
		t.Error("bad gzip accepted")
	}
	// A new CLI version's assembler replaces the old one in the cache.
	p3, err := ExtractAssembler(cache, gzipped(t, []byte("#!/bin/sh\necho v2\n")))
	if err != nil || p3 == p {
		t.Fatalf("v2: %s %v", p3, err)
	}
	if left, _ := filepath.Glob(filepath.Join(cache, "tools", "*")); len(left) != 1 || left[0] != p3 {
		t.Errorf("cache keeps %v, want only %s", left, p3)
	}
	// Too large is refused with a reason.
	defer func(n int) { maxAssembler = n }(maxAssembler)
	maxAssembler = 4
	if _, err := ExtractAssembler(cache, gz); err == nil || !strings.Contains(err.Error(), "larger than 4 bytes") {
		t.Errorf("oversized: %v", err)
	}
}

// fakeHost answers PrepareTools' commands and records them.
type fakeHost struct {
	preflight error // the assembler's preflight result
	engines   []string
	hasImage  bool
	buildErr  error
	images    string // `image ls` output
	calls     []string
	stdin     string
}

func (h *fakeHost) env(t *testing.T, goos string) ToolsEnv {
	return ToolsEnv{
		CacheDir: t.TempDir(), AssemblerGz: gzipped(t, []byte("asm")), GOOS: goos,
		LookPath: func(n string) (string, error) {
			for _, e := range h.engines {
				if e == n {
					return "/usr/bin/" + n, nil
				}
			}
			return "", exec.ErrNotFound
		},
		Exec: func(_ context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
			cmd := strings.Join(argv[1:], " ")
			h.calls = append(h.calls, filepath.Base(argv[0])+" "+cmd)
			switch {
			case strings.HasPrefix(cmd, "preflight"):
				if h.preflight != nil {
					_, _ = io.WriteString(stderr, h.preflight.Error()+"\n")
				}
				return h.preflight
			case strings.HasPrefix(cmd, "image inspect"):
				if h.hasImage {
					return nil
				}
				return errors.New("exit status 1")
			case strings.HasPrefix(cmd, "build"):
				b, _ := io.ReadAll(stdin)
				h.stdin = string(b)
				_, _ = io.WriteString(stdout, "step 1\nE: Unable to locate package xorriso\n")
				return h.buildErr
			case strings.HasPrefix(cmd, "image ls"):
				_, _ = io.WriteString(stdout, h.images)
				return nil
			}
			return nil
		},
	}
}

func TestPrepareTools(t *testing.T) {
	noTools := errors.New("e2fsprogs: debugfs not found")
	t.Run("linux host with the tools runs directly", func(t *testing.T) {
		h := &fakeHost{engines: []string{"docker"}}
		tl, err := PrepareTools(context.Background(), h.env(t, "linux"), PurposeAssemble)
		if err != nil || tl.Engine != nil || tl.Assembler == "" {
			t.Fatalf("%+v %v", tl, err)
		}
		if len(h.calls) != 1 || !strings.HasSuffix(h.calls[0], " preflight assemble") {
			t.Errorf("calls %q", h.calls)
		}
	})
	t.Run("linux without the tools uses the engine and an existing image", func(t *testing.T) {
		h := &fakeHost{preflight: noTools, engines: []string{"podman"}, hasImage: true}
		tl, err := PrepareTools(context.Background(), h.env(t, "linux"), PurposeBoardCheck)
		if err != nil || tl.Engine == nil || tl.Engine.Name != "podman" || tl.Image != ToolsImage() {
			t.Fatalf("%+v %v", tl, err)
		}
		if !strings.HasSuffix(h.calls[0], " preflight board-check") || len(h.calls) != 2 || h.calls[1] != "podman image inspect "+ToolsImage() {
			t.Errorf("calls %q", h.calls)
		}
	})
	t.Run("first run builds the image from the Dockerfile and drops old ones", func(t *testing.T) {
		var log bytes.Buffer
		h := &fakeHost{engines: []string{"docker"}, images: "admrl-build-tools:000000000000-arm64\n" + ToolsImage() + "\nadmrl-build-tools:<none>\n"}
		env := h.env(t, "darwin")
		env.Log = &log
		tl, err := PrepareTools(context.Background(), env, PurposeAssemble)
		if err != nil || tl.Engine == nil {
			t.Fatalf("%+v %v", tl, err)
		}
		if h.calls[0] != "docker image inspect "+ToolsImage() || !strings.HasPrefix(h.calls[1], "docker build --platform "+Platform()+" -t "+ToolsImage()+" -f - ") {
			t.Errorf("calls %q", h.calls)
		}
		if h.stdin != string(toolsDockerfile) {
			t.Error("the Dockerfile was not the build's stdin")
		}
		if rm := h.calls[len(h.calls)-1]; rm != "docker image rm admrl-build-tools:000000000000-arm64" || strings.Count(strings.Join(h.calls, "\n"), "image rm") != 1 {
			t.Errorf("removal %q", h.calls)
		}
		if !strings.Contains(log.String(), "Preparing the build tools image") {
			t.Errorf("log %q", log.String())
		}
	})
	t.Run("a failed image build says why", func(t *testing.T) {
		h := &fakeHost{engines: []string{"docker"}, buildErr: errors.New("exit status 100")}
		_, err := PrepareTools(context.Background(), h.env(t, "windows"), PurposeAssemble)
		if err == nil || !strings.Contains(err.Error(), "could not build the build tools image") || !strings.Contains(err.Error(), "Unable to locate package xorriso") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("linux with neither names both ways", func(t *testing.T) {
		h := &fakeHost{preflight: noTools}
		_, err := PrepareTools(context.Background(), h.env(t, "linux"), PurposeAssemble)
		if err == nil || !strings.Contains(err.Error(), "debugfs not found") || !strings.Contains(err.Error(), "Docker (docker) or Podman (podman)") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("macOS without an engine", func(t *testing.T) {
		h := &fakeHost{}
		if _, err := PrepareTools(context.Background(), h.env(t, "darwin"), PurposeAssemble); !errors.Is(err, ErrNoEngine) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("no embedded assembler", func(t *testing.T) {
		h := &fakeHost{engines: []string{"docker"}}
		env := h.env(t, "darwin")
		env.AssemblerGz = nil
		if _, err := PrepareTools(context.Background(), env, PurposeAssemble); !errors.Is(err, ErrNoAssembler) || len(h.calls) != 0 {
			t.Fatalf("%v %q", err, h.calls)
		}
	})
}
