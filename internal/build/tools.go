package build

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed" // tools.Dockerfile
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// The build tools are admrl-core's standalone assembler (media/assembler),
// built with this CLI as a static Linux binary (cmd/admrl-assemble) and
// embedded in release builds, plus the userspace image tools it runs
// (e2fsprogs, btrfs-progs, mtools, xorriso, sfdisk; python3 for board check).
// A Linux host whose tools pass the assembler's own preflight runs it
// directly. Every other host runs it in a container from an image this CLI
// builds locally from tools.Dockerfile (public Debian packages only), with
// the binary mounted read-only: nothing is pulled from an Admiral registry.

//go:embed tools.Dockerfile
var toolsDockerfile []byte

// ErrNoAssembler: a development build without the embedded assembler.
var ErrNoAssembler = errors.New("this admrl was built without its build tools; use a release build (make build)")

// Purpose is the assembler command the tools are prepared for.
type Purpose string

// The two commands.
const (
	PurposeAssemble   Purpose = "assemble"
	PurposeBoardCheck Purpose = "board-check"
)

// assemblerMount is where the container sees the assembler.
const assemblerMount = "/usr/local/bin/admrl-assemble"

// Tools is how the assembler runs on this host.
type Tools struct {
	Assembler string  // host path of the Linux assembler binary
	Engine    *Engine // nil: run it directly on this (Linux) host
	Image     string  // the local tools image, with an engine
}

// Platform is the container platform of the embedded assembler.
func Platform() string { return "linux/" + runtime.GOARCH }

// ToolsImage is the tag of the locally built tools image: the Dockerfile's
// sha256 and the platform, so a CLI with another Dockerfile builds its own.
func ToolsImage() string {
	sum := sha256.Sum256(toolsDockerfile)
	return "admrl-build-tools:" + hex.EncodeToString(sum[:6]) + "-" + runtime.GOARCH
}

// containerArgs is the confinement every tools container runs with: no
// capabilities, a read-only root, no new privileges and the assembler
// mounted read-only.
func (t Tools) containerArgs(name string, tmpfs int64) []string {
	return []string{
		"run", "--rm", "-i",
		"--name", name,
		"--platform", Platform(),
		"--cap-drop", "ALL",
		"--read-only",
		"--security-opt", "no-new-privileges",
		"--tmpfs", "/tmp:rw,exec,size=" + strconv.FormatInt(tmpfs/gib, 10) + "g",
		"-v", t.Assembler + ":" + assemblerMount + ":ro",
	}
}

// AssembleArgv is the command line (argv[0] is the binary) of one build:
// IN holds build.json and its inputs, OUT receives the output, scratch is the
// direct run's work directory (a container works on its tmpfs of tmpfs bytes).
func (t Tools) AssembleArgv(name, inDir, outDir, scratch string, tmpfs int64) []string {
	if t.Engine == nil {
		return []string{t.Assembler, "assemble", "--spec", filepath.Join(inDir, "build.json"), "--out", outDir, "--scratch-dir", scratch}
	}
	a := append([]string{t.Engine.Path}, t.containerArgs(name, tmpfs)...)
	return append(a, "-v", inDir+":/in:ro", "-v", outDir+":/out", t.Image, assemblerMount, "assemble", "--spec", "/in/build.json")
}

// CheckArgv is the command line of `board-check` on IN (sdk.tar.gz, src/,
// ref.dtb). A container has no network and runs as an unprivileged user
// (the validator refuses root); a direct run works in scratch.
func (t Tools) CheckArgv(name, inDir, scratch, sdkSHA, top, base string, modules []string) []string {
	in := func(p string) string { return filepath.Join(inDir, p) }
	var a []string
	if t.Engine == nil {
		a = []string{t.Assembler, "board-check", "--work", scratch}
	} else {
		in = func(p string) string { return "/in/" + p }
		a = append([]string{t.Engine.Path}, t.containerArgs(name, gib)...)
		a = append(a, "--network", "none", "--user", "10001:10001", "-v", inDir+":/in:ro", t.Image, assemblerMount, "board-check")
	}
	a = append(a, "--sdk", in("sdk.tar.gz"), "--sdk-sha", sdkSHA, "--src", in("src"), "--top", top, "--base", base, "--reference", in("ref.dtb"))
	if len(modules) > 0 {
		a = append(a, "--extra-modules", strings.Join(modules, " "))
	}
	return a
}

// ToolsEnv is what PrepareTools needs from the host.
type ToolsEnv struct {
	CacheDir string
	// AssemblerGz is the gzipped Linux assembler (the embedded one).
	AssemblerGz []byte
	GOOS        string
	LookPath    func(string) (string, error)
	// Exec runs argv to completion (stdin may be nil); a non-zero exit is
	// an *exec.ExitError.
	Exec func(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
	// Log gets one line before a first image build; Verbose gets the
	// engine's build output (nil: kept for the error only).
	Log, Verbose io.Writer
}

// HostToolsEnv is ToolsEnv for this host.
func HostToolsEnv(cacheDir string, log, verbose io.Writer) ToolsEnv {
	return ToolsEnv{CacheDir: cacheDir, AssemblerGz: assemblerGz, GOOS: runtime.GOOS, LookPath: exec.LookPath, Exec: execArgv, Log: log, Verbose: verbose}
}

func execArgv(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	// #nosec G204 -- argv[0] is the extracted assembler or the docker/podman binary from PATH
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

// PrepareTools extracts the assembler and decides how it runs: directly when
// the host is Linux and passes the assembler's preflight for p, else in the
// local tools image (built on first use) of docker or podman.
func PrepareTools(ctx context.Context, env ToolsEnv, p Purpose) (Tools, error) {
	asm, err := ExtractAssembler(env.CacheDir, env.AssemblerGz)
	if err != nil {
		return Tools{}, err
	}
	t := Tools{Assembler: asm}
	var direct string
	if env.GOOS == "linux" {
		var errb bytes.Buffer
		if err := env.Exec(ctx, []string{asm, "preflight", string(p)}, nil, io.Discard, &errb); err == nil {
			return t, nil
		} else if ctx.Err() != nil {
			return Tools{}, ctx.Err()
		}
		direct = strings.TrimSpace(errb.String())
	}
	engine, err := FindEngine(env.LookPath)
	if err != nil {
		if direct != "" {
			return Tools{}, fmt.Errorf("admrl %s needs this machine's image tools (%s) or a container engine: install Docker (docker) or Podman (podman)", purposeCommand(p), direct)
		}
		return Tools{}, err
	}
	t.Engine, t.Image = &engine, ToolsImage()
	return t, ensureImage(ctx, env, engine, t.Image)
}

func purposeCommand(p Purpose) string {
	if p == PurposeBoardCheck {
		return "board check"
	}
	return "build"
}

// ensureImage builds the tools image unless the engine already has it, then
// removes the tools images of other Dockerfiles.
func ensureImage(ctx context.Context, env ToolsEnv, engine Engine, image string) error {
	if env.Exec(ctx, []string{engine.Path, "image", "inspect", image}, nil, io.Discard, io.Discard) == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if env.Log != nil {
		fmt.Fprintf(env.Log, "Preparing the build tools image %s (first run only; it installs Debian packages)\n", image)
	}
	// An empty context directory: the Dockerfile copies nothing.
	empty, err := os.MkdirTemp("", "admrl-tools-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(empty)
	tail := &lastBytes{max: 8 << 10}
	var out io.Writer = tail
	if env.Verbose != nil {
		out = io.MultiWriter(tail, env.Verbose)
	}
	argv := []string{engine.Path, "build", "--platform", Platform(), "-t", image, "-f", "-", empty}
	if err := env.Exec(ctx, argv, bytes.NewReader(toolsDockerfile), out, out); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s could not build the build tools image (%v): %s", engine.Name, err, strings.Join(tail.lines(8), "; "))
	}
	removeOtherImages(ctx, env, engine, image)
	return nil
}

// removeOtherImages deletes admrl-build-tools images of other Dockerfiles
// (each CLI release that changes the Dockerfile builds a new one).
func removeOtherImages(ctx context.Context, env ToolsEnv, engine Engine, keep string) {
	var list bytes.Buffer
	if env.Exec(ctx, []string{engine.Path, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "admrl-build-tools"}, nil, &list, io.Discard) != nil {
		return
	}
	for _, ref := range strings.Fields(list.String()) {
		if strings.HasPrefix(ref, "admrl-build-tools:") && ref != keep && !strings.HasSuffix(ref, ":<none>") {
			_ = env.Exec(ctx, []string{engine.Path, "image", "rm", ref}, nil, io.Discard, io.Discard) // best effort: an image in use stays
		}
	}
}

// lastBytes keeps the last max bytes written to it.
type lastBytes struct {
	b   []byte
	max int
}

func (w *lastBytes) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	if len(w.b) > w.max {
		w.b = w.b[len(w.b)-w.max:]
	}
	return len(p), nil
}

// lines are the last n non-empty lines kept.
func (w *lastBytes) lines(n int) []string {
	var out []string
	for _, l := range strings.Split(string(w.b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out[max(0, len(out)-n):]
}

// maxAssembler bounds the unpacked assembler.
var maxAssembler = 256 << 20 // a variable so tests can lower it

// ExtractAssembler writes the gzipped assembler gz to
// <cacheDir>/tools/admrl-assemble-<sha256 prefix> (mode 0755, readable by the
// container's user) unless that file already holds exactly those bytes, and
// returns its path. An empty gz is ErrNoAssembler.
func ExtractAssembler(cacheDir string, gz []byte) (string, error) {
	if len(gz) == 0 {
		return "", ErrNoAssembler
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return "", fmt.Errorf("embedded assembler: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(zr, int64(maxAssembler)+1))
	if err != nil {
		return "", fmt.Errorf("embedded assembler: %w", err)
	}
	if len(data) > maxAssembler {
		return "", fmt.Errorf("embedded assembler: larger than %d bytes", maxAssembler)
	}
	sum := sha256.Sum256(data)
	dir := filepath.Join(cacheDir, "tools")
	path := filepath.Join(dir, "admrl-assemble-"+hex.EncodeToString(sum[:8]))
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, data) { // #nosec G304 -- our own cache path
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- the container reads the binary from here
		return "", err
	}
	f, err := os.CreateTemp(dir, ".admrl-assemble-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(0o755), f.Close()); err != nil { // #nosec G302 -- an executable the container user runs
		return "", err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	// Older CLI versions' assemblers are never used again; best effort.
	old, _ := filepath.Glob(filepath.Join(dir, "admrl-assemble-*"))
	for _, o := range old {
		if o != path {
			_ = os.Remove(o)
		}
	}
	return path, nil
}
