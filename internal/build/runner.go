package build

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// ToolsImage is the shipwright image `admrl build` runs, pinned per CLI
// release. It must be `ghcr.io/admrlos/shipwright@sha256:<digest>` in a
// release; ADMRL_BUILD_IMAGE replaces it for development.
//
// Currently Shipwright commit 0ea4a62 (CI run 47279613027, branch staging),
// the first that reads board artifacts with tagged signature lists; the tag
// before the digest is only a label.
const ToolsImage = "ghcr.io/admrlos/shipwright:staging-0ea4a62@sha256:be169253e2d6056456799ab6002c61b7fd421a25c6f077db361a2fd49bbd71e4"

// ImageEnv overrides ToolsImage (development only; not in help).
const ImageEnv = "ADMRL_BUILD_IMAGE"

// Image returns the tools image to run.
func Image() string {
	if v := strings.TrimSpace(os.Getenv(ImageEnv)); v != "" {
		return v
	}
	return ToolsImage
}

// Engine is the container engine on the host.
type Engine struct {
	Name string // docker | podman
	Path string
}

// ErrNoEngine: neither docker nor podman is installed.
var ErrNoEngine = errors.New("admrl build runs its image tools in a container: install Docker (docker) or Podman (podman)")

// FindEngine prefers docker, then podman.
func FindEngine(lookPath func(string) (string, error)) (Engine, error) {
	for _, n := range []string{"docker", "podman"} {
		if p, err := lookPath(n); err == nil {
			return Engine{Name: n, Path: p}, nil
		}
	}
	return Engine{}, ErrNoEngine
}

const (
	gib = int64(1) << 30
	// imageEstimate is the space assumed per distinct image (the host does
	// not query the registries).
	imageEstimate = gib
	minTmpfs      = 4 * gib
)

// TmpfsSize is the size of the container's /tmp: the base media, twice
// the estimated images (pulled archives plus their copy in the media) and
// the output, rounded up to GiB, at least 4 GiB.
func TmpfsSize(baseSize int64, images int) int64 {
	est := int64(images) * imageEstimate
	n := baseSize + 2*est + (baseSize + est)
	n = (n + gib - 1) / gib * gib
	return max(n, minTmpfs)
}

// RunArgs is the engine's argument list (after the binary) for one build.
func RunArgs(name, image, inDir, outDir string, tmpfs int64) []string {
	return []string{
		"run", "--rm", "-i",
		"--name", name,
		"--cap-drop", "ALL",
		"--read-only",
		"--security-opt", "no-new-privileges",
		"--tmpfs", "/tmp:rw,exec,size=" + strconv.FormatInt(tmpfs/gib, 10) + "g",
		"-v", inDir + ":/in:ro",
		"-v", outDir + ":/out",
		image,
		"assemble", "--spec", "/in/build.json",
	}
}

// CheckArgs is the engine's argument list (after the binary) for `shipwright
// board-check`: no network, read-only root, an unprivileged user (the
// validator refuses root) and the one IN directory mounted read-only.
func CheckArgs(name, image, inDir, sdkSHA, top, base string, modules []string) []string {
	a := []string{
		"run", "--rm", "--name", name,
		"--network", "none",
		"--cap-drop", "ALL",
		"--read-only",
		"--security-opt", "no-new-privileges",
		"--user", "10001:10001",
		"--tmpfs", "/tmp:rw,exec,size=1g",
		"-v", inDir + ":/in:ro",
		image,
		"board-check", "--sdk", "/in/sdk.tar.gz", "--sdk-sha", sdkSHA, "--src", "/in/src", "--top", top, "--base", base,
		"--reference", "/in/ref.dtb",
	}
	if len(modules) > 0 {
		a = append(a, "--extra-modules", strings.Join(modules, " "))
	}
	return a
}

// Runner runs the tools container: argv[0] is the engine binary. stdin is
// the registry auth JSON; every stderr line goes to line. It returns the
// process exit status (-1 when it could not be started).
type Runner interface {
	Run(ctx context.Context, argv []string, stdin []byte, line func(string)) (int, error)
}

// ExecRunner runs the engine. On cancellation it removes the container by
// name (Kill) and then ends the client.
type ExecRunner struct {
	// Kill stops the container (engine kill <name>); nil means none.
	Kill func()
	// Stdout receives the container's stdout (nil: discarded). `board-check`
	// prints its JSON report there.
	Stdout io.Writer
}

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, argv []string, stdin []byte, line func(string)) (int, error) {
	// #nosec G204 -- argv[0] is the docker/podman binary from PATH; the rest is RunArgs
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(string(stdin))
	cmd.Stdout = io.Discard
	if r.Stdout != nil {
		cmd.Stdout = r.Stdout
	}
	pr, pw := io.Pipe()
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line(sc.Text())
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		if r.Kill != nil {
			r.Kill()
		}
		select {
		case err = <-done:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			err = <-done
		}
	}
	_ = pw.Close()
	wg.Wait()
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// KillContainer returns a Kill func that removes the named container.
func KillContainer(engine Engine, name string) func() {
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		// #nosec G204 -- engine binary from PATH and our own container name
		_ = exec.CommandContext(ctx, engine.Path, "rm", "-f", name).Run()
	}
}

// ParseProgress reads one stderr line of the assembler; ok is false for a
// line that is not a Progress object (the engine's own messages).
func ParseProgress(line string) (standalone.Progress, bool) {
	var p standalone.Progress
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "{") || json.Unmarshal([]byte(s), &p) != nil || p.Stage == "" {
		return standalone.Progress{}, false
	}
	return p, true
}

// stageLabel names a stage for people.
var stageLabel = map[string]string{
	"verify":   "verifying inputs",
	"pull":     "pulling images",
	"assemble": "assembling",
	"write":    "writing",
	"done":     "done",
}

// Renderer turns progress lines into the CLI's progress display on w: one
// rewritten line per stage on a terminal, one line per message otherwise.
type Renderer struct {
	W   io.Writer
	TTY bool
	// Dim styles engine lines (nil: plain).
	Dim func(string) string

	stage   string
	open    bool // a \r line is open on the terminal
	lastErr *standalone.Progress
	other   []string // the last engine lines, for a failed start
}

// Line handles one stderr line of the container.
func (r *Renderer) Line(s string) {
	p, ok := ParseProgress(s)
	if !ok {
		if s = strings.TrimSpace(s); s == "" {
			return
		}
		r.other = append(r.other, s)
		if len(r.other) > 5 {
			r.other = r.other[1:]
		}
		r.endLine()
		if r.Dim != nil {
			s = r.Dim(s)
		}
		fmt.Fprintln(r.W, "  "+s)
		return
	}
	switch p.Stage {
	case "error":
		r.lastErr = &p
		r.endLine()
		return
	case "done":
		r.endLine()
		return
	}
	label := stageLabel[p.Stage]
	if label == "" {
		label = p.Stage
	}
	text := label
	if p.Percent > 0 {
		text += fmt.Sprintf(" %3d%%", p.Percent)
	}
	if p.Message != "" {
		text += "  " + p.Message
	}
	if r.TTY {
		if p.Stage != r.stage && r.open {
			fmt.Fprintln(r.W)
		}
		fmt.Fprint(r.W, "\r\x1b[K"+text)
		r.open = true
	} else {
		fmt.Fprintln(r.W, text)
	}
	r.stage = p.Stage
}

// endLine closes an open terminal line.
func (r *Renderer) endLine() {
	if r.open {
		fmt.Fprintln(r.W)
		r.open = false
	}
}

// Finish closes the display.
func (r *Renderer) Finish() { r.endLine() }

// Failure returns the assembler's final error line, if any.
func (r *Renderer) Failure() *standalone.Progress { return r.lastErr }

// EngineLines are the last non-progress lines (the engine's own errors).
func (r *Renderer) EngineLines() []string { return r.other }
