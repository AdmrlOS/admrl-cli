package build

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// Engine is the container engine on the host.
type Engine struct {
	Name string // docker | podman
	Path string
}

// ErrNoEngine: neither docker nor podman is installed.
var ErrNoEngine = errors.New("admrl runs its build tools in a container here: install Docker (docker) or Podman (podman)")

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

// Runner runs the assembler (Tools.AssembleArgv or CheckArgv). stdin is
// the registry auth JSON; every stderr line goes to line. It returns the
// process exit status (-1 when it could not be started).
type Runner interface {
	Run(ctx context.Context, argv []string, stdin []byte, line func(string)) (int, error)
}

// ExecRunner runs the command. On cancellation it calls Kill (the
// container: engine rm -f <name>), or without one sends the process SIGTERM
// (a direct run: the assembler stops its tools), then waits up to 15 s.
type ExecRunner struct {
	Kill func()
	// Stdout receives the container's stdout (nil: discarded). `board-check`
	// prints its JSON report there.
	Stdout io.Writer
}

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, argv []string, stdin []byte, line func(string)) (int, error) {
	// #nosec G204 -- argv[0] is the extracted assembler or the docker/podman binary from PATH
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
		} else {
			_ = cmd.Process.Signal(syscall.SIGTERM)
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
