//go:build unix

package assembler

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/boardsdk"
)

// Main is the whole assembler binary: main calls
// os.Exit(assembler.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)).
//
//	assemble --spec IN/build.json [--out DIR] [--scratch-dir DIR]
//	board-check --sdk ... (RunBoardCheck)
//	preflight [assemble|board-check]
//
// preflight exits 0 when this host can run the command directly (the image
// tools at their minimum versions; for board-check also python3 and a
// non-root uid), printing what it found, and 1 with the reason otherwise.
// The sandbox child (boardsdk.SandboxArg) is handled before anything else.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == boardsdk.SandboxArg {
		boardsdk.SandboxMain(args) // never returns
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "assemble":
		return RunAssemble(ctx, args, stdin, stderr, Deps{Preflight: media.PreflightTools})
	case "board-check":
		return RunBoardCheck(ctx, args, stdout, stderr, CheckDeps{Python: boardsdk.LookPython, Limits: boardsdk.CompileLimits, TempDir: os.TempDir})
	case "preflight":
		return preflight(args, stdout, stderr)
	}
	fmt.Fprintln(stderr, "usage: assemble --spec IN/build.json | board-check ... | preflight [assemble|board-check]")
	return 2
}

func preflight(args []string, stdout, stderr io.Writer) int {
	what := "assemble"
	if len(args) == 1 {
		what = args[0]
	}
	if len(args) > 1 || (what != "assemble" && what != "board-check") {
		fmt.Fprintln(stderr, "usage: preflight [assemble|board-check]")
		return 2
	}
	if what == "board-check" {
		if err := boardsdk.RequireNonRoot(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		python, err := boardsdk.LookPython()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "python3 "+python)
		return 0
	}
	tools, err := media.PreflightTools()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, tools)
	return 0
}
