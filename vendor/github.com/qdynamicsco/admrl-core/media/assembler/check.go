//go:build unix

package assembler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk"
)

// compiler names this tool in the reports it writes itself.
const compiler = "admrl board check"

// CheckDeps are RunBoardCheck's dependencies.
type CheckDeps struct {
	Python  func() (string, error)
	Limits  boardsdk.Limits
	TempDir func() string
}

// RunBoardCheck runs `board-check --sdk SDK.tar.gz --sdk-sha SHA --src DIR
// --top board.dts --base BOARD --reference BASE.dtb [--extra-modules "a b"]
// [--work DIR]`: the board-signer's validator for `admrl board check`
// (standalone-build Addendum D3.1). It unpacks the release's DT SDK with the
// SDK cache rules and runs the SDK's board_validate.py validate exactly as the
// board-compiler does (boardsdk.Run). The report (the dashboard's V1..V11
// ValidationReport) goes to stdout; nothing else does. It needs no network
// and no writable root: everything it writes lives under --work (default
// $TMPDIR), which it removes again.
//
// Exit 0: no failing rule. 1: the report fails (or the validator failed,
// reported as V11). 2: bad arguments or a bad SDK/source/reference (a
// one-check failing report on stdout says why).
func RunBoardCheck(ctx context.Context, args []string, stdout, stderr io.Writer, deps CheckDeps) int {
	fs := flag.NewFlagSet("board-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sdkPath := fs.String("sdk", "", "the release's DT SDK tarball (board-sdk.tar.gz)")
	sdkSHA := fs.String("sdk-sha", "", "its sha256 (from the media index board_sdk)")
	src := fs.String("src", "", "the DTS source directory")
	top := fs.String("top", "", "the top-level DTS, relative to --src")
	base := fs.String("base", "", "the Admiral board the DTS is based on (admiral.yaml board.base)")
	ref := fs.String("reference", "", "the --base board's published DTB (media index board_artifact for the release)")
	extra := fs.String("extra-modules", "", "space-separated extra modules (board.modules)")
	work := fs.String("work", "", "work directory (default $TMPDIR); removed afterwards")
	report := func(rule, msg string) int {
		_, _ = stdout.Write(append(boardsdk.FailReport(compiler, rule, msg), '\n'))
		return 2
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *sdkPath == "" || *src == "" || *top == "" || *base == "" || *ref == "" {
		fmt.Fprintln(stderr, "usage: board-check --sdk SDK.tar.gz --sdk-sha SHA --src DIR --top board.dts --base BOARD --reference BASE.dtb [--extra-modules \"a b\"]")
		return report("usage", "board-check needs --sdk, --sdk-sha, --src, --top, --base and --reference")
	}
	// The validator runs as the board-compiler runs it: RLIMIT_NPROC binds
	// only for a non-root uid.
	if err := boardsdk.RequireNonRoot(); err != nil {
		return report("internal", err.Error()+"; run board check as a non-root user")
	}
	switch {
	case !boardsdk.Hex64.MatchString(*sdkSHA):
		return report("sdk", "--sdk-sha is not a lower-case sha256")
	case !boardsdk.ValidSourcePath(*top) || !strings.HasSuffix(*top, ".dts"):
		return report("V1", "--top must be a relative .dts path inside --src")
	case !updates.ValidBoardID(*base) || board.CustomBoardID.MatchString(*base):
		return report("identity", "--base is not an Admiral board id")
	}
	for _, m := range strings.Fields(*extra) {
		if !boardsdk.ExtraModule.MatchString(m) {
			return report("identity", "invalid extra module "+m)
		}
	}
	python, err := deps.Python()
	if err != nil {
		return report("internal", err.Error())
	}
	root := *work
	if root == "" {
		root = deps.TempDir()
	}
	dir, err := os.MkdirTemp(root, "board-check-")
	if err != nil {
		return report("internal", "work directory: "+err.Error())
	}
	defer os.RemoveAll(dir)

	// The SDK: sha256-checked and unpacked with the cache rules.
	f, err := os.Open(*sdkPath)
	if err != nil {
		return report("sdk", "cannot read the SDK: "+err.Error())
	}
	cache, err := boardsdk.NewCache(filepath.Join(dir, "sdk"))
	if err == nil {
		_, err = cache.Install(*sdkSHA, f, boardsdk.MaxBytes)
	}
	f.Close()
	switch {
	case errors.Is(err, boardsdk.ErrHash):
		return report("sdk", "the SDK's sha256 is not --sdk-sha")
	case err != nil:
		return report("sdk", "SDK rejected: "+err.Error())
	}
	sdk := cache.Dir(*sdkSHA)

	// The reference is the --base board's published DTB: its admiral,board-id
	// must name --base (the signer additionally checks its release signature).
	refData, err := board.BoundedRegular(*ref, updates.MaxBoardDTBSize)
	if err != nil {
		return report("reference", "reference DTB: "+err.Error())
	}
	refTree, err := board.ParseFDT(refData)
	if err != nil {
		return report("reference", "reference DTB: "+err.Error())
	}
	if id, _ := refTree.RootString("admiral,board-id"); id != *base {
		return report("reference", fmt.Sprintf("the reference DTB is board %q, not --base %s", id, *base))
	}

	// The source: copied into the work dir with the board-compiler's upload
	// rules (regular files and directories, bounded, UTF-8), so a read-only
	// mount is fine and nothing outside --src is reachable.
	srcTar, err := boardsdk.TarSourceDir(*src)
	if err != nil {
		return report("V1", err.Error())
	}
	job := filepath.Join(dir, "job")
	srcDir := filepath.Join(job, "src")
	for _, d := range []string{job, srcDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return report("internal", err.Error())
		}
	}
	files, err := boardsdk.ExtractSource(srcTar, srcDir)
	if err != nil {
		return report("V1", err.Error())
	}
	if !files[*top] {
		return report("V1", "top_level "+*top+" is not in --src")
	}
	refCopy := filepath.Join(job, "reference.dtb")
	if err := os.WriteFile(refCopy, refData, 0o600); err != nil {
		return report("internal", err.Error())
	}
	env := []string{"PATH=" + filepath.Join(sdk, "bin") + ":/usr/bin:/bin", "LC_ALL=C", "HOME=" + job, "TMPDIR=" + job}
	argv := []string{"-B", filepath.Join(sdk, "board_validate.py"), "validate", "--sdk", sdk, "--source", srcDir, "--top-level", *top,
		"--reference", refCopy, "--out", filepath.Join(job, "board.dtb"), "--work", filepath.Join(job, "validate")}
	if *extra != "" {
		argv = append(argv, "--extra-modules", strings.Join(strings.Fields(*extra), " "))
	}
	res, err := boardsdk.Run(ctx, deps.Limits, job, env, boardsdk.ValidatorOutputLimit, python, argv...)
	if err != nil {
		return report("internal", "validator: "+err.Error())
	}
	out := bytes.TrimSpace(res.Stdout)
	if res.TimedOut || len(out) == 0 || out[0] != '{' || !json.Valid(out) {
		_, _ = stdout.Write(append(boardsdk.FailReport(compiler, "V11", "validator failed: "+boardsdk.ToolMessage(res)), '\n'))
		return 1
	}
	_, _ = stdout.Write(append(out, '\n'))
	if res.ExitCode != 0 || boardsdk.ReportFails(out) {
		return 1
	}
	return 0
}
