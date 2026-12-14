// Package boardsdk runs a release's device tree SDK on board sources the
// same way wherever it runs (Shipwright's board-compiler and board-signer,
// and `admrl board check` through package assembler):
//
//   - Cache installs an SDK tarball by its sha256 with the unpack rules
//     (board-sdk/ top directory; directories, regular files and hard links
//     to earlier files only; bounded size and entry count).
//   - ExtractSource and TarSourceDir apply the upload rules to DTS sources
//     (relative paths of [A-Za-z0-9._/-], bounded, UTF-8, no stray '#' line
//     that cpp would copy through to dtc).
//   - Run executes a tool as a fresh process under rlimits (Limits) with a
//     minimal environment, its own process group, a wall clock and bounded
//     output. It re-executes the calling binary with SandboxArg, so that
//     binary hands SandboxArg to SandboxMain first thing in main. The
//     callers run as a non-root uid (RequireNonRoot): RLIMIT_NPROC does not
//     bind uid 0.
//   - Report, FailReport and ReportFails are the validator's report.
package boardsdk
