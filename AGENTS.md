# admrl-cli - agent guide

The customer command-line tool `admrl` for the Admiral control plane, module `github.com/qdynamicsco/admrl-cli`. It manages devices, fleets, configurations and rollouts, reaches a device's workload (shell, exec, cp, dev sessions, EdgeWire forwarding), imports and exports compose files, replaces a Linux machine's OS with Admiral (`admrl onboard`) and writes a customer image over a device (`admrl device exit`). The command tree is the importable package `pkg/cli`; `cmd/admrl/main.go` only calls `cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, cli.Config{})`.

## Where this sits

| Neighbour | Direction | Contract | Boundary in this repo |
|---|---|---|---|
| Admiral control plane, CLI routes | CLI calls out (HTTPS JSON) | `/v1/cli/auth/{device,token,logout}` (OAuth 2.0 device authorization, RFC 8628), `/v1/cli/whoami`, session credentials `/v1/cli/workload/exec/session`, `/v1/cli/dev/session`, `/v1/cli/files/session` and their renew/end routes. Header `X-Organization-ID`. Default API `https://api.admrl.co` | `pkg/api/client.go`, `pkg/api/raw.go`, `pkg/login` |
| Admiral control plane, resources | CLI calls out | `/v1/{devices,fleets,configurations,rollouts,organisations}` and `/v1/<plural>/<id>/document` (GET, PUT, POST `:render`); 409 maps to exit 3 | `pkg/cli/docs.go`, `compose.go`, `rollout.go`, `rollback.go`, `dump.go`, `service.go`, `device_exit.go`, `duplicate.go`, `complete.go`; documents kept as generic maps in `internal/documents` |
| Admiral control plane, customer-held control | CLI calls out | `/v1/control/sets/{name}` (GET, PUT chain), `/chain?from=`, `/delegations[/{id}]` (GET, PUT), `/devices` (read-back), `/pending[/{id}]` (POST `/pending/{id}/withdraw`; a release item carries `release`, the signed release, verified against the agent's release keys embedded in `internal/build/agent_release_keys*.json`), `/approvals[/{id}]` (GET, PUT), and the `control` field of `PUT /v1/fleets/{id}/security-policy`; key sets, delegations and approvals are admrl-core `api/orgcontrol`, built, signed and verified locally; pending item bytes are decoded with admrl-core types and never trusted from the API's description | `pkg/cli/control.go`, `pkg/cli/control_store.go`, `pkg/cli/approve*.go` (keys and the `approve watch` journal in `~/.admrl-control`, never the config dir) |
| Admiral control plane, sealed secret files | CLI calls out | `/v1/{configurations,devices}/{id}/secret-files` (GET, POST sealed form, DELETE `/{fileId}`), `/v1/control/sets/{name}/seal/missing` (GET), `/seal/wraps` (PUT, at most 1000); sealed with admrl-core `orgcontrol` (`SealContent`, `Wrap`); recipients only from the trust baselines in the keys directory, content keys in `<keys>/journal/<org>/<name>.seal/`; registry credentials are sealed files at `/admrl/registry/<host>` (JSON of admrl-core `container.AuthConfig`, mode 0600, owner 0:0, at most 16384 bytes) wrapped only for devices with `seal_registry_capable` | `pkg/cli/secret.go`, `pkg/cli/registry.go` |
| Admiral control plane, onboarding | CLI calls out, no `admrl login` | `/v1/onboard/start`, `/v1/onboard/sessions/...` with a one-time onboard token | `internal/onboard/session.go`, `pkg/cli/onboard*.go` |
| EdgeWire SDK (`github.com/AdmrlOS/edgewire`) | CLI imports | root `edgewire.Open`, `edgewire.NewClient(ClientOptions{TrustJSON, HTTPClient})`, `edgewire.Forward("udp://...")` for `edgewire forward` and `edgewire stdio`; `/v1/edgewire/token` for `edgewire token` | `pkg/cli/edgewire.go`, `edgewire_udp.go`, `sdk_error.go`, `sdk_identity.go`, `pkg/api/client.go` |
| Device agent (`github.com/AdmrlOS/admiral-init`) | CLI dials the device over EdgeWire | workload exec frames (`type u8 | length u32 BE | payload`), devsync wire protocol, onboard kit JSON | `internal/execproto`, `internal/execclient`, `internal/devsync`, `pkg/sshproxy`, `internal/onboard/{kit,compose,inplace}.go` |
| `github.com/AdmrlOS/admrl-core` | copied, not imported | `api/devsync` copied byte-identical except the package clause; onboard kit and progress JSON reimplemented with identical tags | `internal/devsync/wire` (`README.md`, `drift_test.go`), `internal/onboard/kit.go`, `internal/documents/progress.go` |
| EdgeWire trust | embedded, overridable | trust file `[{kid, scope, role?, ed25519, mldsa65, not_after?}]`; `ADMRL_EDGEWIRE_TRUST` replaces it entirely, empty or invalid fails closed | `pkg/ewtrust` (`trust.json`, sha256 pinned in `trust_test.go`) |
| Login store | CLI writes, SDK reads | `credentials.json`, mode 0600, in `ADMRL_CONFIG_DIR` or `<user config dir>/admrl`; lock file for concurrent sign-in (Unix) | `pkg/credentials` |
| Admiral control plane, public media index | CLI calls out, no login | `GET /v1/public/media?board=&format=` and `/v1/public/media/boards` (admrl-core `api/mediaindex`); the index is verified against embedded release keys (production `gh-prod-v1`; staging keys when `--api`/`ADMRL_API(_URL)` names a non-production host) | `internal/build/trust.go`, `pkg/cli/build.go` |
| admrl-core `media/assembler` (`admrl build`, `admrl board check`) | built into `cmd/admrl-assemble`, a static Linux binary embedded gzipped in the CLI (build tag `admrl_assembler`, `make build`/`dist`); run directly on a Linux host whose preflight passes, else inside the local tools image `admrl-build-tools:<dockerfile sha>-<arch>` that docker or podman builds from the embedded `internal/build/tools.Dockerfile` (pinned base digest and snapshot.debian.org date). No hosted image | `admrl-assemble assemble`/`board-check`/`preflight`: admrl-core `api/standalone` `BuildSpec` (IN/build.json), `RegistryAuth` (stdin), `Progress` (stderr JSON lines) | `internal/build/tools.go`, `assembler_embed.go`, `runner.go`, `registry.go`, `workdir.go`, `cmd/admrl-assemble` |
| Programs embedding the command tree | call in | `cli.Run(args, stdin, stdout, stderr, cli.Config)`; extension points `Config.Name`, `ConfigDir`, `APIURL`, `EdgeWireTrust`, `Extend(*Env, root)`, `ExecSession(cmd) *ExecSession`, `DumpQuery(cmd, q)`, `Interactive`, `OpenURL`; `api.Client.Do`; `sshproxy.Options.Application` (required) | `pkg/cli/cli.go`, `pkg/cli/exec.go`, `pkg/api`, `pkg/sshproxy`; guarded by `TestExtensionPoints` in `pkg/cli/config_test.go` |

## Layout

| Path | Contents |
|---|---|
| `cmd/admrl` | `main.go` only |
| `README.md` | user documentation: how it works, every command, help, completion, colour, exit codes, environment, embedding |
| `THIRD_PARTY.md` | code copied into the tree |
| `pkg/cli` | cobra tree (`commands.go`, `commands_access.go`), `root.go` (`runCfg`, exit codes), `errors.go` (single error reporter), `help.go`, `complete.go`, feature files per command |
| `pkg/api` | REST client; `pkg/login` device authorization; `pkg/credentials` store and locks |
| `pkg/ewtrust`, `pkg/sshproxy`, `pkg/ui`, `pkg/version` | trust file, remote session transport, colour, build info (`-ldflags -X`) |
| `internal/onboard` | onboard preflight, download, staging, handoff, capture; fakes in `onboardtest` |
| `internal/build` | `admrl build`: `admiral.yaml` parsing (strict), media index trust, registry credential pass-through, tools container runner, media cache, work dir |
| `internal/devsync`, `internal/execclient`, `internal/execproto`, `internal/documents` | dev sync engine and daemon, exec client and codec, resource documents |
| `internal/gitignore` | copied go-git matcher (Apache-2.0, see `THIRD_PARTY.md`) |
| `docs/edgewire.md` | EdgeWire integration notes |
| `vendor/` | checked-in modules; `bin/`, `dist/` are build output (gitignored) |

Environment the CLI reads (from `README.md` and the code):

| Variable | Effect |
|---|---|
| `ADMRL_API` | API base URL (`--api` wins); `onboard` also reads `ADMRL_API_URL` |
| `ADMRL_CONFIG_DIR` | where the login is stored |
| `ADMRL_ORG` | current organisation (`--org` wins; `admrl use-org` saves one) |
| `ADMRL_DEBUG=1` | same as `-v`; adds the underlying Go error and stack traces |
| `ADMRL_NO_AUTO_LOGIN=1` | disables the inline sign-in (as `--no-login`) |
| `ADMRL_EDGEWIRE_TRUST` | development trust file; hidden from customer help |
| `ADMRL_ONBOARD_TOKEN` | onboard token (as `--token`) |
| `ADMRL_BUILD_USAGE=off` | turns off the usage telemetry tier baked into `admrl build` media; deliberately undocumented (not in help, README or docs) |
| `ADMRL_CONTROL_KEYS` | keys directory of `admrl control`, `admrl approve` and `admrl secret` (as `--keys`; default `~/.admrl-control`) |
| `NO_COLOR`, `CLICOLOR_FORCE`, `TERM` | colour decision |

## Build, test, verify

```sh
make build    # CGO_ENABLED=0, -trimpath, version ldflags -> bin/admrl
make test     # go test -race ./...
make vet      # go vet ./...
make dist     # darwin/arm64, darwin/amd64, linux/amd64, linux/arm64, windows/amd64 -> dist/, each with the matching Linux assembler embedded; also SHA256SUMS and the SBOM admrl.cdx.json
```

CI (`.github/workflows/ci.yaml`, `GOFLAGS=-mod=vendor`, `GOPROXY=off`): `gofmt -l cmd internal pkg` must be empty, `go vet ./...`, `go test -race -count=1 ./...`, `staticcheck ./...`, `gosec` (a finding not listed in `.github/gosec-baseline.txt` fails), `govulncheck ./...`, `make dist`, `.github/check-pins.sh`, `.github/check-secrets.sh`. `go mod tidy -diff` is a local release gate, not CI. Vendored modules include modules that are not publicly fetchable; always build with `-mod=vendor`.

Gated tests: `ADMRL_TEST_BINARY=<path>` runs `installed_binary_test.go` against a built binary; onboard loop tests need `ADMRL_ONBOARD_LOOP_TEST=1` and root; `ADMRL_CORE_DEVSYNC=<dir>` points the devsync drift test at an admrl-core checkout (it skips otherwise). `ADMRL_BUILD_ENGINE_TEST=1` builds the real tools image with docker or podman and runs `admrl build` in it against a stub assembler (`pkg/cli/build_engine_unix_test.go`). A plain `go build` has no embedded assembler; its `admrl build` explains that and exits 1, so ship only `make build`/`make dist` binaries.

## Rules for changes here

- Customer surface only. New commands and flags must be useful to customers; programs that embed the tree add their own through `Config` extension points. Extension points stay generic: no caller-specific names. `pkg/cli/config_test.go` guards both.
- `run(args, stdin, stdout, stderr) int` in `pkg/cli/cli.go` is the signature tests use. The root is built per call by `e.newRoot()`; no package-level cobra state.
- Never print the program name literally: use `e.name()`, because `Config.Name` renames errors, help and completion.
- Errors: one `<name>: <what>` line; usage errors add `Run '<path> --help' for usage.`; transport failures read `cannot reach <host>: <reason>`; the raw Go error only with `ADMRL_DEBUG=1`. Usage mistakes exit 2.
- Exit codes: 0 ok (also bare `admrl`, a bare group and `?`), 1 error, 2 usage, 3 conflict, 130 interrupted, 141 broken pipe. `exec`, `shell`, `dev run` carry the passthrough annotation and return the remote code (128+N, 127 no shell, 125 session failure); `dev` adds 3 busy, 4 expired.
- Every command has help and examples (`TestEveryCommandHasHelpAndExamples`); documented invocations must keep resolving (`TestEveryDocumentedInvocationResolves`). Per-device verbs go through `e.deviceVerb(...)` in `commands.go`.
- Dynamic completion uses the stored login only, never prompts or prints, caches nothing and stops after 2 s (`completeTimeout`).
- Colour per stream: off for `NO_COLOR`, `TERM=dumb` or non-terminals; `--color` and `CLICOLOR_FORCE` override. Never colour JSON, YAML or the data streams of exec, shell and `edgewire stdio`.
- Sensitive `-f` output: `os.OpenFile(..., 0o600)` then `f.Chmod(0o600)` before writing (`dump.go`).
- Commands that run without `admrl login` (`onboard`) carry `annNoStore` and build their own `api.New` client. Linux-only code lives in `*_linux.go`; the `!linux` stub (`onboard_other.go`) exits 2 before validating flags. Every syscall and sysfs/procfs path in onboard goes through `onboard.Host`.
- `internal/devsync/wire` is a copy: change admrl-core and re-copy, never edit it here.
- Changing anything exported from `pkg/` can break programs that embed the tree; keep exported signatures stable and say so in the change.
- Customer-facing APIs stay small: one call that returns a connection, with the plumbing inside the library.
- `admrl build`: never run a hosted image; the tools image is built locally from `tools.Dockerfile`, whose base is pinned by digest and whose packages come from a fixed snapshot.debian.org date (`TestNoPrivateRegistry`, `tools_test.go`). The assembler is admrl-core `media/assembler`: change it there, bump `admrl-core/media` and copy the vendored files. Board signing keys live in `media/assembler`, so a key rotation needs a core and CLI release. Never trust an unsigned or wrong-key media index; the embedded production key list must match production `RELEASE_SIGNING_KEYS`. A failed media download says "expired" only when the signed link's expiry has passed; a 403/404 before that is "unavailable".

## Conventions

- Smallest change that fully solves the problem. Reuse what is already in the tree, then the standard library, then the platform.
- Ask before adding a third-party dependency; give the alternatives and the maintenance health of each. Abandoned or end-of-life dependencies are replaced, not pinned.
- Fix the root cause in the shared code, in the same change. No workarounds for platform faults.
- Unrelated bad code nearby: report it. Do not fix it in passing.
- Logic changes come with tests; keep package coverage above 50%.
- No secrets or identifying data in code, tests, docs, commit messages or screenshots: tokens, keys, credentials, device serials, IP addresses, private hostnames.
- No emojis anywhere.
- Git: one squashed commit per feature on `staging`. No long-lived side branches.

## Done means

The whole request is finished, not a stub or a plan. Report three things: what changed, what was verified (the commands run and their result), and what is left.
