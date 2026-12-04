# admrl

Command-line tool for [Admiral](https://admrl.co): manage devices, fleets,
configurations and rollouts, and reach a device's workload with a shell, exec,
file copy and port forwarding over the Admiral mesh, with your own portal login.

```sh
admrl login                      # once a day: approve in the portal
admrl get devices
admrl shell edge-1
```

## How it works

1. **Sign in.** `admrl login` starts an OAuth 2.0 device authorization
   (RFC 8628). It prints a link and a code and opens the approval page when a
   terminal is available. Check the code matches and approve in the portal.
   Use `admrl login --no-browser` to open the printed link yourself; on headless
   systems or if the browser cannot be opened, the same manual flow works.
   The CLI receives a token
   valid for 24 hours, stored with mode 0600 in your user config directory
   (`~/Library/Application Support/admrl` on macOS, `~/.config/admrl` on
   Linux, `%AppData%\admrl` on Windows; override with `ADMRL_CONFIG_DIR`).
   The server keeps only its hash.
2. **Per-session credential.** Each `shell`, `exec`, `cp` or `dev` session makes
   a fresh key pair and exchanges the day token for a session credential. The
   backend checks the device permission (`workload_exec`) and the fleet's
   remote-access switch, records an audit event, and returns a credential valid
   for one hour that only allows this session on this device. The private key
   never leaves the process.
3. **Transport (EdgeWire).** The backend returns a signed EdgeWire grant. The
   CLI dials the device with QUIC and hybrid post-quantum authentication,
   directly via ICE hole punching when possible, otherwise relayed through
   the mesh; the session runs end to end inside the stream.
   `--direct` fails rather than relaying; `--relay` skips the direct attempt.
   A response without a signed grant is an error: there is no other transport.

The grant is renewed while the session runs and ended server-side when it
closes. A session ends if the mesh connection drops (it is not resumed).

## Commands

| Command | |
|---|---|
| `admrl login [--api URL] [--no-browser]` | sign in (default API `https://api.admrl.co`) |
| `admrl whoami` | show the signed-in user and expiry |
| `admrl logout` | revoke the token and delete it locally |
| `admrl shell [-v] [--service NAME] [--relay\|--direct] [--org ID] [--api URL] [--no-login] <device>` | interactive shell in the device's running workload container |
| `admrl exec [-i] [-t] [--service NAME] [-v] [--relay\|--direct] [--lan auto\|never\|only] [--lan-addr HOST[:PORT]] [--org ID] [--api URL] [--no-login] <device> [-- cmd args...]` | run a command (or a shell) in the workload container; offline over the local network when the API is unreachable (see "Offline over the local network") |
| `admrl rescue lan issue (--device D... \| --fleet F...) --app exec\|dev\|files... [--service S]... [--ttl 24h]` | store a rescue LAN credential for a planned offline visit (fleet scope, longer lifetime; default 24h, maximum 7d) |
| `admrl rescue lan list [--local]` | list rescue LAN credentials (marks the ones stored on this machine; `--local` or an unreachable API: stored ones only) |
| `admrl rescue lan revoke <id>` | revoke a rescue LAN credential and delete its stored copy |
| `admrl get configuration NAME -o compose [--version N]` | print a configuration version (default latest) as a docker-compose.yml. Admiral-only settings (EdgeWire, signature policy, options, desired state, registry credentials) are kept under `x-admrl`, with the configuration id, name and version as provenance, so the file is the whole configuration. Credential-looking environment values are warned about on stderr. A version that compose cannot express exits 1 with the reasons |
| `admrl apply --compose -f docker-compose.yml [--name NAME \| --configuration ID\|NAME] [--base N\|latest] [--profiles P,...] [--resolve] [--dry-run] [--yes] [--reason TEXT] [--org ID]` | create or update a configuration from a docker-compose file: the server translates it, warnings print to stderr, any error (with its compose path) stops before anything changes (exit 1). A `NAME` that does not exist is created. An existing one (`--configuration`, a `--name` that exists, or the id in an exported file's `x-admrl.configuration`) is checked first against its base version (`--base N`, else the version in the file, else the current one): warnings, Admiral-only settings kept from the base version when the file has no `x-admrl`, and the diff. It then asks before saving a new version (`--yes` skips the question, `--dry-run` stops after the check). When someone saved a newer version first the command exits 3, names who and when, and prints the commands to overwrite (`--base latest`) or start over. `--profiles` enables compose profiles. `--resolve` reads what the server cannot, on your machine: `${VAR}` from the shell and `.env`, `include`, `extends`, `env_file` (inlined into `environment`) and relative file binds (inlined as managed config files, UTF-8, 256 KiB each). A server without compose import answers 404 and the command says so |
| `admrl dev start <device> <local>:<dest>... [--service NAME]` | hold one service of a multi-service workload on a dev rootfs (sets `Hello.service`); `dev run`, `dev sync` and `dev end` follow the session's service |
| `admrl watch device <device>` | stream condition, workload and progress changes; a multi-service workload also prints the set state (`RUNNING`, `CRASHING`, `DEGRADED`) and one line per service when its state, health, restarts or exit code change |
| `admrl edgewire forward [-v] [--relay\|--direct] [--preset P] [--org ID] [--api URL] [--no-login] <device> <target> <listen>` | EdgeWire: forward a local TCP address (`127.0.0.1:8080`) or unix socket to a device target, one stream per connection |
| `admrl edgewire stdio [flags] <device> <target>` | EdgeWire: pipe stdin/stdout to a device target (ProxyCommand style) |
| `admrl edgewire token [--ttl 1h] [--device ID]... [--target ID]...` | Print an EdgeWire token (`admrl_ew_...`, default 1h, max 24h) for programs other than the CLI. It is shown once and not cached; `forward`/`stdio` exchange and cache their own (next to the login, reused while >5 min remain) |
| `admrl edgewire token revoke <id>` | Revoke an EdgeWire token by the id printed with it |
| `admrl device exit <device> --image URL --sha256 HEX [--size BYTES] [--yes]`<br>`admrl device exit <device> --confirm\|--abort\|--retry\|--status` | **Early access.** Leave Admiral: write your own disk image over the **whole disk**. The workload stops at the exit reboot and workload-volume data is lost. Prints the preflight, follows staging (polls every 2 s), asks you to type the device name before the write (`--yes` skips it), and follows the write. Abort before the write returns the device to AdmiralOS (when the device reports `abort_requires_reformat`, aborting after staging reformats the workload volume; arm, `--status` and `--abort` print a warning); a write failure needs a USB reflash. Ctrl-C detaches (exit 130) and never aborts; `--status` exits 0, failures exit 1 (3 when the exit is in the wrong state for the request) |
| `admrl version` | print the version, commit, build date, Go version and platform (`admrl --version` prints one line) |
| `admrl onboard [--token aot_...] [--api URL] [--disk DEV] [--stage DEV] [--handoff kexec\|bootnext] [--no-capture] [--yes] [--dry-run]` | **Linux, as root, on the machine itself; no `admrl login`.** Replace this machine's OS with Admiral using a one-time onboard token from the dashboard (`--token` or `ADMRL_ONBOARD_TOKEN`; API from `--api`, `ADMRL_API_URL`, `ADMRL_API`). Checks the machine first (UEFI, Secure Boot off, a fixed whole disk of at least 16 GiB, memory for the installer plus 512 MiB, free space, ext4/xfs directly on a partition of the target disk, kexec or an ESP for BootNext; nothing is written if a check fails), starts the session, waits for the profile's installer build, shows what is erased and asks you to type the disk name (`--yes` skips it). The installer is downloaded (resumable) to `/var/lib/admrl-onboard`, or raw onto a spare disk with `--stage`, verified by reading every extent back through the whole-disk device, listed in `onboard.map`, and started with kexec or a one-shot UEFI BootNext. The installer erases the disk only after it has verified its files in RAM; any earlier failure restarts the current system. `--dry-run` stops before the first write. On other systems it exits 2 |
| `admrl build [-f admiral.yaml] [--board ID] [--compose FILE] [--format iso\|img] [-o FILE]`<br>`admrl build --check`<br>`admrl build boards` | **No `admrl login`.** Build installer or disk media from a docker compose file plus `admiral.yaml`; the device runs the compose services from images on the media and can be claimed later. `--check` translates only. See "Building media from a compose file" |

### Help, completion and colour

Every command level has help: `admrl --help` lists the commands in groups, and
`admrl get`, `admrl rollout`, `admrl dev` and `admrl edgewire` (a command with
subcommands, run on its own) list their subcommands. `admrl <command> --help`,
`admrl help <command> [<subcommand>]` and `-h` work everywhere, and a trailing
`?` prints the help of the command typed so far, without running or signing in
to anything:

```sh
admrl get ?
admrl rollout status ?
```

zsh treats an unquoted `?` as a glob and may refuse the line (`no matches
found`); quote it, `admrl get '?'`, or use `--help`.

A typo gets a suggestion and a pointer to the right help:

```
$ admrl gte
admrl: unknown command "gte"
Did you mean this?  get
Run 'admrl --help' for usage.
```

**Completion.** Commands, flags, flag values and, when you are signed in,
device, fleet, configuration and rollout names (looked up with the stored
login only: it never starts a sign-in, caches nothing and gives up after two
seconds). Install it once:

| Shell | One-time install |
|---|---|
| bash (needs bash-completion) | `admrl completion bash > /etc/bash_completion.d/admrl` (macOS/Homebrew: `$(brew --prefix)/etc/bash_completion.d/admrl`), or try it with `source <(admrl completion bash)` |
| zsh | `admrl completion zsh > "${fpath[1]}/_admrl"` (run `autoload -U compinit; compinit` from `~/.zshrc` if completion is not on yet), or try it with `source <(admrl completion zsh)` |
| fish | `admrl completion fish > ~/.config/fish/completions/admrl.fish` |
| PowerShell | add `admrl completion powershell \| Out-String \| Invoke-Expression` to `$PROFILE` |

`cp` completes local files for its arguments; completing the `<device>:` part
of the destination is not supported.

**Colour.** Help headings, the `admrl:` error prefix, hints, success lines and
status words (online, pending, failed, ...) are coloured when the stream is a
terminal. It is decided for stdout and stderr separately and is off when
`NO_COLOR` is set, `TERM=dumb` or the output is piped. `--color auto|always|never`
or `CLICOLOR_FORCE=1` force it on or off (`--color` wins over the
environment). JSON and YAML output, and the data streams of `exec`, `shell` and
`edgewire stdio`, never contain escape codes.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success (also `admrl`, `admrl <group>` and `?` printing help) |
| 1 | error |
| 2 | usage error: unknown command or flag, missing argument |
| 3 | conflict: a document changed since you fetched it |
| 130 | interrupted with Ctrl-C (nothing is printed) |
| `exec`, `shell`, `dev run` | the command's own code; `128+N` if killed by signal N; `127` no shell in the container; `125` the session itself failed |
| `dev` | `3` device busy, `4` session expired |

### Troubleshooting

- `admrl: cannot reach <host>: ...` is a network problem (connection refused,
  DNS, timeout, TLS certificate, proxy). Check the connection and the
  `--api` / `ADMRL_API` setting; behind a TLS-intercepting proxy, add its CA to
  the system trust store. `ADMRL_DEBUG=1` appends the underlying Go error.
- `admrl: internal error: ...` is a bug: report it with the output of
  `admrl version`. `ADMRL_DEBUG=1` adds the stack trace.
- `locate config dir`: there is no `$HOME`; set `ADMRL_CONFIG_DIR` to say where
  the login is stored.
- `admrl get devices | head` exits quietly when the reader goes away.

### Upgrading from earlier versions

- Flags take two dashes: `--org`, `--api`, `--no-login`, `--relay`, `--yes`,
  `--fleet`, ... Single-dash long flags such as `-org X` no longer work. The
  short forms `-o`, `-l`, `-f`, `-i`, `-t`, `-v`, `-w` and `-h` are unchanged,
  and `-it` is still `-i -t`. `-v`, `-o`, `-l` and `-f` also have long forms
  (`--verbose`, `--output`, `--selector`, `--filename`).
- A bare `admrl` now prints the help on stdout and exits 0 (it was stderr and 2).
  The same goes for `admrl get`, `admrl dev` and the other groups.
- `admrl move`, `override`, `watch`, `diagnose`, `state`, `probe` and `rollback`
  are real subcommands of `device`, so `admrl move fleet x` is now an unknown
  command rather than a usage message.

### Named workload forwarding and grant upgrades

Customer `edgewire forward` and `edgewire stdio` require a signed customer
`workload-forward` grant. Targets are names in the workload configuration,
not host addresses or published host ports. For example, a configuration's
`spec` can contain:

```yaml
edgewire:
  services:
    - name: web
      protocol: tcp
      port: 8080
```

`admrl edgewire forward edge-1 web 127.0.0.1:8080` listens on the **CLI
machine** and requests container port 8080. It does not expose a host service.
Save this as `Configuration.spec.edgewire.services` and apply through the normal
Configuration version/render and fleet rollout/pin workflow. No host-published
port or retired per-device targets API is needed. Device-side namespace isolation
and workload-lifecycle enforcement are implemented in the coordinated agent
source; availability depends on the staged device/backend/CLI release. Missing
or unsupported providers and absent/replaced workloads fail closed. The CLI never
falls back to an unsupported grant schema or host forwarding.

Exec pins the `workload-exec` application at dial and renewal, through the
private rescue module. The command selects the application, never an unsigned
response mode. Renewal and
closure retain the verified grant organisation and use the CLI credential.
Customer connections use only the public root SDK; it owns identity, customer
token exchange, signalling and renewal. `--debug` shows authenticated public
identity fingerprints; `--public-keys` explicitly includes public key bytes.

### Shell and exec in the workload container

```sh
admrl shell edge-1                       # interactive shell, detected on the device
admrl exec edge-1 -- ls -l /data         # one command: stdout, stderr and exit code pass through
admrl exec edge-1 -it -- sh              # pick the shell yourself
tar c . | admrl exec edge-1 -i -- tar x -C /data
admrl exec edge-1 --service db -- psql   # one service of a multi-service workload
```

`<device>` is a device name or UUID (names are looked up in the current
organisation: `--org`, `ADMRL_ORG` or `admrl use-org`; a UUID needs no
organisation). The session runs inside the workload container like
`kubectl exec` / `crun exec`, over EdgeWire
(direct when possible, otherwise relayed through the mesh). Routine transport notices are shown only
with `-v` so a command's stderr stays its own.

- Permission: `workload_exec` on the device (anyone with `shell` has it).
  The fleet's remote-access switch also blocks exec.
- `-t` allocates a terminal and defaults on when stdin and stdout are terminals
  and no command is given. `-i` forwards stdin (always on with `-t` and `shell`).
  Without `-i` the command sees an immediate end of input.
- With a terminal the local tty is put in raw mode (restored on every exit,
  including signals and panics), window resizes are forwarded, and Ctrl-C
  reaches the remote process. Without one, SIGINT, SIGTERM and SIGHUP are
  forwarded to the remote process; a second signal abandons the session.
- `--service NAME` picks the service of a multi-service workload (sent as
  `service` in the session request and the exec START frame). With several
  services and no `--service` the backend answers `service_required` (an
  unknown name is `unknown_service`); the CLI lists the workload's services
  (name, state, image) and exits `2`.
- Exit codes: the command's own code; `128+N` if it was killed by signal N;
  `127` when the container has no shell (`no_shell`); `125` for any other
  failure of the session itself (no workload, workload restarting, busy,
  disabled, transport error); `1` for sign-in or API errors; `2` for usage.
- On Windows there is no live window resize (the size at start is used).

### Offline over the local network

`exec`, `shell`, `cp` and `dev` keep working when the Admiral API cannot be
reached, provided this machine and the device share a LAN:

- After an online session whose response says `rescue_lan_available`, the CLI
  asks for a rescue LAN credential for exactly that device and kind of session
  (and service) in the background, at most once an hour, with a 10 s timeout.
  It never delays or fails the session; errors are shown only with `-v`.
- When the API does not answer within 5 s, or the connection fails (DNS,
  refused, reset, unreachable, an edge or proxy 502/503/504 page), and a stored
  unexpired credential covers the device, the session runs over the local
  network: the device is found by its keyed mDNS name, then `--lan-addr`, then
  the last address that worked. Any answer of the API itself (401, 403, 404,
  a 5xx with the API's error body) is final and never falls back.
- Offline, `<device>` must be a UUID, `<uuid>.admrl`, or a name this machine
  has used online before (names need the API).
- `--lan never` turns it off; `--lan only` skips the API entirely.
- A developer session cannot be started offline; one started online can be
  rejoined (`dev run`, `dev sync`, `dev start` again).
- Credentials are bound to a key on this machine and to the organisation; the
  device checks them itself. Stored under `$ADMRL_LAN_DIR`, else
  `$ADMRL_CONFIG_DIR/lan`, else the config directory's `lan/`:
  `holder.key` and `rescue/<api host>/<org>/rl_<id>.json` (mode 0600, directories 0700).
- `admrl rescue lan issue` stores one by hand: for a whole fleet, or longer
  than the default 24 hours (up to 7 days), before a visit to a site without
  internet.

### Inline sign-in

If you are signed out, the login has expired, was revoked, or is for a
different API than the one requested, commands that need it start the portal
sign-in themselves and then carry on: no need to run `admrl login` first.

- The prompt (link and code) goes to **stderr** and the browser is opened on a
  best-effort basis. The sign-in never writes to stdout or reads stdin, so
  `edgewire stdio` and piped `exec` streams stay clean.
- It only happens when a terminal is available (`/dev/tty` is openable). In CI
  or scripts you get the old error (`not signed in: run admrl login`).
- Disable with `--no-login` or `ADMRL_NO_AUTO_LOGIN=1`.
- A `401` from the API (revoked elsewhere) triggers one re-login and one retry;
  a second `401` is reported.
- Signing in to a different API than the saved one replaces the saved login
  (one login is stored at a time).
- Several processes started together share one
  sign-in through a lock file next to the credentials file; the others wait
  and reuse the result (Unix only).

Environment: `ADMRL_API`, `ADMRL_CONFIG_DIR`, `ADMRL_DEBUG=1` (same as `-v`),
`ADMRL_EDGEWIRE_TRUST` (development: a trust file, JSON
`[{kid, scope, role?, ed25519, mldsa65, not_after?}]` of padded base64url public
keys, `role` `root` or `issuer` (absent = issuer), that replaces the embedded
production file entirely). Production roots and the bounded legacy issuer keys
are embedded; normal users do not need an override file. An empty or invalid
override fails closed rather than falling back to the embedded file.

## Building media from a compose file

`admrl build` turns a docker compose file into installer (ISO) or disk (IMG)
media, without signing in. The media boots or installs Admiral, starts the
compose services from images stored on the media (no network needed for that),
and shows a pairing key on the console; claim the device in the dashboard with
it later.

```sh
admrl build boards                     # boards and formats you can build
admrl build --check                    # translate only: warnings and errors, nothing written
admrl build                            # reads ./admiral.yaml and the compose file
admrl build --board x86 --compose docker-compose.yml --format iso -o plant.iso
```

The compose file is translated exactly as the dashboard's compose import does
(same warnings and errors). `include`, `extends`, `.env`, `env_file` and
relative file binds are read from disk first. Anything compose cannot express
goes in `x-admrl` in the compose file, so the same file still imports into the
cloud unchanged. The rest goes in `admiral.yaml` (flags override it):

```yaml
board: x86                    # required; an id from `admrl build boards`
compose: docker-compose.yml   # default: compose.yaml, compose.yml, docker-compose.yaml,
                              #   docker-compose.yml, next to admiral.yaml
format: iso                   # default: the board's first format
network:                      # the device's network configuration, dashboard keys
  clientNetworks: [{ssid: plant, psk: ...}]
telemetry: on                 # off: no metrics or logs (see below)
install:                      # all default false
  requireDiskEncryption: false
  requireTPM: false
```

Unknown keys are errors that name the key. There are no name, fleet,
organisation or token fields: a standalone device has none until it is claimed.

How it builds:

- The base media and agent are the current general release of the board, from
  the public media index. Both release manifests are checked against Admiral's
  release signing keys built into `admrl`, then the downloaded files against the
  sha256 and size in them; anything else is refused. Downloads resume and are
  kept in `<user cache dir>/admrl/media/<sha256>` for the next build.
- The image tools run in a container (`ghcr.io/admrlos/shipwright`, pinned per
  `admrl` release) with Docker, or Podman when `docker` is not installed: no
  privileges, all capabilities dropped, read-only root, work on a tmpfs. The
  container pulls the compose images for the board's architecture.
- Registry credentials: for exactly the registries the compose file names,
  `admrl` reads what `docker login` stored (`~/.docker/config.json`, credential
  helpers, and Podman's `auth.json`) and passes them to the container on its
  standard input. Nothing is mounted from `~/.docker` or written to disk. For a
  private registry, run `docker login <registry>` first.
- The output is `admiral-<board>-<compose name>.<format>` beside the compose
  file (mode 0644), or `-o FILE`. Progress goes to stderr, the path to stdout.
  Ctrl-C stops the container and exits 130.

What the device sends before it is claimed (the build prints one line per tier):

| Tier | Carries | Default |
|---|---|---|
| telemetry | metrics, logs (kernel, agent, workload), custom workload metrics | on; `telemetry: off` stops it |
| usage | lifecycle events, hardware and OS specifications (serial numbers, MAC and IP addresses, hostname), device state (agent and OS version, board, workload status, image references) | on |

Registration, the pairing key and fetching its desired state are not telemetry:
without them the device cannot be claimed. Once a device is claimed it sends
both tiers like every other device.

Needs a claimed device: secret files (a compose file with `secrets:` is refused;
upload them after the claim), `install.requireSecureBoot`,
`enrollSecureBootKeys` and `requireRecoveryKeyEscrow` (refused in
`admiral.yaml`), OS and agent updates, rollouts, alerting, remote shell, exec and
dev sessions, and the device appearing in dashboard lists. Boards that need a
board image (the Jetson family) are listed with `standalone: no`; build their
media in the dashboard.

Exit codes: 0 ok, 1 error (compose errors, a failed download or verification,
a failed build), 2 usage or `admiral.yaml` mistake, 130 interrupted.

## Sparse device overrides

`admrl override device <id|name>` sends a sparse device-document merge patch: only
supplied fields change, including options individually. Unmentioned fields inherit.

```sh
admrl override device edge-1 --set env.LOG_LEVEL=debug
admrl override device edge-1 --set options.exposeDBus=true
admrl override device edge-1 --reset environment.LOG_LEVEL
admrl override device edge-1 --reset options.exposeDBus --reset image
admrl override device edge-1 --set services.web.environment.LOG_LEVEL=debug   # multi-service workload
```

In a multi-service workload a service is addressed as `services.<name>.`:
`services.<name>.env.NAME` (or `.environment.NAME`) is always a string, other
fields such as `services.<name>.image` are plain `key=value` paths.

`--reset` is repeatable and returns a field to its configuration value, rather than
emptying it. Use `--set env.LOG_LEVEL=` for a blank value. `--unset` remains a
compatibility alias for `--reset`. `--expires 2h` sets an expiry; `--clear` removes
the entire override and its expiry.

## Development

```sh
make test      # go test -race ./...
make build     # ./bin/admrl
```

The command tree lives in `pkg/cli` (`cmd/admrl` only calls `cli.Run`). Its
tests run a loopback EdgeWire device (the library's server) behind a fake API
that mints grants.

### Embedding the command tree

`cli.Run(args, stdin, stdout, stderr, cli.Config{...})` runs the tree in another
program. `Config` fields:

- `Name`: program name in errors, help and completion (default `admrl`).
- `ConfigDir`, `APIURL`, `EdgeWireTrust`: where the login lives, the default
  API (also for `build`, `board` and `onboard`, after `--api`, `ADMRL_API_URL` and
  `ADMRL_API`), and the EdgeWire trust file (`ewtrust.ParseConfig` format).
- `Extend(e *cli.Env, root)`: add commands (groups `cli.Group*`,
  `cli.AnnotationNoStore`) or add flags to built-in commands (`root.Find`).
  Commands use `Env` (`AuthClient`, `Relogin`, `SignedOut`, `Stdin/Stdout/Stderr`,
  `StdinIsTerminal`, `Style`, `Name`) and `cli.Args`, `cli.UsageError`.
  `Env.OpenRescue(ctx, cli.RescueOpen{...})` opens a rescue session for any
  application with the same `--lan` rule and automatic rescue LAN issue as
  `exec` (`cli.LANFlags` binds `--lan`/`--lan-addr`). An application with no
  local-mode target always opens online, and a device that needs a newer CLI
  (409 `client_upgrade_required`) is the same one-line error as in `exec`;
  `Env.AddRescueApp(name,
  app)` adds an `--app` name to `rescue lan issue`. A rescue session over the
  LAN is an `sshproxy.Session` with `LAN()` true.
- `ExecSession(cmd) *cli.ExecSession`: the session `shell` and `exec` open
  (issuer call, rescue application, target, expected mode, notice); nil keeps
  the workload exec session.
- `DumpQuery(cmd, q)`: add query parameters to the `dump device` request.
- `Interactive`, `OpenURL`: replace the "a person can approve a sign-in" check
  and the browser opener (tests).

`pkg/sshproxy` opens remote sessions for one rescue application
(`Options.Application`, required); `api.Client.Do` calls a `/v1/cli` route.
