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
| `admrl control signer new --kid NAME [--out FILE]`<br>`admrl control signer list`<br>`admrl control signer show KID` | **No `admrl login`.** Customer-held control: make, list and show signer keys on this machine (see "Customer-held control") |
| `admrl control init [--name NAME] --threshold M --signer FILE... [--mode observe\|enforce] [--out FILE]` | **No API call.** Propose version 1 of a key set for the current organisation (unsigned proposal file) |
| `admrl control change [--name NAME] [--add-signer FILE]... [--remove-signer KID]... [--threshold M] [--mode observe\|enforce] [--revoke ID]... [--out FILE]` | propose the next version, built on the newest verified chain |
| `admrl control sign PROPOSAL [--kid KID]` | **No `admrl login`.** Show what a proposal changes and add this machine's signature; signing twice changes nothing |
| `admrl control submit PROPOSAL` | verify the signatures on this machine, upload, keep the verified chain |
| `admrl control delegate new [--name NAME] --delegate FILE --classes CLASS,... --scope FLEET,...\|* --days N [--out FILE]`<br>`admrl control delegate list [--json]`<br>`admrl control delegate show ID [--json]` | propose a delegation (at most 90 days); list them; show one verified against the local chain |
| `admrl control status [--name NAME] [--json]` | newest version, mode, threshold, signers, fingerprint (verified locally, or marked "not verified locally"), following fleets, delegations with expired and revoked marked |
| `admrl control verify [--name NAME] [--json]` | what each device of the following fleets reports, compared with the local verified chain; exits 1 when a device reports another key set or organisation (organisation admin) |
| `admrl control follow FLEET [--name NAME]`<br>`admrl control unfollow FLEET` | make a fleet follow a key set, or stop (devices keep what they pinned) |
| `admrl fleet bootloader get FLEET [--json]`<br>`admrl fleet bootloader set FLEET --kind grub\|admiral-boot\|none [--finalize] [--yes] [--json]`<br>`admrl fleet bootloader devices FLEET [--stage STAGE] [--search TEXT] [--page N] [--limit N] [--json]` | the bootloader the fleet's devices run: `get` shows the setting and the device counts per stage; `set` moves eligible devices from GRUB to the admiral-boot loader (`--finalize` also removes the firmware's fallback to GRUB) and, without `--yes`, only prints what it would do and exits 1; `devices` lists each device's stage and the reason it is not moving. A platform that does not enable the setting says so (staging first) |
| `admrl fleet attestation get FLEET [--json]`<br>`admrl fleet attestation set FLEET --mode off\|report\|enforce [--yes] [--json]` | boot attestation of a fleet's devices: `get` shows the setting and how many devices are attested, waived, failed, cannot be verified, cannot be attested or never asked, and how many are restricted; `set` changes the setting and keeps the rest of the fleet's security policy as it is. `report` only records; `enforce` restricts a device whose boot did not verify (it keeps running its workloads, and is sent no configuration, secrets, SSH keys or EdgeWire sessions). A change to or from `enforce` without `--yes` only prints how many devices it would affect and exits 1. A platform that does not enable `enforce` says so |
| `admrl device attestation show <device> [--json]`<br>`admrl device attestation waive <device> --reason TEXT [--minutes N] [--json]`<br>`admrl device attestation unwaive <device> [--json]` | `show` prints the device's verdict with the reason, release, check time, validity, lab root tag, whether it is restricted and its waiver; `waive` treats the device as attested for `--minutes` (the API's default and limit apply) so an enforcing fleet gives it its full credential at the next renew, never for a refused release, and records the reason in the audit log; `unwaive` ends it. `waive` and `unwaive` need the recover permission on the device |
| `admrl control export [--name NAME] --out FILE` | write the verified chain as the device file (`admrl org-control enrol FILE` on the device, or the installer's `preload/org-control.cbor`) and print its fingerprint |
| `admrl secret put FILE --path PATH (--configuration C\|--device D) [--name NAME] [--mode MODE] [--uid N] [--gid N] [--json]` | seal a secret file on this machine for every device in scope whose seal key this machine pinned, upload it, name the devices it did not seal for and why (see "Sealed secret files") |
| `admrl secret sync [--name NAME] [--json]` | wrap sealed files for devices that still need them, with the content keys kept here; says what was skipped and why |
| `admrl secret ls (--configuration C\|--device D) [--json]`<br>`admrl secret rm PATH\|ID (--configuration C\|--device D) [--name NAME]` | list secret files (sealed or clear, hash prefix, per-device state such as `awaiting_seal`; a registry credential shows as `registry HOST`); remove one and its kept content key |
| `admrl registry login HOST (--configuration C\|--device D) [--name NAME] (--username U [--password-stdin] \| --token-stdin \| --aws-region R --aws-key-id K [--aws-secret-stdin]) [--json]` | seal a container registry credential on this machine at `/admrl/registry/HOST`, as `secret put` does (see "Sealed registry credentials") |
| `admrl registry logout HOST (--configuration C\|--device D) [--name NAME]`<br>`admrl registry ls (--configuration C\|--device D) [--json]` | remove a registry credential and its kept content key; list them (registry host, sealed hash prefix, per-device state) |
| `admrl approve list [--name NAME] [--class config\|command\|release] [--device D] [--fleet F] [--state S] [--json]` | the items waiting for approval (default state `pending`; also `approved`, `sent`, `failed`, `expired`, `superseded`, `withdrawn`), as the API reports them (see "Approving pending items") |
| `admrl approve show ITEM [--name NAME] [--full] [--json]` | fetch an item's bytes, recompute its content hash and leaf, decode it and say what it does; a difference from the API's description is a MISMATCH (exit 1). `--full` adds the complete decoded message (with `--json`: field `decoded`) |
| `admrl approve sign ITEM...\|--all [--name NAME] [--class C] [--device D] [--fleet F] [--kid KID] [--delegation ID] [--ttl D] [--policy FILE [--yes]] [--out FILE]` | check items, ask once, sign one approval per class: a delegate or a threshold-1 signer uploads at once, a higher threshold writes an approval proposal |
| `admrl approve sign PROPOSAL [--kid KID]`<br>`admrl approve submit PROPOSAL` | check every item of an approval proposal against bytes fetched here and add this machine's signature; upload once the threshold is met (no `--name`: the proposal names its key set). `submit` needs a verified chain on this machine and never takes the API's first copy: without one it says to run `admrl control verify --name NAME` |
| `admrl approve watch --policy FILE [--name NAME] [--kid KID] [--delegation ID] [--interval D]` | the unattended signer: signs what the policy allows, logs one line per item, retries API errors, exits 1 on a key set fork or a key problem |
| `admrl approve status ITEM\|APPROVAL [--json]` | what became of an item (approved, sent, failed with the device's error, superseded, expired, withdrawn) or an approval and its items |
| `admrl approve withdraw ITEM [--name NAME]` | withdraw a pending item after you type its id: final, it is never approved or sent and an approval uploaded later skips it; nothing happens on the device. An API without the route says so and nothing changes |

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
| 5 | held for organisation approval and not signed here (see "When a fleet is under customer-held control") |
| 6 | held, signed here; the key set needs more signatures (a proposal was written) |
| 7 | the device refused the organisation approval its message carried: a document write (`edit`, `apply`, `move`, `override`) was stored but the device does not run it, or a command was not done; the reason is explained |
| 8 | `--no-wait`: the session was held for the organisation's approval and nothing was opened (see "Held sessions") |
| 130 | interrupted with Ctrl-C (nothing is printed, except for a held session: that its item was withdrawn, or how to withdraw it) |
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
`ADMRL_CONTROL_KEYS`: the keys directory of `admrl control`, `admrl approve` and `admrl secret`
(default `~/.admrl-control`).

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

`install.requireDiskEncryption: true` needs `format: iso`. A disk image carries
the compose app in its main partition, which the first boot would have to wipe
to encrypt, so `admrl build` refuses it; the ISO installer encrypts the disk
first and preloads after.

Unknown keys are errors that name the key. There are no name, fleet,
organisation or token fields: a standalone device has none until it is claimed.

How it builds:

- The base media and agent are the current general release of the board, from
  the public media index. Both release manifests are checked against Admiral's
  release signing keys built into `admrl`, then the downloaded files against the
  sha256 and size in them; anything else is refused. Downloads resume and are
  kept in `<user cache dir>/admrl/media/<sha256>` for the next build.
- The assembler is part of `admrl` (a Linux binary embedded in every release,
  unpacked to `<user cache dir>/admrl/media/tools/`). It pulls the compose
  images for the board's architecture and writes the media without mounts,
  loop devices or privileges.
- On Linux with the image tools installed (e2fsprogs 1.47+, btrfs-progs 6.6+,
  mtools 4.0.43+, xorriso 1.5+, util-linux sfdisk 2.38+; the assembler checks
  the versions) it runs directly, working beside the cache. Everywhere else it
  runs in a container with Docker, or Podman when `docker` is not installed:
  all capabilities dropped, read-only root, work on a tmpfs, the assembler
  mounted read-only. The container's image, `admrl-build-tools:<hash>`, is
  built on your machine on first use (about two minutes) from public Debian
  packages only: a base pinned by digest and packages from one
  snapshot.debian.org date, so every machine builds the same image. Nothing is
  pulled from an Admiral registry. An `admrl` release with a changed image
  builds a new one and removes the old.
- Registry credentials: for exactly the registries the compose file names,
  `admrl` reads what `docker login` stored (`~/.docker/config.json`, credential
  helpers, and Podman's `auth.json`) and passes them to the assembler on its
  standard input. Nothing is mounted from `~/.docker` or written to disk. For a
  private registry, run `docker login <registry>` first.
- The output is `admiral-<board>-<compose name>.<format>` beside the compose
  file (mode 0644), or `-o FILE`. Progress goes to stderr, the path to stdout.
  Ctrl-C stops the build and exits 130.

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

## Customer-held control

Your organisation's own keys decide what the devices of the fleets that follow
a key set accept. Admiral stores and delivers the key set; it cannot change it,
and your private keys never leave the machines that hold them.

**Keys.** `admrl control signer new --kid alice` makes an Ed25519 and an
ML-DSA-87 key, stores the private key in `~/.admrl-control/alice.key` and
writes the public signer file `alice.signer.json` to hand on. The keys
directory (`--keys DIR` or `ADMRL_CONTROL_KEYS`) is never the login's config
directory, must be mode 0700 and each key file 0600; anything other users can
reach is refused. Back the key files up offline: with fewer than the threshold
of signers left, an enforcing device can only be recovered at the device.

**A 2-of-3 key set, three people on three machines.**

```sh
admrl control init --threshold 2 --signer alice.signer.json --signer bob.signer.json --signer carol.signer.json
admrl control sign default-v1.proposal.json            # alice, then pass the file to bob
admrl control sign default-v1.proposal.json            # bob, on his machine
admrl control submit default-v1.proposal.json
admrl control follow prod
admrl control change --add-signer dave.signer.json     # next version: 2 of the current set and 2 of the new
admrl control delegate new --delegate ci.signer.json --classes config,release --scope prod --days 30
admrl control verify
admrl control export --out org-control.cbor            # for enrolment at the device
```

`--name NAME` (`[a-z0-9-]`, up to 27) keeps several key sets per organisation,
for example to enforce on a pilot fleet first; the key set's `org` field is the
organisation id, or `<organisation id>:<name>`.

**Trust.** The CLI uploads only what it built and verified, and verifies what
it downloads against its own copy of the chain (`~/.admrl-control/chains/`):
every new version must follow the newest it holds. A history that does not is
refused loudly and never adopted. A machine with no chain yet takes the API's
history once, verified from version 1, and says so; compare the fingerprint
with a signer who holds the chain. `status` never takes a first copy: without a
chain it shows the API's view marked "not verified locally". Changing to
`enforce` (and following an enforcing key set) asks you to type the key set
name: Admiral cannot undo it.

**First upload of a key set name.** Customer-held control is available to every
organisation. The first `submit` of a name prints the documentation address and
three points (you hold the keys and Admiral cannot recover them; enforcing
fleets need your approval for the actions the documentation lists; leaving
Admiral is `admrl device exit`), then asks you to type the key set name. A
script passes `--accept-docs VERSION`, the documentation version the API names
in its refusal; without a terminal and without the flag the command exits 1 and
prints the address. Later versions of the same name are not asked, and every
new name asks once.

**Private key file** (admrl-core `orgcontrol.PrivateKey.MarshalFile`): canonical
JSON `{"schema":"admiral.org-signer-key/v1","kid":...,"ed25519_seed":...,"ml_dsa_87_seed":...}`,
both seeds 32 bytes in unpadded base64url.

**Public signer file:** the signer exactly as a key set lists it,
`{"kid": "alice", "keys": [{"alg": "Ed25519", "key": "<base64url>"}, {"alg": "ML-DSA-87", "key": "<base64url>"}]}`
(unpadded base64url, the Ed25519 key first).

**Proposal file** (what signers pass on; you can write your own signer for it).
JSON, at most 4 MiB, unknown fields refused, `[]byte` fields in standard
base64:

| Field | |
|---|---|
| `schema` | `admiral.org-control-proposal/v1` |
| `kind` | `key_set` or `delegation` |
| `document` | the exact document bytes: an `admiral.org-control/v1` key set or an `admiral.org-delegation/v1` delegation (canonical JSON, admrl-core `api/orgcontrol`) |
| `previous` | a one-element `orgcontrol.Chain` (core deterministic CBOR): for key set version n+1 version n, for a delegation the key set at its `set_version`; absent for version 1 |
| `signatures` | `[{"alg", "kid", "sig"}]`: per signer an Ed25519 and an ML-DSA-87 signature over `"admiral-org-control/v1\n"` (key sets) or `"admiral-org-delegation/v1\n"` (delegations) followed by the document |

`sign` refuses a proposal whose `previous` differs from the same version of its
local chain, and says when it had no chain to check against.

### Approving pending items

In a fleet that follows a key set, Admiral holds each config change, command,
release (agent or OS update), trust change and session for a device as a
pending item until your keys approve it (in `enforce` it is not sent before; in
`observe` it is sent and the item records that nobody approved it). `admrl
approve` signs approvals over the exact content. `list` and `sign --all` take
`--class config|command|release|trust|session`.

```sh
admrl approve list
admrl approve show 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b
admrl approve sign --all --class command --device edge-1
admrl approve watch --policy ci-policy.json --kid ci-signer
```

**What is checked before a signature**, in order, for each item: the local
chain is brought up to date and verified (`syncChain`; a machine with no chain
takes the API's first copy with the loud note); the key file passes the
permission checks and the key is a signer of the newest verified key set or the
delegate of a delegation verified against it (revocation, threshold) and valid
now; the item's bytes are fetched (an item `withheld` has none: it cannot be
approved here); the content hash is computed from the bytes (a body: sha256 of
the bytes; a desired bundle: the bytes must be a canonical
`desired.ApprovalView`, content sha256 of `admiral-config-content/v1\n` and the
view); the bytes are decoded strictly (unknown or duplicate fields refused) with
the admrl-core type of the subject class and classed as the device classes them
(for example a container message with a configuration is `config`, with a
command `command`; a read is nothing to approve); the subject names the same
device and subject class; a bundle's identity names the same device and fleet;
the leaf is computed with `orgcontrol.Leaf`. Any difference from the API's
`class`, `subject_class`, `kind`, `content_hash` or `leaf` is a MISMATCH and the
item is never signed. Then: state pending and not expired, the delegation
covers the class and the item's fleet (`Delegation.Covers`), the policy file
allows it (with `--policy`); a release is not below this machine's sequence
floor (below). After signing, every item's approval header is
built and verified with `orgcontrol.Verify` against the local newest key set,
and only what verifies is uploaded. The API's `untrusted_summary` is never
printed as text (JSON carries it under that name).

**Releases.** A release item's bytes are the signed release statement
(`admiral.system-manifest/v1`, the agent's `Releases[i].Manifest`); its subject
class is the statement's component (`initram` for the agent, `system` for the
OS) and its subject the device's update subject. The API serves the signed
release beside the bytes (field `release`: `manifest`, `signature`, `key_id`,
`signatures`, `log_proof`); its manifest must equal the bytes byte for byte,
and only its signatures and log proof are used. The CLI verifies it as the
agent's release gate does, in this order: size caps (statement 1 MiB, 16
signatures, 64 KiB of signatures and proof); Admiral's signatures under purpose
`release` (the tagged list plus the legacy Ed25519 signature of `key_id`, the
ratchet of every trust entry applied); the release log proof against the
witness entries when the trust set holds one; the schema. The release keys are
compiled into this admrl (admiral-init's `board_keys.json` and
`board_keys_staging.json`, custom-board signers excluded) and chosen by the API
URL: `api.admrl.co` uses the production keys, `api-stg.admrl.co` the staging
keys plus the production keys (as a staging agent does). Any other API is
refused ("cannot tell which release keys its devices trust"). Keys the API
serves are never used. A statement that fails any step is never signed, with or
without `--yes` or a policy; the agent would install some of these in `observe`,
the CLI does not. The outline shows component, version, sequence, target,
architecture, board file, media and file hashes, the signers that verified with
their roles and the release log index.

**Trust items** (class `trust`, kind `trust`, subject class `onboard`, subject
`device-auth/v2/onboard` or `device-auth/v2/renew`). The bytes are the trust
view of the device's onboard or renew reply (`orgcontrol.TrustView`: the reply
without its JWT, the device's own identity and secret, update selection,
certificates and other material a device takes without approval). The bytes
must be a canonical view (the view of themselves, byte for byte); the content
is computed with `orgcontrol.TrustContent` (sha256 of
`admiral-trust-content/v1\n` and the view) and a difference from the API's is
a MISMATCH. The outline names every entry: hub URLs and endpoints in full;
access keys, EdgeWire issuer keys and directly trusted keys by kid, scope and
the first 16 hex of the sha256 of each key; certificates by subject, signer,
expiry and fingerprint; EdgeWire trust roots by kid; a key this admrl does not
know by name and fingerprint. It is compared with the last trust content this
machine approved for the device, kept at
`<keys>/journal/<org>/<name>.trust/<device>.cbor` (0600, written after signing
and before the approval leaves): `first approval for this device`, `the same
content ... (asked again)` or the entries removed (`-`) and added (`+`). A
damaged baseline file refuses the item until it is repaired or removed
knowingly. The device asks for the approval again about every 10 minutes
and keeps its current trust material until then.

**Session items** (class `session`, kind `body`, subject class
`ew.<application>`, subject `cmd.<device>.ew.open`). The bytes are the
EdgeWire open request, the signed grant `{kid, grant, sig_ed25519,
sig_mldsa65}`, decoded strictly with the EdgeWire platform's decoder for the
application (`workload-forward`: customer grants; `admin-ssh`, `admin-debug`,
`workload-exec`, `workload-dev`, `workload-files`: rescue grants); another
application is refused. The content is `orgcontrol.SessionContent` (sha256 of
the grant bytes). The grant must name the API's device, the key set's
organisation and the subject class's application. The outline shows
application, principal, device, targets, the client key's hybrid identity hash,
the grant's validity in local time and the time left. The statement never
outlives the grant (it ends at the grant's `exp` when that is sooner than the
lifetime), a grant that has expired is not signed, and the device takes one
approval for one session.

**Sequence floor.** Signing a release appends `{"fleet", "component",
"sequence", "at"}` to `<keys>/journal/<org>/<name>.release-floor` (0600,
append-only, synced before the approval leaves). A release whose sequence is
below the highest this machine signed for that component and fleet is refused
in `sign`, `watch`, proposal signing and the held path. Delete the file
knowingly to allow a downgrade.

**Withdrawing.** `admrl approve withdraw ITEM` ends an item for good (state
`withdrawn`): `watch` never sees it (it lists pending items only), a journaled
statement is not uploaded again for it, and an approval uploaded later skips it.

**What is shown.** The rows of `show` and `sign` are an outline: they name
what acts on the device but leave out detail such as mount options and the
device policy. Environment variables are listed by name with a fingerprint of
the value, `NAME(1a2b3c4d)`: the first 8 hex of sha256 over the name, a zero
byte and the value, so a changed value shows in the earlier-bundle diff while
the value is not printed. `admrl approve show ITEM --full` prints
the complete message as decoded here (indented JSON of the admrl-core value;
for `board.try` the decoded board artifact), which is everything the
approval covers; bundle secret content is not part of it. Every value that
comes from the API or from item bytes is printed inert: a rune that is not
printable (control characters, newline, bidirectional and other format
characters) or a byte of invalid UTF-8 is shown as a Go escape such as
`\x1b`, `\n` or `\u202e`, so a value cannot rewrite or add lines on your
terminal. JSON output is escaped by JSON itself.

**Lifetimes.** One statement per class: commands 30 minutes by default, config
7 days, releases 30 days, trust 30 days, sessions 1 hour (and never past the
grant); `--ttl` or the policy's `lifetime` changes it, never above the class
maximum (commands and sessions 1 hour, config 30 days, releases and trust 1
year). A delegate's approval also
ends with its delegation. 30 days for a release covers a staged rollout and
devices that come online late, and a release that should no longer be
installed stops being installable within a month.

**Threshold above 1.** `sign` writes an approval proposal (the proposal file
above with `kind` `approval`, signed by the first signer); each other signer runs
`admrl approve sign FILE`, which fetches every item's bytes itself and refuses
the whole proposal when one item does not match; then `admrl approve submit
FILE`. Signing or submitting a proposal needs a verified chain on that
machine: without one both refuse (nothing signed or uploaded) and name `admrl
control verify --name NAME`, which takes the API's chain once and prints its
fingerprint to compare with a signer who holds it. Extra fields of an approval proposal:

| Field | |
|---|---|
| `document` | the approval statement exactly as signed (admrl-core `orgcontrol.Statement`, core deterministic CBOR) |
| `previous` | the key set version the statement names (one-element chain) |
| `signatures` | per signer an Ed25519 and an ML-DSA-87 signature over `"admiral-approval/v1\n"` followed by the statement |
| `items` | in tree order: `{"id", "device_id", "fleet_id", "subject_class", "content_hash" (hex), "leaf" (hex), "leaf_index", "path" (base64 hashes)}`; the tree size is the number of items |

**`watch`** polls every `--interval` (default 15s; one list request per
poll when nothing is new), signs as a delegate or the signer of a threshold-1
key set, and logs one line per item: `signed`, `refused by policy rule "..."`,
`withheld`, `MISMATCH`, `uploaded again`, `waits until ...` (a release under
`release.min_age`). API errors (5xx, 429, network) are
retried with backoff up to 5 minutes; a key set history that does not follow
the local chain, a revoked or expired delegation, or a key, permission or
journal problem exits 1. Each refused item is logged once per run.

**Journal.** Before an upload, `watch`, `approve sign` and a held action signed here append the signed statement to
`<keys>/journal/<org>/<name>.jsonl` (0600, synced): one JSON line
`{"v": 1, "at", "class", "statement", "signatures", "delegation_id", "tree_size",
"expires", "items": [{"id", "device_id", "fleet_id", "subject_class",
"content_hash", "leaf_index", "path"}]}`. An item that is still pending and has
a live journal entry is uploaded again with the same statement (the upload is
idempotent), never signed a second time. Expired entries are dropped at start;
a torn last line (a crash while writing it, so never uploaded) is dropped too.
A lock file beside it lets one `watch` run per keys directory and key set
(Unix).

**Policy file** (`--policy`; JSON, at most 64 KiB, unknown fields refused, deny
by default):

```json
{
  "schema": "admiral.approve-policy/v1",
  "fleets": ["f1ee7000-0000-4000-8000-000000000001"],
  "devices": [],
  "max_batch": 50,
  "config": {
    "subject_classes": ["desired", "container"],
    "images": ["ghcr.io/acme/", "docker.io/library/nginx"],
    "require_digest": true,
    "allow_host_access": false,
    "allow_access_grants": false,
    "allow_nfs": false,
    "lifetime": "168h"
  },
  "command": {
    "operations": {"device.control": ["reboot"], "container": ["restart", "start", "stop"]},
    "lifetime": "15m"
  },
  "release": {
    "components": ["initram", "system"],
    "targets": ["jetson-orin", "x86-64"],
    "min_age": "24h",
    "lifetime": "720h"
  },
  "trust": {
    "allow_changes": false,
    "lifetime": "720h"
  },
  "session": {
    "applications": ["workload-exec", "workload-forward"],
    "principals": ["service_account:3f1c0c55-1d1e-4b3a-9c8e-0a1b2c3d4e5f"],
    "targets": ["*"],
    "lifetime": "1h"
  }
}
```

| Rule | Allows |
|---|---|
| `fleets`, `devices` | items of a listed fleet id or a listed device id; `["*"]` in `fleets` allows every fleet. One of them must be set |
| `max_batch` | at most this many items per run (`sign`) or poll (`watch`); the rest stay pending |
| `config` | absent: no config item is allowed |
| `config.subject_classes` | of `container`, `desired`, `identity`, `network`, `ssh.keys`, `usb.policy` |
| `config.images` | every image of the item (workload, services) must match an entry: `"*"` alone allows any; an entry ending in `/` allows references that start with it; any other entry allows the reference it equals and every tag or digest of that repository (`docker.io/library/nginx` allows `docker.io/library/nginx:1.27` but not `docker.io/library/nginx2`). References are compared as written; no registry or `library/` is added. A WebAssembly module (`module.url` of a container configuration or a bundle's workload) is held to the same entries by its URL. No entry: no image or module is allowed |
| `config.require_digest` | every image must end in `@sha256:<64 hex>`, and every WebAssembly module must carry `sha256` as 64 lower-case hex (the device checks the downloaded module against it) |
| `config.allow_host_access` | privileged services, dangerous capabilities, host devices and pid/ipc host namespaces (`HostAccess` of admrl-core); false refuses them |
| `config.allow_access_grants` | access granted through configuration: SSH keys and support access, remote support, EdgeWire targets and services; false refuses them |
| `config.allow_nfs` | NFS mounts of a container configuration: the export is read from the network when the workload runs, so its content is not part of what is approved; false refuses them |
| `command.operations` | per subject class the operations allowed, lower case (`reboot`, `restart`, `delete`, ...), or `["*"]`; a subject class not listed is refused. `exit` cannot be listed: a device exit is signed by a person with `approve sign`. Absent `command`: no command is allowed |
| `release` | absent: no release item is allowed. Signatures and the log proof are not a policy choice: a release that does not verify is never signed |
| `release.components` | the components allowed (`initram`, `system`) |
| `release.targets` | a statement that names a target must name a listed one (`["*"]`: any); a statement without a target (the agent) needs none. The statement carries no channel, so channels cannot be chosen here |
| `release.min_age` | `watch` signs a release only once it has listed it for this long (Go duration), counted from the first poll of this run that saw it: a restart starts the wait again, so it only gets longer. `approve sign --policy` refuses a release under a `min_age` |
| `trust` | absent: no trust item is allowed. Present: only trust content equal to the last one this machine approved for the device (an approval asked again after it lapsed) |
| `trust.allow_changes` | also changed trust content and a device's first one; the baseline is updated as when a person signs |
| `session` | absent: no session item is allowed. Each list below is required; `["*"]` alone allows any |
| `session.applications` | the grant's application: `workload-forward`, `admin-ssh`, `admin-debug`, `workload-exec`, `workload-dev`, `workload-files` |
| `session.principals` | the grant's principal, `user:<id>` or `service_account:<id>` |
| `session.targets` | every target the grant names must be listed |
| `config.lifetime`, `command.lifetime`, `release.lifetime`, `trust.lifetime`, `session.lifetime` | the statement lifetime (Go duration) |

Every refusal names its rule, for example `refused by policy rule
"command.operations": operation "shutdown" of device.control is not allowed`.

### When a fleet is under customer-held control

A command whose device message is held (`rollback device`, `device exit`,
`board try --board`, `edit`, `apply`, `move`, `override`, and `rollout status`
for devices waiting for approval) is never reported as done. In the same run:

- With a usable key in the keys directory (a signer of the newest key set this
  machine has verified, or a delegate whose delegation covers the item's class
  and fleet now), the CLI first compares the held message with what the
  command asked for (device, operation, parameters). A difference is printed
  next to the request and nothing is signed: exit 1, "the held message is not
  what this command asked for". Then it runs the checks of `approve sign`,
  prints the same outline (for a configuration also the comparison with the
  device's earlier bundle and whether that bundle's approval verifies here) and
  asks the same question. A threshold-1 signer or a delegate signs, verifies
  locally, uploads and waits up to `--approve-wait` (30s) for the item to be
  sent or fail. A higher threshold writes the proposal
  (`./approval-<item>.proposal.json`, or `--approval-out FILE`), prints the next
  signer's command and exits 6.
- Without one it prints `Held for organisation approval`, the item, its key set
  and class and `admrl approve sign ITEM --name NAME`, and exits 5.

A configuration change is rendered by Admiral, so it cannot be compared with
the command: the outline and the earlier-bundle comparison are the check. A
rollout of an update (`initram_update`, `system_update`, ...) holds release
items: the class and, for `initram_update`, the component are compared; the
release itself is checked against Admiral's signatures as `approve sign` does.

**When the device refuses the approval.** A document write (`edit`, `apply`,
`move`, `override`) whose push the device refused is answered by the API with
`X-Admrl-Push: failed` and `X-Admrl-Push-Refused: <reason>`. The CLI reports
the write as stored, says that the device refused the organisation approval and
does not run the change, explains the reason and exits 7. A command answered
with 409 `device_refused_approval` is explained the same way (exit 7). Reasons:

| Reason | Meaning |
|---|---|
| `superseded` | the device already applied a configuration approved after this one; approve the newest item again |
| `replayed` | the device had already used this approval for this exact command; approve the command again to run it once more |
| `expired` | the approval had expired when the device checked it (or the device's clock is ahead) |
| `scope` | the delegation does not cover the device's fleet as the device knows it |
| `approval_required` | the device enforces your key set and the message carried no approval it could use |
| `replay_full` | the device's record of used command approvals is full; new commands are taken as older approvals expire |
| `replay_store` | the device cannot write its record of used command approvals |
| `control_action` | the configuration carries a control action, which a configuration approval never covers |

Other reasons are printed as the device gave them.

| Flag | |
|---|---|
| `--yes` | do not ask when the held message matched the request (a configuration or a release also needs `--yes-config`) |
| `--no-sign` | never sign here; report the item (exit 5) |
| `--keys DIR` | the keys directory (default `ADMRL_CONTROL_KEYS`, then `~/.admrl-control`) |
| `--approval-out FILE` | the proposal file when more signatures are needed |
| `--approve-wait D` | how long to wait for the signed item to be sent |
| `--json` | the answer as JSON: `{"pending_approval": [{"id", "control", "class", "device_id", "state"}], "outcome", "proposals", "command", "reason"}` |

An approval this machine signed and could not upload is uploaded again from
the journal on the next run, never signed twice.

#### Held sessions

Every command that opens a session through Admiral (`exec`, `shell`, `dev`,
`cp`, `edgewire forward`, `edgewire stdio`, and the sessions of programs that
embed the tree through `Env.OpenRescue`) may be answered 202
`pending_approval`: the session waits for the organisation's
approval of its grant. The CLI prints one line to stderr,

```
admrl: held for the organisation's approval: session item ITEM; approve it with 'admrl approve sign ITEM --name NAME'; waiting (Ctrl-C stops)
```

and sends the same request again with `"pending_id": "ITEM"` and the same
client and NATS keys (they live only in this process's memory and are never
written to disk), every 3 seconds for the first minute and every 15 seconds
after that; a 202 means still waiting. A resume the API does not decide (no
answer at all, a 502 or 504, or a 503 without an approval gate code) also
means still waiting: the CLI says once that it got no answer and keeps trying
on the same schedule. The wait ends when the session opens, when the API
answers that the item is closed or refused, after one hour (the longest a
session grant lives) or on Ctrl-C (exit 130). An API without held sessions
answers 200 as before and nothing changes. For `dev` the line comes from the
background session and is shown by `dev start`. `--no-wait` (on each of
these commands; `Env.OpenRescue` takes `RescueOpen.NoWait`) exits at once
with code 8.

Only the waiting process holds the session's client key, so an item it gives
up on (`--no-wait`, Ctrl-C, the one-hour bound, or another definite answer
while waiting, such as a 500) can never open a session. The CLI then withdraws
it itself (`POST /v1/control/sets/NAME/pending/ITEM/withdraw`, at most 3
seconds) and says `session item ITEM withdrawn`; when that does not succeed
it prints `admrl approve withdraw ITEM --name NAME` instead. It does not
withdraw after a 404, 409 or a 503 with an approval gate code: the item is
gone or closed, or nothing was held. Exit codes are the same either way.

| Answer | What the CLI says |
|---|---|
| 404 `pending_not_found` | the API holds no session item of this device for you (another user's or another device's item, or gone): run the command again. A resume by another principal gets this answer even while the item is pending |
| 409 `pending_not_open`, `state` `sent` | its approval was already used to open a session (one approval opens one session) |
| `failed` | the device did not take it (`admrl approve status ITEM`) |
| `expired` | its grant ended before it was approved |
| `withdrawn` | it was withdrawn |
| `superseded` | a newer item replaced it |
| 409 `device_refused_approval` | the device refused the approval; the reason table above applies (exit 7) |
| 503 `pending_queue_full` | the organisation's queue of items waiting for approval is full: nothing was recorded |
| 503 `approval_check_unavailable` | the approval check is unavailable; run the command again shortly |
| no answer, 502, 504, 503 without one of these codes (on a resume) | said once (`the API gave no answer about session item ITEM ...; still waiting, trying again`); the wait goes on |

Each of these ends the command; nothing is sent again.

**LAN.** A fleet that enforces customer-held control has its devices refuse
LAN and rescue LAN sessions, and the API answers 409 `control_enforced` for
their credentials. `admrl rescue lan issue` says so in those words. The
automatic rescue LAN credential that `--lan auto` keeps after an online session
is then not kept: the CLI says once that the device's sessions use the cloud
(held as above), and drops the device's stored credentials so `--lan auto` does
not try them.

**Read-back.** `admrl control verify` prints, for each device whose trust
material waits for approval (`trust_pending` in the API's device list), the
item and `admrl approve sign ITEM --name NAME`; `--json` carries it as
`trust_pending`.

### Sealed secret files

A secret file is sealed on your machine: Admiral stores and delivers it but
cannot read it. Each device opens it with its own seal key (HPKE,
ML-KEM-1024 with P-384, AES-256-GCM; admrl-core `orgcontrol`). A device's seal
key reaches you in its trust content (`device seal key ... sha256 ...` in
`approve show`); approving that trust item on this machine pins the key in
the trust baseline (`~/.admrl-control/journal/<org>/<name>.trust/`).

```sh
admrl secret put app.env --path /admrl/secrets/app.env --configuration web
admrl secret ls --device edge-1
admrl secret sync                 # wrap for devices that joined or re-keyed since
```

**Recipients come only from this machine's trust baselines**, never from an
API list: the API's key fingerprint is compared with the pinned key and a
difference is reported (`key changed`), never followed. `put` names every
device it did not seal for and why: `no pinned key` (approve its trust item
here first), `agent not capable` (an agent that does not take sealed files yet,
or a microcontroller), `fleet not following the key set NAME`, `key changed`.

**Content key.** One random content key per file version; `put` keeps it with
the file's sealed hash in `~/.admrl-control/journal/<org>/<name>.seal/<file
id>.key` (64 bytes, 0600, replaced only after the upload succeeds), so `sync`
can wrap it for new or re-keyed devices without the file. Without it, or with
the key of an older version, `sync` says to run `put` again. A device missing
any wrap gets no secret files at all until it has them (`awaiting_seal` in
`secret ls --device`).

**Requests.** `put`: `GET /v1/<configurations|devices>/<id>/secret-files`
(reuses the path's file id, else a new UUID), `GET
/v1/control/sets/<name>/devices`, for a configuration `GET
/v1/configurations/<id>/document` (which fleets run it), then `POST
.../secret-files` with `{id, path, mode, uid, gid, sealed: {ct_base64, hash,
wraps: [{device_id, key_fp, wrap_base64}]}}`; wraps past 1000 go to `PUT
/v1/control/sets/<name>/seal/wraps`. `sync`: `GET .../seal/missing` (every
page), then `PUT .../seal/wraps` with `{wraps: [{file_id, device_id, key_fp,
hash, wrap_base64}]}` in batches of 1000. The plaintext, the content key and
the wraps are never printed or logged.

An upload in clear to a scope that reaches an enforcing fleet is refused with
409 `control_sealed_required` (exit 3) and a pointer to `admrl secret put`
(and `admrl registry login` for a registry credential).
The other refusals (`seal_hash_mismatch`, `seal_wrap_invalid`,
`seal_device_out_of_scope`, `seal_device_not_found`, `seal_file_not_found`,
`seal_id_conflict`, `seal_key_changed`, `seal_stale`) say what to run next;
the 409s exit 3.

### Sealed registry credentials

A registry credential is a sealed secret file at `/admrl/registry/HOST`
(mode 0600, owner 0:0) holding the JSON of one admrl-core
`container.AuthConfig`. The device's agent pulls that host's images with it,
before any credential of the configuration.

```sh
admrl registry login ghcr.io --username ci-bot --password-stdin --configuration web < token.txt
admrl registry login registry.example.com:5000 --username me --device edge-1   # asks for the password
admrl registry login 123456789012.dkr.ecr.eu-west-1.amazonaws.com --aws-region eu-west-1 --aws-key-id AKIAEXAMPLE --configuration web
admrl registry ls --device edge-1
admrl registry logout ghcr.io --configuration web
```

**One credential form.** `--username U` with the password from
`--password-stdin` or a no-echo prompt (`username`, `password`);
`--token-stdin`, an identity token (`identitytoken`); `--aws-region R
--aws-key-id K` with the secret access key from `--aws-secret-stdin` (an
optional second line is the session token) or two no-echo prompts (`aws`:
`region`, `accessKeyId`, `secretAccessKey`, `sessionToken`), only for hosts
ending in `.amazonaws.com` or `.amazonaws.com.cn`. A secret is never taken
from a flag value or the environment, and never printed; stdin holds at most
16384 bytes, one line per secret (a trailing newline and CR are dropped). The
JSON is at most 16384 bytes.

**HOST** is lower-cased and must be a registry host with an optional `:port`
(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`, at most 255 bytes); a
pasted URL is refused with the host it holds. `index.docker.io` and
`registry-1.docker.io` are stored as `docker.io` (the device reads it for all
three), and the command says so.

**Recipients** are those of `secret put`, and only devices whose agent takes
sealed registry credentials (`seal_registry_capable` in the key set's device
list); the others are named with `agent does not take sealed registry
credentials yet`, and `secret sync` wraps for them once they update.
`secret put FILE --path /admrl/registry/HOST` takes the same rules (a valid
lower-case host, `docker.io` for Docker Hub, mode 0600, owner 0:0, at most
16384 bytes); the agent checks the content when it applies it. `approve show`
prints such a file as `registry credential HOST (sealed HASH)`.

**Requests.** `login` sends those of `secret put` with `path`
`/admrl/registry/HOST`, `mode` `0600`, `uid` 0, `gid` 0; `logout` those of
`secret rm`; `ls` those of `secret ls`.

**Limits.** A device holding any sealed registry credential never pulls
through the registry proxy (Data Saver). Image delta, image SBOM and installer
preload need a credential Admiral can read, so they treat an image behind a
sealed credential as one without a credential. Clear registry credentials of
the dashboard are refused with 409 `control_sealed_required` where they reach
a fleet whose key set enforces; use `admrl registry login` there.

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
