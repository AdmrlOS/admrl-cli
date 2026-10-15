# admrl

Command-line tool for [Admiral](https://admrl.co). It replaces the standalone
`ssh-proxy` (`nats-demo/ssh/backend`): reach a device's SSH server through
the Admiral mesh with your own portal login, with no shared NATS credentials
on your machine.

Host SSH is restricted to platform admins, in addition to the existing
paired-device shell, account/fleet and support-consent checks. Support membership
alone does not suffice; platform admin does not bypass paired-device permissions.
The unpaired CLI SSH exception is also platform-admin-only. Workload exec is a
separate application with its own `workload_exec` permission.

The portal decides who may open the *transport* to a device. The device's
sshd still authenticates you with its own `authorized_keys`: the public keys
you register under Account > SSH keys in the portal are delivered to every
device you hold the remote shell permission on, and you log in as `root`, not
as your portal user. (Admiral's own support keys are only present while the
organisation has support access enabled.)

```sh
admrl login                      # once a day: approve in the portal
admrl ssh-config >> ~/.ssh/config
ssh root@<device-id>.admrl
```

or without the config block:

```sh
ssh -o ProxyCommand='admrl ssh-proxy %h' root@<device-id>
```

## How it works

1. **Sign in.** `admrl login` starts an OAuth 2.0 device authorization
   (RFC 8628). It prints a link and a code; open the link in the portal while
   signed in, check the code matches, and approve. The CLI receives a token
   valid for 24 hours, stored with mode 0600 in your user config directory
   (`~/Library/Application Support/admrl` on macOS, `~/.config/admrl` on
   Linux, `%AppData%\admrl` on Windows; override with `ADMRL_CONFIG_DIR`).
   The server keeps only its hash.
2. **Per-session credential.** Each `ssh` runs `admrl ssh-proxy`, which makes a
   fresh NATS key pair and exchanges the day token for a session token. The
   backend requires platform-admin authorization plus the existing paired-device
   `shell`, account/fleet and support-consent checks, records an audit event, and returns a
   JWT valid for one hour that only allows this session's subjects on this
   device. The private key never leaves the process.
3. **Transport (EdgeWire).** The backend returns a signed EdgeWire grant. The
   CLI dials the device with QUIC and hybrid post-quantum authentication,
   directly via ICE hole punching when possible, otherwise relayed through
   the mesh; SSH runs end to end with the device's sshd inside the stream.
   `--direct` fails rather than relaying; `--relay` skips the direct attempt.
   A response without a signed grant is an error: there is no other transport.

The grant is renewed while the session runs and ended server-side when it
closes. A session ends if the mesh connection drops (it is not resumed).

## Commands

| Command | |
|---|---|
| `admrl login [--api URL]` | sign in (default API `https://api.admrl.co`) |
| `admrl whoami` | show the signed-in user and expiry |
| `admrl logout` | revoke the token and delete it locally |
| `admrl ssh-proxy [-v] [--relay\|--direct] [--api URL] [--nats URL] [--no-login] <device>` | ProxyCommand; `<device>` is the device ID, optionally with `.admrl`. `--api` must match the API you signed in to; `--nats` overrides the mesh address (debugging). Refuses (exit 2) when stdin is a terminal, pointing at `ssh root@<device>.admrl`: run by hand, the device's sshd would take the next typed line as the client banner and hang up |
| `admrl ssh-config` | print an `~/.ssh/config` block |
| `admrl shell [-v] [--debug] [--relay\|--direct] [--org ID] [--api URL] [--no-login] <device>` | interactive shell in the device's running workload container |
| `admrl exec [-i] [-t] [--debug] [-v] [--relay\|--direct] [--org ID] [--api URL] [--no-login] <device> [-- cmd args...]` | run a command (or a shell) in the workload container |
| `admrl edgewire forward [-v] [--relay\|--direct] [--preset P] [--org ID] [--api URL] [--no-login] <device> <target> <listen>` | EdgeWire: forward a local TCP address (`127.0.0.1:8080`) or unix socket to a device target, one stream per connection |
| `admrl edgewire stdio [flags] <device> <target>` | EdgeWire: pipe stdin/stdout to a device target (ProxyCommand style) |
| `admrl edgewire token [--ttl 1h] [--device ID]... [--target ID]...` | Print an EdgeWire token (`admrl_ew_...`, default 1h, max 24h) for programs other than the CLI. It is shown once and not cached; `forward`/`stdio` exchange and cache their own (next to the login, reused while >5 min remain) |
| `admrl edgewire token revoke <id>` | Revoke an EdgeWire token by the id printed with it |
| `admrl version` | print the version and commit |

### Named workload forwarding and grant upgrades

Customer `edgewire forward` and `edgewire stdio` require a signed v2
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
falls back to v1 customer grants or host forwarding.

SSH, exec and debug pin `admin-ssh`, `workload-exec` and `admin-debug`
respectively, at dial and renewal. During the staged upgrade only these
existing rescue handlers explicitly accept matching signed v1 rescue grants;
there is no global v1 switch. The command selects the application, never an
unsigned response mode. Renewals cannot change version or application; obtain
a new session to move from v1 to v2.

### Shell and exec in the workload container

```sh
admrl shell edge-1                       # interactive shell, detected on the device
admrl exec edge-1 -- ls -l /data         # one command: stdout, stderr and exit code pass through
admrl exec edge-1 -it -- sh              # pick the shell yourself
tar c . | admrl exec edge-1 -i -- tar x -C /data
admrl shell edge-1 --debug               # images without a shell
```

`<device>` is a device name or UUID (names are looked up in the current
organisation: `--org`, `ADMRL_ORG` or `admrl use-org`; a UUID needs no
organisation). The session runs inside the workload container like
`kubectl exec` / `crun exec`, over the same EdgeWire transport as `ssh-proxy`
(direct when possible, otherwise relayed through the mesh). Routine transport notices are shown only
with `-v` so a command's stderr stays its own.

- Permission: `workload_exec` on the device (anyone with `shell` has it).
  The fleet's SSH-disabled switch also blocks exec.
- `-t` allocates a terminal and defaults on when stdin and stdout are terminals
  and no command is given. `-i` forwards stdin (always on with `-t` and `shell`).
  Without `-i` the command sees an immediate end of input.
- With a terminal the local tty is put in raw mode (restored on every exit,
  including signals and panics), window resizes are forwarded, and Ctrl-C
  reaches the remote process. Without one, SIGINT, SIGTERM and SIGHUP are
  forwarded to the remote process; a second signal abandons the session.
- `--debug` runs a **host** busybox shell entered into the container's
  namespaces, for images that have no shell. It is privileged host-level access
  and requires platform admin plus the existing paired-device `shell`, account,
  fleet and support-consent checks, not just `workload_exec` or support membership.
- Exit codes: the command's own code; `128+N` if it was killed by signal N;
  `127` when the container has no shell (`no_shell`); `125` for any other
  failure of the session itself (no workload, workload restarting, busy,
  disabled, transport error); `1` for sign-in or API errors; `2` for usage.
- On Windows there is no live window resize (the size at start is used).

### Inline sign-in

If you are signed out, the login has expired, was revoked, or is for a
different API than the one requested, commands that need it start the portal
sign-in themselves and then carry on: no need to run `admrl login` first. This
also applies to `ssh-proxy`, so `ssh root@<device-id>.admrl` just works.

- The prompt (link and code) goes to **stderr** and the browser is opened on a
  best-effort basis. `ssh-proxy` never writes prompts to stdout or reads stdin,
  which carry the SSH stream.
- It only happens when a terminal is available (`/dev/tty` is openable). In CI
  or scripts you get the old error (`not signed in: run admrl login`).
- Disable with `--no-login` or `ADMRL_NO_AUTO_LOGIN=1`.
- A `401` from the API (revoked elsewhere) triggers one re-login and one retry;
  a second `401` is reported.
- Signing in to a different API than the saved one replaces the saved login
  (one login is stored at a time).
- Several processes started together (scp, an IDE's remote session) share one
  sign-in through a lock file next to the credentials file; the others wait
  and reuse the result (Unix only).
- OpenSSH's `ConnectTimeout` may expire while you approve the sign-in; sign in
  once with `admrl login` first, or approve quickly and retry.

Environment: `ADMRL_API`, `ADMRL_CONFIG_DIR`, `ADMRL_DEBUG=1` (same as `-v`),
`ADMRL_EDGEWIRE_TRUST` (development: a JSON file `[{kid, scope, ed25519, mldsa65}]`
of padded base64url issuer public keys that replaces the ones embedded in the
binary for development/private installations). Production issuer public roots
are embedded; normal users do not need an override file. An empty or invalid
override fails closed rather than falling back to the embedded roots. Grant
issuer trust is separate from SSH `known_hosts` and sshd authentication.

From the old proxy: `-device X` is now the argument, `-debug` is `-v`,
`-no-fallback` is `--direct`, `-nats` is `--nats`. `-creds` is gone.

## Development

```sh
make test      # go test -race ./...
make build     # ./bin/admrl
```

The tests in `cmd/admrl` run a loopback EdgeWire device (the library's server)
behind a fake API that mints grants, and `internal/edgewire` tests the client
against the same. The full path, with authorisation, operator-mode NATS and
OpenSSH, is tested from the backend repo: `test/sshcli`
(`ADMRL_CLI_BIN=… go test -tags=integration`).
