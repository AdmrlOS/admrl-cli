# admrl

Command-line tool for [Admiral](https://admrl.co). It replaces the standalone
`ssh-proxy` (`nats-demo/ssh/backend`): reach a device's SSH server through
the Admiral mesh with your own portal login, with no shared NATS credentials
on your machine.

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
   backend checks that you have the `shell` relation on the device (device or
   fleet admin, or an explicit grant), records an audit event, and returns a
   JWT valid for one hour that only allows this session's subjects on this
   device. The private key never leaves the process.
3. **Transport.** As before: a direct path via ICE hole punching with KCP and
   FEC on top, falling back to relaying through NATS. The stream is then
   upgraded to a hybrid ML-KEM-768 + X25519 tunnel when the device offers it,
   and SSH runs end to end with the device's sshd inside that.

A relayed session ends when its one-hour token expires, or as soon as the mesh
connection drops (it is not resumed, because bytes in flight would be lost);
reconnect to get a new one. Direct sessions are unaffected by the token
expiring. If the device offers the post-quantum layer and the handshake fails,
the session is ended rather than continued without it.

## Commands

| Command | |
|---|---|
| `admrl login [--api URL]` | sign in (default API `https://api.admrl.co`) |
| `admrl whoami` | show the signed-in user and expiry |
| `admrl logout` | revoke the token and delete it locally |
| `admrl ssh-proxy [-v] [--relay\|--direct] [--api URL] [--nats URL] [--no-login] <device>` | ProxyCommand; `<device>` is the device ID, optionally with `.admrl`. `--api` must match the API you signed in to; `--nats` overrides the mesh address (debugging) |
| `admrl ssh-config` | print an `~/.ssh/config` block |
| `admrl shell [-v] [--debug] [--relay\|--direct] [--org ID] [--api URL] [--no-login] <device>` | interactive shell in the device's running workload container |
| `admrl exec [-i] [-t] [--debug] [-v] [--relay\|--direct] [--org ID] [--api URL] [--no-login] <device> [-- cmd args...]` | run a command (or a shell) in the workload container |
| `admrl version` | print the version and commit |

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
`kubectl exec` / `crun exec`, over the same transport as `ssh-proxy` (direct
ICE/KCP path when possible, otherwise relayed through the mesh, inside the
hybrid ML-KEM-768 + X25519 tunnel). Routine transport notices are shown only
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
  namespaces, for images that have no shell. It is host-level access and needs
  the `shell` permission, not just `workload_exec`.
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

Environment: `ADMRL_API`, `ADMRL_CONFIG_DIR`, `ADMRL_DEBUG=1` (same as `-v`).

From the old proxy: `-device X` is now the argument, `-debug` is `-v`,
`-no-fallback` is `--direct`, `-nats` is `--nats`. `-creds` is gone.

## Sparse device overrides

`admrl override device <id|name>` sends a sparse device-document merge patch: only
supplied fields change, including options individually. Unmentioned fields inherit.

```sh
admrl override device edge-1 --set env.LOG_LEVEL=debug
admrl override device edge-1 --set options.exposeDBus=true
admrl override device edge-1 --reset environment.LOG_LEVEL
admrl override device edge-1 --reset options.exposeDBus --reset image
```

`--reset` is repeatable and returns a field to its configuration value, rather than
emptying it. Use `--set env.LOG_LEVEL=` for a blank value. `--unset` remains a
compatibility alias for `--reset`. `--expires 2h` sets an expiry; `--clear` removes
the entire override and its expiry.

## Development

```sh
make test      # go test -race ./...
make build     # ./bin/admrl
```

`internal/pqcstream/pqc_stream.go` is a verbatim copy of the device's
(`admiral-init/internal/pkg/pqcstream`); a test fails if they differ when the
device checkout is next to this one (`../admiral-init`, or at
`$ADMRL_INIT_DIR`). Without that checkout the drift test is skipped, which is
the case in CI: run it locally with the sibling checkout before changing
either copy. The client half lives in `client.go`.

The tests in `internal/sshproxy` run the device side of the protocol (ICE
answer, KCP dial, relay, PQC server) against an in-process NATS server. The
full path, with authorisation, operator-mode NATS and OpenSSH, is tested from
the backend repo: `test/sshcli` (`ADMRL_CLI_BIN=… go test -tags=integration`).
