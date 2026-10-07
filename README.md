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
| `admrl ssh-proxy [-v] [--relay\|--direct] [--api URL] [--nats URL] <device>` | ProxyCommand; `<device>` is the device ID, optionally with `.admrl`. `--api` must match the API you signed in to; `--nats` overrides the mesh address (debugging) |
| `admrl ssh-config` | print an `~/.ssh/config` block |
| `admrl version` | print the version and commit |

Environment: `ADMRL_API`, `ADMRL_CONFIG_DIR`, `ADMRL_DEBUG=1` (same as `-v`).

From the old proxy: `-device X` is now the argument, `-debug` is `-v`,
`-no-fallback` is `--direct`, `-nats` is `--nats`. `-creds` is gone.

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
