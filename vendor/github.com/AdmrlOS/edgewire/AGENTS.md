# edgewire - agent guide

EdgeWire Go SDK, module `github.com/AdmrlOS/edgewire`. It connects an application to a named service in an Admiral device's workload: `Open` returns a `*Conn` (a `net.Conn`), and `Forward` serves a local TCP or `udp://` listener. The repo also holds the normative, language-neutral protocol specification (`spec/`, CC-BY-4.0) with test vectors, the `cmd/ewproxy` forwarder and the examples under `examples/`.

## Where this sits

| Neighbour | Direction | Contract | Boundary in this repo |
|---|---|---|---|
| Applications | call in | Go API of the root package only: `Open`, `NewClient(ClientOptions).Open`, `Forward`, `Conn` (`Identity`, `Path`, `Stats`, `CloseWrite`, `MaxMessageSize`), `Reliable`/`Deadline`/`Lossy`, `Error.Kind` + sentinels, `IsRetryable` | `api.go`, `edgewire.go`, `conn.go`, `forward.go`, `forward_udp.go`, `errors.go`, `identity.go`, `liveness.go`; documented in `API.md`, specified in `spec/client-api.md` |
| Admiral control plane | SDK calls out (HTTPS, JSON envelope) | `POST /v1/oauth/token` (service-account key), `POST /v1/edgewire/token`, `DELETE /v1/edgewire/token/{id}`, `POST /v1/edgewire/sessions`, `POST .../sessions/{sid}/renew`, `POST .../sessions/{sid}/upgrade`, `DELETE .../sessions/{sid}`, `POST /v1/edgewire/lan/credentials`. Default API `https://api.admrl.co`. Redirects are refused | `credentials.go`, `token.go`, `pool.go`, `lan.go`; `spec/control-plane.md` |
| Signalling (NATS) | both | subjects `cmd.<dev>.ew.<sid>.c2s` (publish) and `edge.<dev>.ew.<sid>.s2c` (subscribe), CBOR frames, user JWT read through a callback and rotated on renew/upgrade | `internal/signal`, `internal/path/ice_gen.go`; `spec/control-plane.md` section 7, `spec/paths.md` |
| Device agent (`github.com/AdmrlOS/admiral-init`) | SDK dials the device | QUIC with ALPN `edgewire` over ICE (direct, TURN/UDP, TURNS/TCP); signed grant schema `v=3` (`v=5` when a client or device key is ML-DSA-87, `spec/grant.md` 1.3), signing domain `edgewire-grant`; channel-bound hybrid Auth (`edgewire-auth`); reliability classes, FEC, congestion control | `internal/client`, `internal/session`, `internal/path`, `internal/grant`, `internal/identity`, `internal/cc`, `internal/forward`; `spec/wire.md`, `grant.md`, `paths.md`, `reliability.md`, `transport.md`. `internal/server` is the device side used by tests |
| Device on the local network | SDK dials the device | ALPN `edgewire-lan`, device certificate + LAN credential, LAN Auth (`edgewire-lan-auth`), keyed mDNS name (`edgewire-lan-name-v1`, pion/mdns) | `lan.go`, `internal/lancred`, `internal/lanauth`, `internal/lanpolicy`, `internal/discovery`, `internal/session/lan.go`; `spec/lan.md` |
| Trust roots | embedded, overridable | JSON array of `{kid, scope, role, ed25519, mldsa65, not_after}` public keys; `role` `root` or `issuer`; `issuer_cert` verified before the grant | `trust_roots.json` (`//go:embed` in `trust.go`), `trust.go`, `internal/trustchain`, `internal/grant/trust.go`; `spec/trust.md`; file sha256 pinned in `embedded_trust_test.go` |
| `admrl` CLI login (`github.com/AdmrlOS/admrl-cli`) | SDK reads, never writes | `credentials.json` in `$ADMRL_CONFIG_DIR` or `<user config dir>/admrl`, used only when its API matches | `credentials.go` (`cliStorePath`, `cliLogin`) |
| Workload credential | SDK reads | `ADMRL_CREDENTIALS_FILE`, else `/admrl/secrets/edgewire/credentials.json` (service-account key JSON) | `credentials.go` |
| LAN credential store | SDK reads and writes | `holder.key` (0600, refused if group/world readable or a symlink) and per-credential JSON in `ClientOptions.LANDir`, `ADMRL_LAN_DIR`, `$ADMRL_CONFIG_DIR/lan` or `<user config dir>/admrl/lan` | `lan.go`; `spec/lan.md` |
| Independent implementations | read | machine-readable vectors, `{"version": "3.0", "cases": [...]}`, conformance levels C0-C2 / D0-D1 / I0 | `spec/vectors/*.json`, `spec/vectors/CASES.md`, `spec/*_vectors_test.go` |

Credential resolution order without `Options.Credential`: `ADMRL_TOKEN`; `ADMRL_SERVICE_ACCOUNT_KEY` or `ADMRL_SERVICE_ACCOUNT_KEY_FILE`; the mounted workload key; the `admrl` login (`API.md`).

## Layout

| Path | Contents |
|---|---|
| `*.go` (root) | the only supported application API |
| `API.md`, `README.md` | public surface, credential and trust behaviour, release notes |
| `spec/` | normative specification (`README.md` lists the documents), `vectors/`, vector tests, `LICENSE` (CC-BY-4.0) |
| `internal/` | implementation packages; not application APIs (`internal/layering` enforces import rules) |
| `internal/testkit` | in-memory signalling, loss and network-change fixtures for tests |
| `cmd/ewproxy` | `Forward` to a configured service |
| `examples/{http,embed,forward,udptelemetry}` | real-backend clients using root `Open`/`Forward` only |
| `test/netns` | Linux network-namespace NAT tests (root, `ip`, `iptables`) |
| `docs/` | design notes and the transport evaluation summary |
| `vendor/` | checked-in dependencies, including the patched quic-go fork named in `go.mod` |
| `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, `internal/cc/LICENSE.hysteria` | Apache-2.0 for the SDK; third-party attributions |

Environment the SDK reads (`API.md`, `credentials.go`, `lan.go`, `edgewire.go`):

| Variable | Effect |
|---|---|
| `ADMRL_TOKEN` | bearer or service-account key JSON |
| `ADMRL_SERVICE_ACCOUNT_KEY`, `ADMRL_SERVICE_ACCOUNT_KEY_FILE` | service-account key (OAuth client-credentials grant) |
| `ADMRL_CREDENTIALS_FILE` | mounted workload key path |
| `ADMRL_ORG`, `ADMRL_API` | organisation and API fallbacks |
| `ADMRL_CONFIG_DIR` | where the `admrl` login and the default LAN store live |
| `ADMRL_LAN_DIR` | LAN credential store |
| `ADMRL_EDGEWIRE_TRUST` | trust file path; presence replaces the embedded set, empty fails closed |

## Build, test, verify

CI (`.github/workflows/ci.yml`) runs with `GOFLAGS=-mod=vendor` and `GOWORK=off`:

```sh
go build ./...
go vet ./...
go test -race ./...
```

Other commands that exist in the tree:

```sh
go test -race -count=1 ./...          # README form; disables the test cache
go test ./internal/layering           # import boundaries of the root SDK and internal packages
go test ./spec                        # vectors; `-update` rewrites spec/vectors/trust.json only
sudo go test -v -count=1 ./test/netns # Linux only; see test/netns/README.md for the container variant
go run ./examples/http                # needs a real backend, device, service and credential
```

`vendor/` is checked in; build with `-mod=vendor`. A dependency change commits `go.mod`, `go.sum` and `vendor/` together.

## Rules for changes here

- The root package is the only supported API. `internal/` packages are not application APIs. Public changes are additive (`API.md`).
- `spec/` is normative and the Go code is the reference implementation, not the specification. A wire, grant, trust, LAN or control-plane change updates the spec document and its vectors in the same change; values shared between vector files stay byte-identical (`spec/vectors/CASES.md`).
- Verification fails closed: both the Ed25519 and the ML-DSA-65 signature must verify (ML-DSA-87 `sig_pq` for an ML-DSA-87 identity key), grant `v` other than 3 and 5 is rejected, and an empty, unreadable or rejected trust override never falls back to the embedded set.
- `trust_roots.json` holds public, standard-scope keys only. Changing it means updating the pinned sha256 in `embedded_trust_test.go` and the trust paragraph of the README release notes.
- Keep the root SDK and the customer grant and signal schemas within the public specification: `internal/layering` fails on out-of-scope imports or fields. `internal/trustchain`, `lancred`, `lanauth`, `lanpolicy` and `discovery` may import only the module packages that test allows.
- The SDK owns token exchange, client identity keys, grant verification, signalling, renewal and pooling. Applications supply credentials and organisation, device and service identifiers, never issuer or device private keys. Examples must not mint grants or start an issuer.
- Errors and logs never carry server-provided credential-bearing detail. `Stats` counters are diagnostics.
- Linux-only tests carry a `linux` build tag (`test/netns`).
- Customer-facing APIs stay small: one call that returns a connection, with the plumbing inside the library.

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
