# EdgeWire Go SDK

The root `github.com/AdmrlOS/edgewire` package connects applications to named
services in an Admiral device's workload. Use `Open` for a bidirectional
connection or `Forward` for a local listener. Service destinations are configured
on the device; these examples do not configure host access or mint grants.

## Signing identities

Each session binds three separate hybrid signing identities: the SDK-generated
client, the authenticated peer device and the verified grant issuer. Each has
an Ed25519 key and an ML-DSA-65 key; both signature halves must verify. The SDK
owns client identity and signalling keys. Applications supply credentials and
resource identifiers, not issuer or device private keys.

Examples and `cmd/ewproxy` print the algorithms and SHA-256 public-key
fingerprints to stderr after authentication. `--show-public-keys` additionally
prints full public signing keys. This does not expose private keys, credentials,
TLS traffic secrets or exporter material. See `Conn.Identity()` in
[API.md](API.md) for binding and snapshot semantics.

## Real-backend examples

Before running an example, provision a named service in the device workload,
confirm that your organisation and credential are entitled to that device and
service. The candidate embeds one standard-scope issuer public root (see
Unreleased blockers for its provenance limits); `ADMRL_EDGEWIRE_TRUST` can replace it
with an independently authenticated public trust file. Set the environment for your
backend:

```sh
export ADMRL_ORG='<organisation UUID>'
export DEVICE='<device UUID>'
export SERVICE='http'
export ADMRL_EDGEWIRE_TRUST='/path/to/verified-public-trust.json'
# Set ADMRL_TOKEN securely in your environment; do not put it in source control.
go run ./examples/http
```

`ADMRL_API` optionally selects a private control plane. The SDK owns token
exchange, identity generation, grant verification and connection lifecycle.
Applications do not manage issuer or device private keys.

- `examples/http`: HTTP GET through `Open` to the configured HTTP service.
- `examples/embed`: stdin/stdout stream through `Open` to a stream service.
- `examples/udptelemetry`: periodic messages through `Open` with Lossy reliability;
  configure a UDP telemetry service first.
- `examples/forward` and `cmd/ewproxy`: `Forward` to the configured service.
  `LISTEN` defaults to `127.0.0.1:18080`; a `udp://127.0.0.1:19000` listener
  forwards local UDP messages.

These clients require a compatible backend and device. They do not start an
issuer, bypass authentication or fall back to a local demonstration. Forwarding
clients authenticate before opening the local listener; the listener then reuses
the established SDK pool.

## Unreleased blockers

`trust_roots.json` now embeds one PUBLIC standard-scope issuer root (kid
`caf357dec4f8ad36`, ML-DSA-65 + Ed25519 public keys, file sha256
`1fbb63509e488a45654e05ddb026938c610459e52f990543a63b49e8c143c0b1`). This is a
release-candidate copy: the root equals the owner-committed CLI trust anchor
(admrl-cli c02a611) and matched an authenticated production
`GET /v1/edgewire/trust` response; the endpoint match is not an independent
anchor, and the issuer-secret derivation of this kid has not been verified. No
live customer demonstration or live-backend success is claimed. Rescue roots are
never embedded; an embedded file that is corrupt, empty or contains a non-standard
scope makes Open fail closed. `ADMRL_EDGEWIRE_TRUST` (when set, even to an empty
value) and `ClientOptions.TrustJSON` replace the embedded roots entirely and an
empty or unreadable override fails closed instead of falling back. Never supply
private signing keys. These keys are issuer identity keys, not TLS secrets.

The module still depends on the private `github.com/AdmrlOS/quic-go` fork. It
requires Go 1.27 and authorised dependency access (`GOPRIVATE=github.com/AdmrlOS`).
The SDK is not yet an anonymously buildable public release. The fork retains its
upstream MIT licence; BBR attribution is in `internal/cc/LICENSE.hysteria`.

## API and verification

See [API.md](API.md) for managed connections and reliability, and [spec/](spec/)
for the protocol and public vectors. Implementation packages under `internal/`
are not supported application APIs. Issuer/device integration fixtures and
billing contracts belong to a separate private platform repository, not this SDK.

```sh
go vet ./...
go test -race -count=1 ./...
```

Transport measurements and outstanding performance gates are recorded in
[transport evaluation](docs/transport-evaluation.md). A local test pass does not
establish production availability, WAN failover targets or billing readiness.
