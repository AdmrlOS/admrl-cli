# EdgeWire Go SDK

The root `github.com/AdmrlOS/edgewire` package connects applications to named
services in an Admiral device's workload. Use `Open` for a bidirectional
connection or `Forward` for a local listener. Service destinations are configured
on the device; these examples do not configure host access or mint grants.

## Signing identities

Each session binds three separate hybrid signing identities: the SDK-generated
client, the authenticated peer device and the verified grant issuer. Each has
an Ed25519 key and an ML-DSA-65 key (a device may hold ML-DSA-87 instead); both
signature halves must verify. The SDK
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
service. The SDK embeds one standard-scope public issuer key (see
Release notes for its provenance); `ADMRL_EDGEWIRE_TRUST` can replace it
with an independently authenticated public trust file. Set the environment for your
backend:

```sh
export ADMRL_ORG='<organisation UUID>'
export DEVICE='<device UUID>'
export SERVICE='http'
export ADMRL_EDGEWIRE_TRUST='/path/to/verified-public-trust.json'
# Credentials: run `admrl login` (same API), or for machines set
# ADMRL_SERVICE_ACCOUNT_KEY_FILE to a service-account key (ADMRL_ORG then
# defaults to the key's organisation). Never put secrets in source control.
go run ./examples/http
```

`ADMRL_API` optionally selects a private control plane. The SDK owns token
exchange, identity generation, grant verification and connection lifecycle.
Applications do not manage issuer or device private keys.

Offline LAN access (`spec/lan.md`): no setup. After a client has opened a
LAN-enabled service online once, the SDK holds a LAN credential for it, and `Open`
reaches the device directly over the local network when the control plane is
unreachable. `Options.LAN` selects `auto` (default), `never` or `only`;
`Options.LANAddr` gives an explicit device address. Workloads keep the credential
across restarts with a persistent `ADMRL_LAN_DIR`.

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

## Release notes

**Trust roots.** `trust_roots.json` embeds two public standard-scope root keys
(`spec/trust.md`; kids `b93a33be883fc07c` and `f0e4a8dfc487ede5`, the second a
spare for root rotation) and the legacy standard issuer key `caf357dec4f8ad36`
(retired 2027-11-01T00:00:00Z), file sha256
`6992fea6a87e4077ab76ea37ef03fa0911bf99dee31f1ab799ac9cf67ab9c56a`. Roots only certify issuer keys; issuer keys rotate without an SDK
release. The legacy key is the one the Admiral CLI ships and production
`GET /v1/edgewire/trust` returns; those sources are operated by the same party,
so the match is a consistency check rather than an independent anchor. If you
need one, verify the roots out of band and supply your own trust file.
Rescue keys are never embedded. An embedded file that is corrupt, empty or
contains a non-standard scope makes `Open` fail closed. `ADMRL_EDGEWIRE_TRUST`
(when set, even to an empty value) and `ClientOptions.TrustJSON` replace the
embedded set entirely, and an empty or unreadable override fails closed
instead of falling back. Never supply private signing keys; these are issuer
identity keys, not TLS secrets. The SDK already verifies root-certified issuer
keys (`spec/trust.md`): trust files may carry `role: "root"` entries, and an
`issuer_cert` in session responses is verified against them; no root is embedded
yet, so nothing changes until a release embeds one.

**Status.** No live customer demonstration or live-backend success is claimed
for this release.

**Dependencies.** The module requires Go 1.27 and depends on the AdmrlOS fork of
quic-go, `github.com/AdmrlOS/quic-go` (MIT: upstream quic-go plus documented
patches; its upstream licence is retained). Third-party dependencies are
vendored; build with `-mod=vendor`. BBR attribution is in
`internal/cc/LICENSE.hysteria`; see also `NOTICE` and `THIRD_PARTY_NOTICES.md`.
With pion/ice v4.4.10, server-reflexive and relayed candidates are signalled
with the related address 0.0.0.0 (or ::) port 9 (RFC 8839 section 5.1), so
signalling no longer carries the local addresses behind them; peers built with
earlier versions accept these candidates unchanged.

## API and verification

See [API.md](API.md) for managed connections and reliability, and [spec/](spec/)
for the protocol and public vectors. Implementation packages under `internal/`
are not supported application APIs. Issuer/device integration fixtures and
billing contracts belong to a separate private platform repository, not this SDK.

```sh
go vet ./...
go test -race -count=1 ./...
```

Transport measurements and known limits are summarised in
[transport evaluation](docs/transport-evaluation.md). A local test pass does not
establish production availability, WAN failover targets or billing readiness.
