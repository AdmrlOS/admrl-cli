# EdgeWire Go API (module `github.com/AdmrlOS/edgewire`)

## Verified session signing identities

`conn.Identity()` returns a copied `IdentityInfo` snapshot: `SID`, `IssuerKID`,
`Verified`, and `Client`, `Device`, `Issuer` hybrid public identities. Each has
`Ed25519`, `PQ` (the post-quantum key with its `Algorithm`, `ML-DSA-65` or
`ML-DSA-87`) and `MLDSA65` (`Algorithm`, `Bytes`, `SHA256`; set only for an
ML-DSA-65 identity) plus hybrid `SHA256`.
Fingerprints are lowercase hexadecimal SHA-256; hybrid input is fixed-size
Ed25519 bytes followed by ML-DSA-65 bytes for an ML-DSA-65 identity, and the
identity fingerprint of `spec/grant.md` section 1.3 for any other algorithm.
Returned byte slices are caller-owned.

A device with an ML-DSA-87 identity key is reached with grant version 5
(`spec/grant.md` 1.3); the SDK advertises the grant versions it verifies in the
session request (`versions`). A control plane that needs a newer SDK for a device
answers `client_upgrade_required` (`ErrClientUpgradeRequired`, not retryable).

Verification requires the actual trusted issuer's two grant signatures and the
peer's successful channel-bound hybrid Auth, not unsigned backend metadata.
The issuer key is captured from the successful TrustStore verification result,
not reconstructed by looking up a KID later. The snapshot describes the initial
handshake binding: renewal/upgrade and path recovery retain it; a new session
handshake returns its new SID/keys. Lost/closed sessions and pending replacements
return `Verified=false` without stale public-key claims. Calling Identity does not
initiate recovery. It is safe alongside Read, Write, renewal and recovery.

These are **signing identities**, not ephemeral TLS certificate keys, KEM keys,
or signalling nkeys. No private keys, JWTs, seeds, exporters or traffic secrets
are included. Example diagnostics go to stderr, default to algorithms and
fingerprints, and require `--show-public-keys` for full padded-base64url public
key bytes (including the 1952-byte ML-DSA-65 key).


## Customer SDK (root package)

`Open(ctx, Options)` and `NewClient(ClientOptions).Open` return a `*Conn`
implementing `net.Conn`. `Reliable` (zero value) maps TCP services to bytes and
UDP services to whole messages; `Deadline(d, opts...)` and
`Lossy(loss, latency, opts...)` require UDP. `WithDeadlineTransport` selects
stream/datagram/auto; `WithOverhead` sets the Lossy parity budget.
`WithFECCoder("rlc")` opts into sliding-window RFC8681-coefficient coding;
empty or `"cauchy"` retains the systematic Cauchy default. The peer must echo
the requested coder; unsupported values fail RELIABILITY_UNSUPPORTED.
Cauchy partial-close repairs use kind=2 and an actual-source count; peers
must implement the updated fec2 family. Public changes are additive.
`Read` consumes
one message, returning `ErrShortBuffer` if truncated. `CloseWrite` is TCP-only.
`MaxMessageSize`, `Path`, and `Stats` expose diagnostics. `Path` reports the
pair in use now: under the default auto path policy a relayed session moves to
a direct pair, preferring a LAN host pair, as soon as one answers, without
interrupting streams (spec/paths.md section 3.1), so successive calls can
return different kinds. `Stats.AppTx/AppRx`
are connection-local bytes returned by successful/partial application I/O and
survive replacement sessions. Other transport/FEC counters remain session-level;
they are not yet isolated per connection and must not be used for billing.

Options include device/org/service, priority, path policy, Fast/Economy liveness,
congestion controller, local rate/FEC/window overrides, credentials, API URL,
logger, and pool idle duration. Without `Credential` the SDK resolves, in order:
`ADMRL_TOKEN`; `ADMRL_SERVICE_ACCOUNT_KEY` or `ADMRL_SERVICE_ACCOUNT_KEY_FILE`;
the mounted workload key (`ADMRL_CREDENTIALS_FILE`, else
`/admrl/secrets/edgewire/credentials.json`, a configuration secret file); then the admrl CLI login (read-only, only for the
same API, reusing its cached EdgeWire token). `Credential` and `ADMRL_TOKEN` take
a bearer (`admrl_ew_`, `admrl_cli_`, JWT) or a service-account key JSON
document; the SDK runs the OAuth client-credentials grant and refreshes the JWT
itself. `OrgID` falls back to `ADMRL_ORG`, the key's `organisation_id`, then the
CLI login's org; `APIURL` to `ADMRL_API`, the key's `api`, the CLI login's api,
then `https://api.admrl.co`. Personal API tokens are not supported. Nothing
found fails `ErrNotAuthenticated` listing the sources tried. Exchanged tokens
live 15 minutes and `Client.Close` revokes those it minted (2 s bound). See
spec/client-api.md section 2.1. `PoolIdle: 0` selects the default
30-second retention; a negative duration closes immediately. This changes the
previous zero-value behavior (immediate close), without changing field types.
`CustomLiveness` requests explicit signed millisecond bounds
instead of Fast/Economy; zero preserves the named profile. Custom bounds are
validated before HTTP and included in the pool identity. The issuer may clamp
requests by policy; only verified signed bounds govern the transport.

The SDK owns token exchange/cache (device-scoped), principal/org/device/liveness
pooling, ephemeral keys, verified grants, NATS signalling/reconnect with rotating
JWT callback, serialized grant upgrade and renewal from the last device-accepted
grant, and best-effort session end. Different transport overrides for an existing
pool key fail explicitly. Open's context does not own an established connection.
Deadline/Lossy conns attempt replacement for up to 30 seconds after session loss;
Reliable conns return the specific typed terminal failure (`Error.Code` and
`Reason` retain the session close), falling back to `ErrSessionLost` for normal
or unspecified session loss. `Client.Close` ends the pool.

**LAN (`spec/lan.md`):** `Options.LAN` is `LANAuto` (zero value, `"auto"`),
`LANNever` or `LANOnly`. `auto` is inert unless the LAN store holds an unexpired
LAN credential (for the holder key in the store) and a device certificate covering
the device and service: then, and only when the control plane is unreachable (no
response within 5 s, a transport error, a non-envelope 502/503/504, or
`device_unreachable`), `Open` dials the device directly over UDP (ALPN
`edgewire-lan`) and a 30 s per-API cloud-down marker sends the next Opens straight
to LAN. Every other control-plane failure (401, 403, 404, enveloped 5xx) is returned
unchanged, never retried on LAN. `LANOnly` makes no control-plane call and needs no
cloud credential (org from `OrgID`/`ADMRL_ORG`). The device is found by a keyed mDNS
name derived from its certificate; `Options.LANAddr` (`host[:port]`) is tried next,
then the last address that worked. LAN sessions are pooled apart from cloud ones and
are never migrated; they end at credential expiry (no renewal). A LAN failure after a
cloud failure keeps the cloud error kind with the LAN reason appended.
`ClientOptions.LANDir` selects the store (else `ADMRL_LAN_DIR`, else
`$ADMRL_CONFIG_DIR/lan`, else `<user config dir>/admrl/lan`): `holder.key` (0600,
refused if group/world readable or a symlink) and per-credential JSON files written
atomically. Credentials are automatic: when a cloud Open's response says
`lan_available` (the organisation has LAN, the device has a certificate and the
service is LAN-enabled), the client keeps a credential for that (organisation,
device, service) with the same login or service-account key, at most hourly, in the
background and never affecting the Open. Credentials are per organisation and only
work there. Workloads need a writable, persistent `ADMRL_LAN_DIR` volume so the
credential survives restarts.

`Error.Kind` is a stable identifier from `spec/client-api.md`; `errors.Is` works
with exported sentinels and `IsRetryable` classifies errors. Errors/logs do not include server-provided credential-bearing detail.

`Forward(ctx, listen, opts)` supports TCP local listeners (the default), and
`udp://host:port` for local UDP. TCP loopback binds both IPv4 and IPv6 and fails
if either port is occupied. UDP creates a separate message connection per local
peer, drops a full bounded peer inbox like UDP, and expires peers after 60 seconds
without local input. Use a UDP service; TCP streams cannot carry this adapter.
`examples/forward` is the small customer app.

**Trust:** the SDK verifies grants against a trust chain (`spec/trust.md`). A trust
file is a JSON array of entries with `role` `root` or `issuer` (absent = `issuer`).
Root entries (at most 2 per scope) verify issuer certificates and revocation lists
only, never grants; issuer keys are then learned from the `issuer_cert` that
session open, renew and upgrade responses carry beside `signed_grant`, verified
before the grant (a grant whose `exp` exceeds its certificate `exp` fails with
`auth_failed`). Legacy issuer entries are trusted directly, as before, until
their optional `not_after`. A root entry may also carry `keys` (`[{alg, key}]`,
`ML-DSA-87` or `SLH-DSA-SHA2-192s`): that root's certificates and revocation lists
must then be version 2 objects signed under every key it holds (`spec/trust.md`
section 2.1); SDKs released before this change reject a trust file with `keys`
as a whole. `trust_roots.json` embeds the two production standard roots (kids
`b93a33be883fc07c`, `f0e4a8dfc487ede5`) and the legacy standard issuer entry
(kid `caf357dec4f8ad36`, `not_after` 2027-11-01T00:00:00Z). Until the issuer
signs with root-certified keys, grants keep verifying through the legacy entry;
an `issuer_cert` from these roots is also accepted. The SDK refuses an embedded
set with roots but an unbounded legacy entry, and never embeds rescue entries. A private installation sets
`ADMRL_EDGEWIRE_TRUST` (presence selects it; empty, unreadable or rejected fails
closed) to its trust JSON path. `ClientOptions.TrustJSON` is an explicit
public-key injection hook in the same format; an empty value never falls back to
the embedded set, and either override replaces the embedded set entirely. Only
`standard` scope roots and entries are used; rescue entries are rejected in the
embedded file and ignored in overrides. Never embed private keys or use runtime
HTTP trust discovery as the sole root. `HTTPClient` and `IncludeLoopback` support
local testing. `ClientOptions.NetChange` optionally supplies OS network-change
notifications instead of interface polling; the SDK reconnects signalling and
restarts ICE. HTTP redirects are refused to protect tokens.

## Scope and examples

Only the root package is the customer SDK. Implementation packages under
`internal/` are not application APIs. Backend issuance, device serving and billing
contracts are maintained in the private platform repository. Device aggregation,
report scheduling, signing invocation and spooling belong to the device agent.
SDK statistics are diagnostics, not invoice inputs.

`go run ./examples/http` uses the real configured backend and workload HTTP
service. `examples/embed` copies a stream, `examples/udptelemetry` sends messages,
and `examples/forward` plus `cmd/ewproxy` expose a local listener. All use root
`Open` or `Forward`, organisation/device/service IDs and a backend credential;
none generates issuer/device identities or self-issues grants. See [README](README.md).

The embedded standard root has no independent issuer-secret anchoring (see the
README release notes). No live customer demonstration or live-backend success is
claimed. Transport measurements and known limits: [evaluation](docs/transport-evaluation.md).
