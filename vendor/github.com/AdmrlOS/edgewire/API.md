# EdgeWire Go API (module `github.com/AdmrlOS/edgewire`)

## Verified session signing identities

`conn.Identity()` returns a copied `IdentityInfo` snapshot: `SID`, `IssuerKID`,
`Verified`, and `Client`, `Device`, `Issuer` hybrid public identities. Each has
`Ed25519` and `MLDSA65` (`Algorithm`, `Bytes`, `SHA256`) plus hybrid `SHA256`.
Fingerprints are lowercase hexadecimal SHA-256; hybrid input is fixed-size
Ed25519 bytes followed by ML-DSA-65 bytes. Returned byte slices are caller-owned.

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
`MaxMessageSize`, `Path`, and `Stats` expose diagnostics. `Stats.AppTx/AppRx`
are connection-local bytes returned by successful/partial application I/O and
survive replacement sessions. Other transport/FEC counters remain session-level;
they are not yet isolated per connection and must not be used for billing.

Options include device/org/service, priority, path policy, Fast/Economy liveness,
congestion controller, local rate/FEC/window overrides, credentials, API URL,
logger, and pool idle duration. Credentials default to `ADMRL_TOKEN`; API URL to
`ADMRL_API` or `https://api.admrl.co`. `PoolIdle: 0` selects the default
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

`Error.Kind` is a stable identifier from `spec/client-api.md`; `errors.Is` works
with exported sentinels and `IsRetryable` classifies errors. Errors/logs do not include server-provided credential-bearing detail.

`Forward(ctx, listen, opts)` supports TCP local listeners (the default), and
`udp://host:port` for local UDP. TCP loopback binds both IPv4 and IPv6 and fails
if either port is occupied. UDP creates a separate message connection per local
peer, drops a full bounded peer inbox like UDP, and expires peers after 60 seconds
without local input. Use a UDP service; TCP streams cannot carry this adapter.
`examples/forward` is the small customer app.

**Trust:** `trust_roots.json` embeds the approved PUBLIC standard-scope issuer root
(kid `caf357dec4f8ad36`; candidate provenance in README, not independently anchored).
A consumer/release build may replace it with overlapping PUBLIC entries (rotation), or
a private installation sets `ADMRL_EDGEWIRE_TRUST` (presence selects it; empty or
unreadable fails closed) to its trust JSON path. `ClientOptions.TrustJSON` is an
explicit public-root injection hook; an empty value never falls back to the embedded
roots. Rescue roots are rejected in the embedded file. Never embed private keys or use runtime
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

The private QUIC dependency remains an unreleased blocker and the embedded standard
root is a candidate without independent issuer-secret anchoring. No live customer
demonstration or live-backend success is claimed. Historical client-direct,
Lossy and ICE timeout failures remain open even when local suites pass. Transport
performance evidence and remaining gates: [evaluation](docs/transport-evaluation.md).
