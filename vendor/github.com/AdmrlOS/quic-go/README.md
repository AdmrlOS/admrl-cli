<div align="center" style="margin-bottom: 15px;">
  <img src="./assets/quic-go-logo.png" width="700" height="auto">
</div>

# A QUIC implementation in pure Go


[![Documentation](https://img.shields.io/badge/docs-quic--go.net-red?style=flat)](https://quic-go.net/docs/)
[![PkgGoDev](https://pkg.go.dev/badge/github.com/AdmrlOS/quic-go)](https://pkg.go.dev/github.com/AdmrlOS/quic-go)
[![Code Coverage](https://img.shields.io/codecov/c/github/quic-go/quic-go/master.svg?style=flat-square)](https://codecov.io/gh/quic-go/quic-go/)
[![Fuzzing Status](https://oss-fuzz-build-logs.storage.googleapis.com/badges/quic-go.svg)](https://introspector.oss-fuzz.com/project-profile?project=quic-go)

quic-go is an implementation of the QUIC protocol ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000), [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001), [RFC 9002](https://datatracker.ietf.org/doc/html/rfc9002)) in Go.

Other QUIC specifications:

* Unreliable Datagram Extension ([RFC 9221](https://datatracker.ietf.org/doc/html/rfc9221))
* Datagram Packetization Layer Path MTU Discovery (DPLPMTUD, [RFC 8899](https://datatracker.ietf.org/doc/html/rfc8899))
* QUIC Version 2 ([RFC 9369](https://datatracker.ietf.org/doc/html/rfc9369))
* QUIC Event Logging using qlog ([draft-ietf-quic-qlog-main-schema](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) and [draft-ietf-quic-qlog-quic-events](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-quic-events/))
* QUIC Stream Resets with Partial Delivery ([draft-ietf-quic-reliable-stream-reset-07](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-07) and [draft-ietf-quic-reliable-stream-reset-09](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-09))

quic-go also supports HTTP/3 ([RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114)).

Other HTTP/3 specifications:

* QPACK: Field Compression for HTTP/3 ([RFC 9204](https://datatracker.ietf.org/doc/html/rfc9204))
* Extensible Prioritization Scheme for HTTP ([RFC 9218](https://datatracker.ietf.org/doc/html/rfc9218))
* HTTP Datagrams and the Capsule Protocol ([RFC 9297](https://datatracker.ietf.org/doc/html/rfc9297))

Related projects:

* [webtransport-go](https://github.com/quic-go/webtransport-go) implements WebTransport over HTTP/3 ([draft-ietf-webtrans-http3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/)).
* [masque-go](https://github.com/quic-go/masque-go) implements CONNECT-UDP ([RFC 9298](https://datatracker.ietf.org/doc/html/rfc9298)).
* [connect-ip-go](https://github.com/quic-go/connect-ip-go) implements CONNECT-IP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)).

Detailed documentation can be found on [quic-go.net](https://quic-go.net/docs/).

## FIPS 140-3

Starting with v0.60, quic-go supports use in FIPS 140-3 environments when built with Go 1.26 or newer, using Go standard library cryptography for the QUIC code paths relevant in FIPS mode; see [FIPS140.md](FIPS140.md) for details.

## Projects using quic-go

| Project                                                   | Description                                                                                                                                                       | Stars                                                                                               |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| [AdGuardHome](https://github.com/AdguardTeam/AdGuardHome) | Free and open source, powerful network-wide ads & trackers blocking DNS server.                                                                                   | ![GitHub Repo stars](https://img.shields.io/github/stars/AdguardTeam/AdGuardHome?style=flat-square) |
| [algernon](https://github.com/xyproto/algernon)           | Small self-contained pure-Go web server with Lua, Markdown, HTTP/2, QUIC, Redis and PostgreSQL support                                                            | ![GitHub Repo stars](https://img.shields.io/github/stars/xyproto/algernon?style=flat-square)        |
| [caddy](https://github.com/caddyserver/caddy/)            | Fast, multi-platform web server with automatic HTTPS                                                                                                              | ![GitHub Repo stars](https://img.shields.io/github/stars/caddyserver/caddy?style=flat-square)       |
| [cloudflared](https://github.com/cloudflare/cloudflared)  | A tunneling daemon that proxies traffic from the Cloudflare network to your origins                                                                               | ![GitHub Repo stars](https://img.shields.io/github/stars/cloudflare/cloudflared?style=flat-square)  |
| [frp](https://github.com/fatedier/frp)                    | A fast reverse proxy to help you expose a local server behind a NAT or firewall to the internet                                                                   | ![GitHub Repo stars](https://img.shields.io/github/stars/fatedier/frp?style=flat-square)            |
| [go-libp2p](https://github.com/libp2p/go-libp2p)          | libp2p implementation in Go, powering [Kubo](https://github.com/ipfs/kubo) (IPFS) and [Lotus](https://github.com/filecoin-project/lotus) (Filecoin), among others | ![GitHub Repo stars](https://img.shields.io/github/stars/libp2p/go-libp2p?style=flat-square)     |
| [gost](https://github.com/go-gost/gost)                   | A simple security tunnel written in Go                                                                                                                        | ![GitHub Repo stars](https://img.shields.io/github/stars/go-gost/gost?style=flat-square)            |
| [Hysteria](https://github.com/apernet/hysteria)           | A powerful, lightning fast and censorship resistant proxy                                                                                                         | ![GitHub Repo stars](https://img.shields.io/github/stars/apernet/hysteria?style=flat-square)        |
| [Mercure](https://github.com/dunglas/mercure)             | An open, easy, fast, reliable and battery-efficient solution for real-time communications                                                                         | ![GitHub Repo stars](https://img.shields.io/github/stars/dunglas/mercure?style=flat-square)         |
| [nodepass](https://github.com/NodePassProject/nodepass) | A secure, efficient TCP/UDP tunneling solution that delivers fast, reliable access across network restrictions using pre-established TCP/QUIC/WebSocket or HTTP/2 connections. | ![GitHub Repo stars](https://img.shields.io/github/stars/NodePassProject/nodepass?style=flat-square)  |
| [OONI Probe](https://github.com/ooni/probe-cli)           | Next generation OONI Probe. Library and CLI tool.                                                                                                                 | ![GitHub Repo stars](https://img.shields.io/github/stars/ooni/probe-cli?style=flat-square)          |
| [reverst](https://github.com/flipt-io/reverst)            | Reverse Tunnels in Go over HTTP/3 and QUIC                                                                                                                        | ![GitHub Repo stars](https://img.shields.io/github/stars/flipt-io/reverst?style=flat-square) |
| [RoadRunner](https://github.com/roadrunner-server/roadrunner) | High-performance PHP application server, process manager written in Go and powered with plugins | ![GitHub Repo stars](https://img.shields.io/github/stars/roadrunner-server/roadrunner?style=flat-square) |
| [syncthing](https://github.com/syncthing/syncthing/)      | Open Source Continuous File Synchronization                                                                                                                       | ![GitHub Repo stars](https://img.shields.io/github/stars/syncthing/syncthing?style=flat-square)     |
| [traefik](https://github.com/traefik/traefik)             | The Cloud Native Application Proxy                                                                                                                                | ![GitHub Repo stars](https://img.shields.io/github/stars/traefik/traefik?style=flat-square)         |
| [v2ray-core](https://github.com/v2fly/v2ray-core)         | A platform for building proxies to bypass network restrictions                                                                                                    | ![GitHub Repo stars](https://img.shields.io/github/stars/v2fly/v2ray-core?style=flat-square)        |
| [YoMo](https://github.com/yomorun/yomo)                   | Streaming Serverless Framework for Geo-distributed System                                                                                                         | ![GitHub Repo stars](https://img.shields.io/github/stars/yomorun/yomo?style=flat-square)            |

If you'd like to see your project added to this list, please send us a PR.

## Release Policy

quic-go always aims to support the latest two Go releases.

## Contributing

We are always happy to welcome new contributors! We have a number of self-contained issues that are suitable for first-time contributors, they are tagged with [help wanted](https://github.com/AdmrlOS/quic-go/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22). If you have any questions, please feel free to reach out by opening an issue or leaving a comment.

## License

The code is licensed under the MIT license. The logo and brand assets are excluded from the MIT license. See [assets/LICENSE.md](https://github.com/AdmrlOS/quic-go/tree/master/assets/LICENSE.md) for the full usage policy and details.


## AdmrlOS patches

This private fork retains upstream quic-go history, copyright and MIT licence.
Base: upstream **v0.64.0**, `9abbbad05626e3e9609e850cd98d375b73a3d2e7`.
Release branch: `admrl/v0.64`; module: `github.com/AdmrlOS/quic-go`.

The deliberately small stack, in order:

**CI note (race job):** in `.github/workflows/integration.yml` the `-race` integration job
passes `-skip '^(TestWriteDeadlineSync|TestWriteDeadlineAsync)$'`. These two upstream tests
use hard-coded 1 s waits and fail equally on pristine upstream v0.64.0 under `-race` on our
4-vCPU self-hosted runners (race-build slowness, not a fork defect). They still run in the
non-race integration jobs; no test source or deadline is modified.

Additional v0.64.0-admrl.3 patches:
- `Conn.RevalidatePathMTU()` coalesces an asynchronous reset to 1200 bytes
  without changing the peer address or congestion controller; discovery restarts
  when DF is available. Two loss-detection timeouts above the base size, at least one
  smoothed RTT apart (back-to-back overdue timers after a scheduler stall do not
  count) and only while a non-probe packet above 1200 bytes is unacknowledged
  (a silent tail of small packets is not an MTU signal), also revalidate, preventing silent mid-session MTU blackholes. An ACK
  resets this conservative blackhole counter; random-loss timeouts may reprobe.
- The send queue drains already-queued packets without adding a batching delay.
  Linux non-GSO UDP uses x/net WriteBatch/sendmmsg, preserving per-packet ECN,
  short-send progress and custom-adapter policy. Custom adapters must explicitly
  implement WriteBatch; no FD unwrapping bypasses their policy. Other platforms
  retain individual writes. GSO remains preferred.

Unreleased (branch `admrl/ack-frequency`, planned `v0.64.0-admrl.5`):
- **ACK frequency** (draft-ietf-quic-ack-frequency-11): `Config.EnableAckFrequency` advertises
  `min_ack_delay` (0xff04de1b, 1 ms) and honours ACK_FREQUENCY (0xaf) and IMMEDIATE_ACK (0x1f):
  an ACK after more than Ack-Eliciting-Threshold ack-eliciting packets, after the requested max ack delay
  (timer anchored at the first unacked packet), on a reordering gap of Reordering-Threshold (section 6.2),
  on a non-CE to CE transition when the threshold is above 1 (6.4), on IMMEDIATE_ACK. Obsolete sequence numbers
  are ignored; an invalid requested delay or a frame in 0-RTT is a PROTOCOL_VIOLATION.
  When both peers advertise the extension, `Config.AckFrequencyPolicy` (nil: `DefaultAckFrequencyPolicy`)
  is evaluated at most once per smoothed RTT after handshake confirmation and ACK_FREQUENCY frames are sent
  when the result changes. The default asks for an ACK every quarter of the in-flight packets
  (an eighth in slow start, 2 in loss recovery), bounded to [2, 16], and a max ack delay of
  min(RTT/4, 25 ms) (RTT/8 in slow start), reordering threshold 3. PTO probes carry IMMEDIATE_ACK. The max_ack_delay
  used for PTO and ack-delay capping never decreases. A zero-value Config retains admrl.4 ACK
  and duplicate-admission behavior, including forgotten-range replay and Initial/Handshake histories;
  only negotiated ACK-frequency trackers apply the new pruning floor. The sole disabled-mode
  behavior change is security hardening: overflowing wire durations (including positive-wrap
  `min_ack_delay` values formerly accepted as small durations) are now rejected before multiplication.
  Enabling the extension advertises `min_ack_delay` even if the other endpoint is disabled.
  Obsolete structurally valid frames are ignored before delay validation (draft-11 section 4).
  Wire durations are checked before multiplication, including positive-wrap overflow values.
  Pending ACK deadlines are capped from the first outstanding receive time on updates;
  reordering includes leading gaps, excludes forgotten history, and uses ack-eliciting packet numbers.
  Custom policy thresholds are normalized to the QUIC varint maximum (ack-eliciting) and 2^30
  (reordering), with normalized values in `AckFrequencyState.Current`; exhausted sequences stop updates.
- **Stream reassembly gap budget:** `Config.MaxStreamGaps` is opt-in; zero retains upstream's
  1000-gap limit. Nonzero values are clamped to 1000..16384 and the live receive window bounds
  the effective budget to `max(1000, window/1200)`. Flow control is checked before reassembly.
  For an 8 MiB stream window, `MaxStreamGaps: 4096` permits satellite-path bursts above 1000
  gaps while retaining a hard metadata/CPU bound, even for one-byte fragments. The sorter uses
  a linked list, not a tree: larger budgets cost linear lookup time. Upstream discussions
  [#298](https://github.com/quic-go/quic-go/issues/298), [#159](https://github.com/quic-go/quic-go/issues/159)
  and [#300](https://github.com/quic-go/quic-go/issues/300) explain this DoS/throughput tradeoff.
- **Initial RTT:** `Config.InitialRTT` accepts zero (upstream 100 ms RTT / 200 ms pre-sample PTO)
  or 1 ms..2 s, e.g. an ICE connectivity-check RTT. A configured 230 ms estimate seeds both
  RTT and pre-sample PTO (460 ms); it is not a measured sample. Token-restored RTTs take
  precedence; the first real sample replaces the estimate. Migration resets to the upstream
  default since the estimate described the original path. RFC 9002 sections 5.3 and 6.2.2
  allow an initial estimate; the RFC's recommended default is 333 ms, not quic-go's 100 ms.

Validation for this branch includes `go test ./...`, `go vet ./...`, and
`go test -race ./... -skip '^(TestFrameParserAllocs|TestWriteDeadlineSync|TestWriteDeadlineAsync)$'`.
The allocation assertion is excluded only under the race detector (known upstream/toolchain
allocation instability); the two 1 s deadline tests are excluded only under race as above.
`TestAckFrequencyLoopbackThroughput` retains its original throughput and ACK-ratio
assertions in a `!race` test file, and requires the explicit `QUIC_GO_PERF=1` opt-in.
Without it, the test logs a skip explaining how to enable it. Run on a quiet host with
`QUIC_GO_PERF=1 go test -v ./integrationtests/self -run '^TestAckFrequencyLoopbackThroughput$'`.
OS-loopback performance is not a correctness gate: shared-runner scheduling and receive
batching can invert its packet ratio even without race instrumentation. The race build
excludes that file, rather than adding a test-name skip. All deterministic ACK-frequency
correctness tests still run by default, including in CI.
`TestAckFrequencyScriptedLinkAckRatio` asserts exact baseline/enabled ACK counts (400/100
for 800 packets) on a scripted link under both builds. Real QUIC payload integrity,
negotiation and ACK-ratio comparisons on the serializing synctest link remain in the race
suite (`TestAckFrequencyReducesAckPackets`). The only race `-skip` names are the three
upstream tests listed above; `TestMITCorruptPackets` is not suppressed.
The disabled-mode differential regression uses frozen admrl.4 tracker/history logic and
compares admission, duplicate classification, ACK frames and timers on a scripted sequence
including forgotten packet replays; Initial/Handshake histories are compared separately.
Release tags remain a separate post-review step.

1. **Datagram expiry** — `Conn.SendDatagramDeadline(ctx context.Context, p []byte,
   expiry time.Time) error` bounds admission by context and expiry. Expiry is
   local metadata, never serialized; expired queue heads are dropped during
   packetization and admission waiters notified. Zero expiry is unlimited;
   `SendDatagram` retains its previous semantics. Cancellation after admission
   does not retract a datagram. Already-packetized packets and downstream queues
   cannot be retracted. `ConnectionStats.DatagramsExpired` and qlog
   `datagram_dropped` / `trigger: expired` count packetization drops only.
   The v0.64 closed-connection admission check is retained.
2. **Congestion factory** — `Config.CongestionControl CongestionControlFactory`,
   where `type CongestionControlFactory func(CongestionRTTStats, int64)
   CongestionController`. The factory receives live, read-only RTT estimates and
   the initial MTU in bytes, once per connection (client and server). Nil factory
   or nil controller retains the upstream Reno/Cubic implementation. The public
   controller contract is in `internal/congestion/external.go` and exported as
   `quic.CongestionController`; external callers need no internal imports.
   Packet ACKs are delivered individually, not batched. All callbacks are
   serialized on the connection goroutine and must not block; do not retain or
   read RTT stats concurrently. PacingRate is bytes/second, clamped to [1, 2^60];
   the upstream token-bucket pacer remains active. `OnAppLimited` means normal
   packetization found no application data, not ACK-only/congestion limitation.
   PTO signals use `OnRetransmissionTimeout(true)`; migration retains the
   controller and updates its MTU and live RTT estimates. No BBR implementation
   is bundled.
3. **Loss statistics** — count lost ack-eliciting, non-path-probe packets and
   bytes in central recovery rather than Cubic. This includes MTU probes (even
   though they do not penalize congestion control), excludes ECN-only events,
   and avoids controller-dependent zeros or double counting.
4. **Per-datagram outcomes and stream completion** (v0.64.0-admrl.2) — optional
   fourth `func(DatagramOutcome)` argument to `SendDatagramDeadline`. Each admitted
   datagram calls it exactly once with `DatagramExpired`, `DatagramPacketized`,
   or `DatagramDiscarded` (close / MTU shrink); admission errors do not call it.
   Callbacks may run before admission returns, outside the queue lock, and must
   not block or call connection methods. Packetized is NOT transmitted, ACKed,
   or delivered; packet ACK/loss callbacks are intentionally not added.
   `SendStream.Acknowledged()` closes only once all data AND FIN are acknowledged,
   never on reset or connection shutdown. Observe the connection context too.
   Upstream has no such public signal: `SendStream.Context` cancels on `Close`
   (upstream v0.64.0 send_stream.go, Context documentation and Close); internal
   `isNewlyCompleted` already tracks FIN, outstanding and retransmission frames.

The mechanical module rename was applied after the original three patches.
On a rebase apply all four functional patches in upstream's namespace before
renaming imports. No consumer `replace` is needed.

### Consume

```
GOPRIVATE=github.com/AdmrlOS go get github.com/AdmrlOS/quic-go@v0.64.0-admrl.2
```

Use the fork import path everywhere (including http3, qlog, qlogwriter and
quicvarint). Upstream and fork types are intentionally distinct. EdgeWire's
require/imports must change together; downstream EdgeWire users then receive
this dependency transitively. GitHub authentication is required while private.

### Rebase onto a new upstream release

1. Fetch `upstream` and create a new `admrl/vX.Y` branch at the exact release tag.
2. Cherry-pick the four functional patches individually, resolving source/API
   changes against that upstream release (especially queue closure and pacing).
3. Reapply the module rename mechanically to all tracked text files; update
   this section's base, release branch and tag. Do not mix rename with behavior.
4. Run each patch's regression tests, `go test ./...`, and
   `go test -race . ./internal/ackhandler ./internal/congestion ./internal/wire ./integrationtests/self`.
   Keep exit-status files and logs outside the repository. Inspect production
   line counts and conflict evidence before publishing a new prerelease tag.
5. Push only the release branch and new tag, never rewrite published tags.

Regression coverage includes synctest admission deadlines, packetization expiry,
waiter wakeups and qlog, retained upstream queue-close tests, token-bucket pacing,
controller-independent loss accounting and real UDP loopback integration with
controller stalls and deliberate packet loss.
