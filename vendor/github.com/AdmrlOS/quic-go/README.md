# A QUIC implementation in pure Go

[![Documentation](https://img.shields.io/badge/docs-quic--go.net-red?style=flat)](https://quic-go.net/docs/)
[![PkgGoDev](https://pkg.go.dev/badge/github.com/AdmrlOS/quic-go)](https://pkg.go.dev/github.com/AdmrlOS/quic-go)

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

## Release Policy

quic-go always aims to support the latest two Go releases.

## Contributing

Changes to the AdmrlOS patches are welcome as issues and pull requests on this repository.
Bugs that also affect upstream quic-go should be reported to [quic-go](https://github.com/quic-go/quic-go/issues).

## License

The code is licensed under the MIT license. The logo and brand assets are excluded from the MIT license. See [assets/LICENSE.md](assets/LICENSE.md) for the full usage policy and details.

## AdmrlOS patches

This is the AdmrlOS fork of quic-go. It keeps the full upstream history, the
MIT licence and all upstream copyright and brand notices (see
[LICENSE](LICENSE), [assets/LICENSE.md](assets/LICENSE.md) and
[NOTICE.admiral](NOTICE.admiral)). It is not affiliated with or endorsed by
the quic-go maintainers; report upstream bugs upstream.

- Module: `github.com/AdmrlOS/quic-go`
- Base: upstream **v0.65.0**, `aa265c3fc6489e3bfa8071b333be95e0e887a51d`
  (recorded in [tools/admrl/BASE](tools/admrl/BASE))
- Branch: `admrl/v0.65`; releases are tagged `v0.65.Z-admrl.N`

Every option below is opt-in. A zero-value `Config` and the plain
`SendDatagram` API behave like upstream.

The branch is a linear patch stack on the upstream tag, in this order:

1. **Datagram expiry.** `Conn.SendDatagramDeadline(ctx, p, expiry)` bounds
   admission by the context and the expiry time. Expiry is local metadata
   that is never serialized: an expired frame at the head of the queue is
   dropped at packetization, admission waiters are woken, and the drop is
   counted in `ConnectionStats.DatagramsExpired` and logged as qlog
   `datagram_dropped` with trigger `expired`. A zero expiry means no
   deadline. Packets that are already packetized or queued in the network
   cannot be retracted.
2. **Congestion controller factory.** `Config.CongestionControl` is called
   once per connection (client and server) with live, read-only RTT
   estimates and the initial datagram size, and returns a
   `quic.CongestionController`. Nil, or a nil controller, keeps upstream
   Reno/Cubic. Callbacks are serialized on the connection goroutine and
   must not block. ACKs are delivered per packet. `PacingRate` is in
   bytes/second and feeds the upstream token-bucket pacer. PTOs are reported
   as `OnRetransmissionTimeout(true)`; `OnAppLimited` means packetization
   found no application data. Path migration keeps the controller and
   resets its datagram size. No BBR implementation is bundled.
3. **Controller-independent loss statistics.** `ConnectionStats.PacketsLost`
   and `BytesLost` are counted in loss recovery (lost ack-eliciting,
   non-path-probe packets, including MTU probes) rather than inside Cubic,
   so custom controllers do not report zero losses.
4. **Datagram outcomes and stream acknowledgment.** An optional
   `func(DatagramOutcome)` argument to `SendDatagramDeadline` is called
   exactly once per admitted datagram with `DatagramExpired`,
   `DatagramPacketized` or `DatagramDiscarded` (connection closed, or too
   large for a packet without other frames). Admission errors do not call
   it. It may run before the call returns, outside the queue lock, and must
   not block or call connection methods. Packetized does not mean sent,
   acknowledged or delivered. `SendStream.Acknowledged()` closes once all
   data and the FIN are acknowledged; unlike `Context` it never closes on
   `Close`, reset or connection shutdown, so also watch the connection
   context.
5. **Path MTU revalidation.** `Conn.RevalidatePathMTU()` asynchronously
   resets the path MTU to 1200 bytes and restarts discovery (where DF is
   available) without changing the peer address or congestion state. Two
   loss-detection timeouts above the base size also trigger it, but only
   while a non-probe packet larger than 1200 bytes is unacknowledged and
   only if the timeouts are at least one smoothed RTT apart. Any ACK resets
   the counter. Because delayed ACKs also cause timeouts, such an automatic
   revalidation is undone if a later ACK covers a full-size packet (or the
   MTU probe) sent before it; it stands once packets sent after it are
   acknowledged without one.
6. **Linux non-GSO send batching.** The send queue drains already-queued
   packets without extra delay. Without GSO, Linux UDP sockets send them
   with `sendmmsg` (x/net `WriteBatch`), preserving per-packet ECN. Custom
   connections must implement `WriteBatch` themselves; their file
   descriptor is never unwrapped. Other platforms keep individual writes.
7. **ACK frequency** ([draft-ietf-quic-ack-frequency-11](https://datatracker.ietf.org/doc/draft-ietf-quic-ack-frequency/)).
   `Config.EnableAckFrequency` advertises `min_ack_delay` (1 ms) and honours
   ACK_FREQUENCY and IMMEDIATE_ACK frames (ack-eliciting threshold,
   requested max ack delay, reordering threshold, CE transitions). When both
   peers support it, `Config.AckFrequencyPolicy` (nil:
   `DefaultAckFrequencyPolicy`) is evaluated at most once per smoothed RTT
   after handshake confirmation, and ACK_FREQUENCY frames are sent when the
   normalized request changes. PTO probes carry IMMEDIATE_ACK. The default
   policy requests an ACK every quarter of the packets in flight (an eighth
   in slow start, every 2 in recovery), bounded to 2..16, with a max ack
   delay of min(RTT/4, 25 ms) and reordering threshold 3. Enabling the
   extension changes the advertised transport parameters even against
   peers without support. With it disabled, ACK generation and duplicate
   handling are unchanged; the only disabled-mode change is that wire
   durations which would overflow are now rejected.
8. **Stream reassembly gap budget.** `Config.MaxStreamGaps` raises the
   per-stream gap limit for high-BDP, reordering paths. Zero keeps
   upstream's 1000; other values are clamped to 1000..16384 and further
   bounded by the live receive window (one gap per 1200 bytes). The frame
   sorter is a linked list, so larger budgets cost linear lookup time; see
   upstream [#298](https://github.com/quic-go/quic-go/issues/298),
   [#159](https://github.com/quic-go/quic-go/issues/159) and
   [#300](https://github.com/quic-go/quic-go/issues/300).
9. **Initial RTT.** `Config.InitialRTT` (zero, or 1 ms..2 s) seeds the RTT
   and the pre-sample PTO (twice the estimate), for example from an ICE
   connectivity check. Zero keeps upstream's 100 ms / 200 ms. A
   token-restored RTT takes precedence, the first sample replaces the
   estimate, and migration resets to the default.
10. **Neutral packet retirement.** Controllers implementing
    `quic.PacketRetirementHandler` are told when an outstanding packet
    leaves flight without an ACK or a congestion loss (key discard, PTO
    probe recycling, Retry, lost MTU probe, path migration), so per-packet
    state can be released without affecting the model.
11. **Fork metadata** (this README section, NOTICE, CI, rebase tooling).
12. **Module rename**, generated by
    [tools/admrl/rename-module.sh](tools/admrl/rename-module.sh). This is
    always the last commit and is never edited by hand.

Patches 1 to 10 use upstream's import path, so they can be reviewed against
upstream and rebased without touching every file.

### Using the fork

```
GOPRIVATE=github.com/AdmrlOS go get github.com/AdmrlOS/quic-go@v0.65.0-admrl.1
```

Import the fork path everywhere (`quic`, `http3`, `qlog`, `qlogwriter`,
`quicvarint`). Fork and upstream types are distinct, so a `replace`
directive is neither needed nor sufficient for downstream consumers.

### Rebasing onto a new upstream release

[tools/admrl/rebase-upstream.sh](tools/admrl/rebase-upstream.sh) moves the
patch stack onto a new upstream tag:

```
tools/admrl/rebase-upstream.sh v0.66.0          # creates admrl/v0.66 locally
tools/admrl/rebase-upstream.sh v0.65.1 --push   # patch release; pushes the branch
```

It replays the functional and metadata commits (everything between the
recorded base and the rename commit) onto the tag, stops with a report on
the first conflict, regenerates the rename commit, updates
`tools/admrl/BASE`, and runs `go build`, `go vet` and `go test -short`. It
never tags, never force-pushes and refuses to overwrite an existing branch
that differs from its result. The scheduled
[upstream-rebase workflow](.github/workflows/upstream-rebase.yml) runs it
weekly and opens a pull request, or an issue if the rebase conflicts.

Before tagging a rebased branch: review each patch against the upstream
changes in the files it touches, wait for CI on the exact head, then tag
`vX.Y.Z-admrl.1` on the rename commit.

### CI notes

CI runs on self-hosted Linux x64 runners only. The race integration job
skips `TestWriteDeadlineSync` and `TestWriteDeadlineAsync`: they use fixed
1 s waits and also fail on pristine upstream under `-race` on these
runners. They still run in the non-race jobs. The loopback ACK-frequency
throughput comparison (`TestAckFrequencyLoopbackThroughput`) is opt-in with
`QUIC_GO_PERF=1` on a quiet host and never runs under `-race`; the
deterministic ACK-frequency tests always run. OSS-Fuzz, ClusterFuzzLite,
Codecov and CodSpeed integrations are removed; the Go fuzz targets remain
(see [FUZZING.md](FUZZING.md)).
