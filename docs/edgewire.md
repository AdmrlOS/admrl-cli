# EdgeWire CLI integration

Local verification selects the actual root SDK and private platform candidate
modules through a task-owned Go workspace. The go.mod pin does not describe
these unpublished edits. Real module publication and standalone dependency
closure remain release gates.

- Customer forward and stdio use root `edgewire.Open`; the SDK owns exchange,
  pool, upgrades, grant renewal, signalling reconnect and JWT rotation.
- TCP and UDP loopback listeners serve both families. UDP delegates to SDK
  `Forward` with `udp://`, one message connection per peer and a bounded inbox;
  peers expire after 60 seconds without local input. Pool idle zero uses the
  SDK default (30 seconds); negative is immediate cleanup.
- `--relay` means TURN-only for customer forwarding, not NATS. `--direct` maps
  to SDK DirectOnly. Rescue `--relay` retains the NATS packet path.
- `--priority low|normal|high`, `--cc bbr|cubic`, `--rate <Mbps>` are local SDK
  options. `critical` is reserved by the SDK and rejected. `--liveness fast|economy`
  and `--preset fast|economy` select liveness; legacy default/low-latency/bulk
  remain accepted but use adaptive transport instead of fixed windows.
- `--ice-keepalive`, `--ice-disconnected-min`, `--ice-disconnected-max`, and
  `--restart-grace` accept whole-millisecond durations and request signed custom
  bounds; unspecified fields use Fast defaults. Equal min/max pins a timeout.
  Custom bounds cannot be combined with a named liveness profile.
- Typed terminal SDK errors retain their kind/code/cause and get actionable
  messages for revocation, expiry, authentication, no path and connection loss.
  SDK AppTx/AppRx are connection-local; other counters remain session diagnostics.
- `pkg/ewtrust` embeds the production trust file (SDK `spec/trust.md` 5.3): two
  roots per scope and the legacy issuer entries bounded by `not_after`
  2027-11-01. Customer sessions hand it to the SDK, which verifies `issuer_cert`;
  rescue sessions (exec, shell, dev, files and their renewals) verify
  `issuer_cert` with `ewtrust.VerifyRescue` before the grant. A certificate from
  a root the CLI does not hold is ignored (the grant must verify through a
  legacy entry); any other certificate failure refuses the session.
  `ADMRL_EDGEWIRE_TRUST` replaces the file entirely (old role-less files still
  load); an empty override fails closed. Revocation state is not persisted.
- SDK slog events print degradation, recovery, signalling reconnect and renewal
  retries. Path snapshots print one deduplicated endpoint line; Enter/Ctrl-T
  prints current path, uptime and RTT.
- SSH/exec/debug use `github.com/AdmrlOS/admiral-edgewire-platform/rescue`. Customer and rescue domains and signed schemas are distinct; unsupported
  schemas are rejected.

## Remaining library/acceptance limitations

- Rescue `--direct` maps to DirectOnly (no TURN or NATS fallback). Renewal
  retains `nats_jwt` end to end and uses RenewWithJWT/OnNATSJWT so only a
  device-accepted successor rotates the reconnect credential. Local regression
  tests force a reconnect after renewal on direct and NATS paths; production
  account/operator JWT authentication and long-lived rotation remain live gates.
- TCP keeps its local adapter for bound-listener diagnostics; UDP uses the SDK.
- CLI tests use httptest, embedded local NATS and issuer/device/rescue facades.
  No production backend/device traffic, real TURN route or network-failover
  acceptance is claimed. SDK recovery event formatting is locally tested;
  engine recovery correctness remains the SDK's acceptance responsibility.
- Removed internal/edgewire tests covered the replaced private engine wrapper.
  Trust parser/approved embedded roots were retained in pkg/ewtrust tests;
  TCP/UDP, rescue app binding, stdio, exec/debug and status are tested at command
  level. Unsupported-schema rejection tests remain active.
