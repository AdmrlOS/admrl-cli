package session

import (
	"fmt"
	"time"
)

// StreamOption configures OpenStream.
type StreamOption interface{ applyStream(*streamOpts) }

// FlowOption configures OpenFlow.
type FlowOption interface{ applyFlow(*flowOpts) }

type streamOpts struct {
	prio Priority
	mode uint8
}

type flowOpts struct {
	prio     Priority
	deadline *FlowOpen
	fec      *FECParams
	lossy    *FlowOpen
}

// PriorityOption is returned by WithPriority; it is both a StreamOption and
// a FlowOption.
type PriorityOption struct{ p Priority }

// WithPriority sets the sender-side scheduling priority of a stream or
// flow. The default is Normal. The priority is also sent to the device so
// its replies on the same stream or flow are scheduled the same way.
func WithPriority(p Priority) PriorityOption { return PriorityOption{p} }

func (o PriorityOption) applyStream(s *streamOpts) { s.prio = o.p }
func (o PriorityOption) applyFlow(f *flowOpts)     { f.prio = o.p }

type modeOption struct{ mode uint8 }

// WithMessageMode opens a message stream (mode 1, spec/wire.md section 7.2).
// The device refuses it with RELIABILITY_UNSUPPORTED until the message
// classes of phase 2 are implemented.
func WithMessageMode() StreamOption { return modeOption{ModeMessageStream} }

func (o modeOption) applyStream(s *streamOpts) { s.mode = o.mode }

type lossyOption struct{ o FlowOpen }

// WithLossy declares residual loss and parity overhead in parts per million.
func WithLossy(loss uint32, latency time.Duration, overhead uint32) FlowOption {
	ms := uint32(0)
	if latency >= time.Millisecond && latency <= time.Second {
		ms = uint32(latency / time.Millisecond)
	}
	return lossyOption{FlowOpen{Rel: RelLossy, LossPPM: loss, LatMs: ms, OvhPPM: overhead}}
}

// WithLossyCoder selects a specified Lossy coder; empty keeps Cauchy.
func WithLossyCoder(loss uint32, latency time.Duration, overhead uint32, coder string) FlowOption {
	o := WithLossy(loss, latency, overhead).(lossyOption)
	o.o.FEC = &FECSpec{Coder: coder}
	return o
}

// WithLossyUnordered requests immediate source/repair delivery instead of gap ordering.
func WithLossyUnordered(loss uint32, latency time.Duration, overhead uint32, coder string) FlowOption {
	o := WithLossyCoder(loss, latency, overhead, coder).(lossyOption)
	o.o.FEC.Unordered = true
	return o
}
func (o lossyOption) applyFlow(f *flowOpts) { f.lossy = &o.o }

type fecOption struct{ p FECParams }

// WithFEC is retired. OpenFlow returns RELIABILITY_UNSUPPORTED;
// use WithLossy to declare adaptive protection budgets instead.
func WithFEC(p FECParams) FlowOption { return fecOption{p} }

func (o fecOption) applyFlow(f *flowOpts) { p := o.p; f.fec = &p }

func buildStreamOpts(opts []StreamOption) (streamOpts, error) {
	o := streamOpts{prio: Normal}
	for _, x := range opts {
		if x != nil {
			x.applyStream(&o)
		}
	}
	if o.prio >= numPriorities {
		return o, fmt.Errorf("session: invalid priority %d", uint8(o.prio))
	}
	return o, nil
}

func buildFlowOpts(opts []FlowOption) (flowOpts, error) {
	o := flowOpts{prio: Normal}
	for _, x := range opts {
		if x != nil {
			x.applyFlow(&o)
		}
	}
	if o.prio >= numPriorities {
		return o, fmt.Errorf("session: invalid priority %d", uint8(o.prio))
	}
	if o.fec != nil {
		if err := o.fec.validate(); err != nil {
			return o, err
		}
	}
	return o, nil
}

// wirePrio maps a priority to its StreamOpen/FlowOpen field: 0 means
// "not stated" (Normal), 1..4 are Low..Critical.
func wirePrio(p Priority) uint8 {
	if p == Normal {
		return 0
	}
	return uint8(p) + 1
}

func fromWirePrio(v uint8) Priority {
	if v == 0 || v > numPriorities {
		return Normal
	}
	return Priority(v - 1)
}

// peerPrio is the priority we apply to our replies on a stream or flow the
// peer opened. The peer chooses it, so it is clamped to High: Critical is
// reserved for the control stream, where pings, renewals and revocations must
// not queue behind bulk data, and a peer must not be able to claim that
// share for its own traffic.
func peerPrio(v uint8) Priority {
	return min(fromWirePrio(v), High)
}

const defaultFECWindow = 20 * time.Millisecond
