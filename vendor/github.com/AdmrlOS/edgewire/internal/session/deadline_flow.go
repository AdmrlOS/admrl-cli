package session

import (
	"bufio"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/quic-go"
)

// WithDeadline selects unordered, atomic messages abandoned after d. transport
// is auto, stream or datagram; window is the receive window (0 means 4096).
func WithDeadline(d time.Duration, transport string, window uint32) FlowOption {
	if d < 10*time.Millisecond || d > 60*time.Second {
		return deadlineOption{FlowOpen{Rel: RelDeadline}}
	}
	return deadlineOption{FlowOpen{Rel: RelDeadline, DlMs: uint32(d / time.Millisecond), DlTr: transport, DlWin: window}}
}

type deadlineOption struct{ open FlowOpen }

func (o deadlineOption) applyFlow(f *flowOpts) { f.deadline = &o.open }

type deadlineMessage struct {
	terminal  *deadlineTerminal
	body      []byte
	until     time.Time
	transport string
}
type deadlineFlow struct {
	terminalMu     sync.Mutex
	terminalClosed bool
	terminals      map[*deadlineTerminal]struct{}
	f              *flow
	open           FlowOpen
	queue          chan deadlineMessage
	mu             sync.Mutex
	auto           deadlineAuto
	dgLimit        atomic.Int64
	txWindow       atomic.Uint32
	next, low      uint32
	pending        map[uint32]*deadlinePending
	waiting        []deadlineMessage
	rx             *deadlineWindow
	ackPending     bool
	ackCount       int
	lastAck        time.Time
	ackDue         time.Time
}

func (f *flow) enableDeadline(o FlowOpen) {
	if o.DlWin == 0 {
		o.DlWin = defaultDeadlineWindow
	}
	if o.DlTr == "" {
		o.DlTr = "auto"
	}
	f.dl = newDeadlineFlow(f, o)
	go f.dl.run()
}

func newDeadlineFlow(f *flow, o FlowOpen) *deadlineFlow {
	d := &deadlineFlow{f: f, open: o, queue: make(chan deadlineMessage, 4096)}
	d.dgLimit.Store(f.c.deadlineDatagramLimit())
	d.txWindow.Store(defaultDeadlineWindow)
	d.pending = make(map[uint32]*deadlinePending)
	d.rx = newDeadlineWindow(o.DlWin)
	return d
}
func (d *deadlineFlow) send(p []byte) error {
	if len(p) > MaxMessage || (d.open.DlTr == "datagram" && len(p) > d.dgMax()) {
		return &Error{MessageTooLarge, "deadline message"}
	}
	now := time.Now()
	if trace := d.f.c.cfg.deadlineTrace; trace != nil {
		trace("submit", p, now)
	}
	select {
	case <-d.f.done:
		return io.ErrClosedPipe
	default:
	}
	terminal := d.submitted()
	if !d.f.c.sched.offerDeadline(&d.f.ent, deadlineWireBytes(len(p)), time.Duration(d.open.DlMs)*time.Millisecond) {
		d.terminal(terminal, deadlineExpired)
		return nil
	}
	m := deadlineMessage{terminal: terminal, body: append([]byte(nil), p...), until: now.Add(time.Duration(d.open.DlMs) * time.Millisecond), transport: d.open.DlTr}
	if m.transport == "auto" {
		d.mu.Lock()
		m.transport = d.auto.choose(now, len(p), d.dgMax())
		d.mu.Unlock()
	}
	select {
	case <-d.f.done:
		return io.ErrClosedPipe
	default:
	}
	timer := time.NewTimer(time.Until(m.until))
	defer timer.Stop()
	select {
	case d.queue <- m:
	case <-timer.C:
		d.terminal(m.terminal, deadlineExpired)
	case <-d.f.done:
		return io.ErrClosedPipe
	}
	return nil
}
func (d *deadlineFlow) run() {
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-d.f.done:
			return
		case now := <-tick.C:
			d.tick(now)
		case m := <-d.queue:
			if m.transport == "datagram" {
				d.datagram(m)
			} else {
				d.stream(m)
			}
		}
	}
}
func (d *deadlineFlow) stream(m deadlineMessage) {
	c := d.f.c
	if !time.Now().Before(m.until) {
		d.terminal(m.terminal, deadlineExpired)
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), m.until)
	stop := context.AfterFunc(c.q.Context(), cancel)
	defer stop()
	defer cancel()
	qs, err := c.q.OpenUniStreamSync(ctx)
	if err != nil {
		d.terminal(m.terminal, deadlineExpired)
		return
	}
	go func() {
		timer := time.NewTimer(time.Until(m.until))
		defer timer.Stop()
		select {
		case <-qs.Acknowledged():
			d.terminal(m.terminal, deadlineAcknowledged)
		case <-timer.C:
			select {
			case <-qs.Acknowledged():
				d.terminal(m.terminal, deadlineAcknowledged)
				return
			default:
			}
			qs.CancelWrite(quic.StreamErrorCode(DeadlineExpired))
			d.terminal(m.terminal, deadlineExpired)
		case <-d.f.done:
			qs.CancelWrite(quic.StreamErrorCode(ServiceClosed))
			d.terminal(m.terminal, deadlineUnknown)
		case <-c.q.Context().Done():
			d.terminal(m.terminal, deadlineUnknown)
		}
	}()
	_ = qs.SetWriteDeadline(m.until)
	header := appendVarint(appendVarint(nil, uniKindDeadline), d.f.id)
	d.markTransmitted(m.terminal)
	if _, err = qs.Write(header); err == nil {
		err = d.writePayload(m, qs.Write)
	}
	if err != nil {
		qs.CancelWrite(quic.StreamErrorCode(DeadlineExpired))
		d.terminal(m.terminal, deadlineExpired)
		return
	}
	_ = qs.Close()
}
func (d *deadlineFlow) writePayload(m deadlineMessage, write func([]byte) (int, error)) error {
	n, err := d.f.c.sched.write(&d.f.ent, d.f.prio, m.body, write, d.f.done, func() time.Time { return m.until })
	if d.f.metered {
		d.f.c.count(true, n)
	}
	return err
}

func acceptDeadlineUni(c *Conn, kind, flowID uint64, rs *quic.ReceiveStream, br *bufio.Reader) bool {
	if kind != uniKindDeadline {
		return false
	}
	c.fmu.Lock()
	f := c.flows[flowID]
	c.fmu.Unlock()
	if f == nil || f.dl == nil || f.dl.open.DlTr == "datagram" {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(br, MaxMessage+1))
	if err != nil || len(b) > MaxMessage {
		rs.CancelRead(quic.StreamErrorCode(DeadlineExpired))
		return true
	}
	select {
	case f.in <- b:
		c.dlDelivered.Add(1)
	case <-f.done:
	case <-c.done:
	}
	return true
}
