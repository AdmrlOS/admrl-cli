package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
)

const (
	maxFlows = 1024
	// maxFlowID is the first id a QUIC varint cannot carry.
	maxFlowID = 1 << 62
)

type flow struct {
	readMu      sync.Mutex
	readPending []byte
	dl          *deadlineFlow
	c           *Conn
	id          uint64
	target      string
	in          chan []byte
	done        chan struct{}
	once        sync.Once

	prio     Priority
	ent      schedEntry
	metered  bool // device side: payload is billed
	delivery deliveryMeter
	latency  time.Duration

	// FEC state. A client flow that asked for FEC cannot tell how to parse
	// incoming datagrams until the device's flow_result says whether it
	// agreed, so datagrams that race ahead of it wait in pending.
	fmu     sync.Mutex
	pending [][]byte
	waiting bool
	tx      *fecTx
	rx      *fecRx
}

const maxPendingDatagrams = 64

func (f *flow) ID() uint64 { return f.id }

func (f *flow) shut() {
	f.once.Do(func() {
		close(f.done)
		if f.dl != nil {
			f.dl.closeTerminals()
			f.dl.mu.Lock()
			for id := range f.dl.pending {
				f.dl.resolve(id)
			}
			f.dl.mu.Unlock()
		}
		f.fmu.Lock()
		rx, tx := f.rx, f.tx
		f.fmu.Unlock()
		if tx != nil {
			tx.mu.Lock()
			tx.closed = true
			if tx.flushTimer != nil {
				tx.flushTimer.Stop()
			}
			tx.mu.Unlock()
		}
		if rx != nil {
			rx.close()
			f.c.fecFlows.Add(-1)
		}
	})
}

func (f *flow) Send(p []byte) (err error) {
	if f.dl != nil {
		return f.dl.send(p)
	}
	if trace := f.c.cfg.lossyTrace; trace != nil {
		trace("submit", p, time.Now())
	}
	until := time.Now().Add(dgMaxWait)
	if f.latency > 0 {
		until = time.Now().Add(f.latency)
	}
	if f.tx != nil && f.tx.control != nil && len(p) > f.MaxMessageSize() {
		return &Error{MessageTooLarge, "lossy message"}
	}
	// Priority/age drops are successful UDP-style loss, never tx usage.
	defer func() {
		if errors.Is(err, errBudget) {
			err = nil
		}
	}()
	select {
	case <-f.done:
		return net.ErrClosed
	default:
	}
	admitted := true
	if f.latency > 0 {
		admitted = f.c.sched.offerLossy(&f.ent, deadlineWireBytes(len(p)), f.latency)
	} else {
		admitted = f.c.sched.offer(&f.ent, deadlineWireBytes(len(p)))
	}
	if !admitted {
		if trace := f.c.cfg.lossyTrace; trace != nil {
			trace("admission_drop", p, time.Now())
		}
		return nil
	}
	t, ok := f.c.sched.admitDatagram(&f.ent, f.prio, len(p), f.done)
	defer t.end()
	if !ok {
		if trace := f.c.cfg.lossyTrace; trace != nil {
			trace("scheduler_drop", p, time.Now())
		}
		return nil // over budget: dropped before any transmission, never billed
	}
	if f.metered {
		// Count only data accepted for a first transmission, never parity or retries.
		defer func() {
			if err == nil {
				f.c.count(true, len(p))
			}
		}()
	}
	f.fmu.Lock()
	tx := f.tx
	f.fmu.Unlock()
	if tx != nil {
		err := tx.send(f.id, p, func(b []byte) error { return f.c.sendQueuedDatagram(b, f.prio, f.done, until) }, func() { f.c.fecParity.Add(1) })
		return err
	}
	b := appendVarint(make([]byte, 0, len(p)+8), f.id)
	if err := f.c.sendQueuedDatagram(append(b, p...), f.prio, f.done, until); err != nil {
		return err
	}
	return nil
}

// enableFEC switches the flow to the FEC datagram format and delivers any
// datagrams that arrived before the format was known.
func (f *flow) enableFEC(spec FECSpec, window time.Duration) error {
	coder, err := newCoder(spec.Coder, spec.K)
	if err != nil {
		return err
	}
	rx := newFECRx(spec.K, coder, window,
		func(p []byte) {
			if trace := f.c.cfg.lossyTrace; trace != nil {
				trace("receive", p, time.Now())
			}
			select {
			case f.in <- p:
			default: // receiver too slow: drop, as UDP would
			}
		},
		func() { f.c.fecRecov.Add(1) }, func(n int) { f.c.fecLost.Add(uint64(n)) }) // #nosec G115 -- n > 0
	rx.unordered = spec.Unordered
	f.fmu.Lock()
	f.tx, f.rx = newFECTx(spec.K, coder), rx
	f.fmu.Unlock()
	f.c.fecFlows.Add(1)
	return nil
}

// resolve ends the waiting state once the device's verdict is known.
func (f *flow) resolve() {
	f.fmu.Lock()
	f.waiting = false
	pend := f.pending
	f.pending = nil
	f.fmu.Unlock()
	for _, b := range pend {
		f.onDatagram(b)
	}
}

// onDatagram handles a datagram body (flow id already stripped).
func (f *flow) onDatagram(b []byte) {
	if f.dl != nil {
		f.dl.onDatagram(b)
		return
	}
	f.fmu.Lock()
	if f.waiting {
		if len(f.pending) < maxPendingDatagrams {
			f.pending = append(f.pending, append([]byte(nil), b...))
		}
		f.fmu.Unlock()
		return
	}
	rx := f.rx
	f.fmu.Unlock()
	if rx != nil {
		if len(b) > 0 && b[0] == fecKindData {
			if trace := f.c.cfg.lossyTrace; trace != nil && len(b) >= 8 {
				trace("arrival", b[8:], time.Now())
			}
			f.c.dgRecv.Add(1)
		}
		rx.frame(b)
		return
	}
	f.c.dgRecv.Add(1)
	select {
	case f.in <- b:
	default: // receiver too slow: drop, as UDP would
	}
}

func (f *flow) Recv(ctx context.Context) ([]byte, error) {
	select {
	case p := <-f.in:
		if f.metered && !f.delivery.service.Load() {
			f.c.count(false, len(p)) // client to service, once, after FEC repair
		}
		return p, nil
	case <-f.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *flow) Close() error {
	f.c.fmu.Lock()
	_, ok := f.c.flows[f.id]
	delete(f.c.flows, f.id)
	f.c.fmu.Unlock()
	f.shut()
	if ok {
		_ = f.c.writeCtrl(Msg{T: MsgFlowClose, FlowID: f.id})
	}
	return nil
}

func (c *Conn) newFlow(id uint64, target string, p Priority) *flow {
	return &flow{c: c, id: id, target: target, in: make(chan []byte, 256), done: make(chan struct{}), prio: p,
		ent: schedEntry{w: p.Weight()}, metered: c.role == identity.RoleDevice}
}

// OpenFlow binds a datagram flow to a UDP target (client side).
func (c *Conn) OpenFlow(ctx context.Context, target string, opts ...FlowOption) (Flow, error) {
	if c.role != identity.RoleClient {
		return nil, errors.New("session: OpenFlow is client side")
	}
	fo, err := buildFlowOpts(opts)
	if err != nil {
		return nil, err
	}
	id := c.nextID.Add(1)
	f := c.newFlow(id, target, fo.prio)
	open := FlowOpen{FlowID: id, Target: target, Rel: RelLossy, Prio: wirePrio(fo.prio), LossPPM: 1000000, LatMs: 20, OvhPPM: 1000000}
	if fo.deadline == nil && fo.fec == nil && fo.lossy == nil {
		fo.lossy = &open
	}
	if fo.deadline != nil {
		open = *fo.deadline
		open.FlowID = id
		open.Target = target
		open.Prio = wirePrio(fo.prio)
		if !validRelParams(open) || fo.fec != nil {
			return nil, &Error{RelUnsupported, "deadline parameters"}
		}
		f.enableDeadline(open)
	}
	if fo.lossy != nil {
		open = *fo.lossy
		open.FlowID = id
		open.Target = target
		open.Prio = wirePrio(fo.prio)
		if !validRelParams(open) || open.LatMs == 0 || fo.deadline != nil || fo.fec != nil {
			return nil, &Error{RelUnsupported, "lossy parameters"}
		}
		f.waiting = true
	}
	if fo.fec != nil {
		return nil, &Error{RelUnsupported, "fixed-k FEC retired; use WithLossy"}
	}
	ch := make(chan FlowResult, 1)
	c.fmu.Lock()
	c.flows[id] = f
	c.waiters[id] = ch
	c.fmu.Unlock()
	undo := func() {
		f.shut()
		c.fmu.Lock()
		delete(c.flows, id)
		delete(c.waiters, id)
		c.fmu.Unlock()
	}
	if err := c.writeCtrl(Msg{T: MsgFlowOpen, FlowOpen: &open}); err != nil {
		undo()
		return nil, err
	}
	select {
	case r := <-ch:
		if !r.OK {
			undo()
			return nil, &Error{r.Code, "flow to " + target}
		}
		if f.dl != nil && r.OK {
			w := r.DlWin
			if w == 0 {
				w = defaultDeadlineWindow
			}
			if w < 256 || w > 65536 {
				undo()
				return nil, &Error{RelUnsupported, "peer window"}
			}
			f.dl.txWindow.Store(w)
		}
		if r.Rel != open.Rel {
			// spec/wire.md section 8.1: a device that does not echo rel does
			// not know the class; close the flow and report it.
			undo()
			_ = c.writeCtrl(Msg{T: MsgFlowClose, FlowID: id})
			return nil, &Error{RelUnsupported, "flow to " + target}
		}
		if fo.lossy != nil {
			coder := "cauchy"
			if open.FEC != nil && open.FEC.Coder != "" {
				coder = open.FEC.Coder
			}
			if r.FEC == nil || r.FEC.Coder != coder || r.FEC.Unordered != (open.FEC != nil && open.FEC.Unordered) {
				undo()
				_ = c.writeCtrl(Msg{T: MsgFlowClose, FlowID: id})
				return nil, &Error{RelUnsupported, "lossy coder"}
			}
			f.enableLossy(open)
			f.resolve()
		}
		return f, nil
	case <-ctx.Done():
		undo()
		return nil, ctx.Err()
	case <-c.done:
		return nil, net.ErrClosed
	}
}

// FlowRequest is an authorised FlowOpen waiting for the device's decision.
type FlowRequest struct {
	Target   string
	c        *Conn
	id       uint64
	prio     Priority
	deadline *FlowOpen
	lossy    *FlowOpen
	once     sync.Once
}

// Accept confirms the flow and returns it.
func (r *FlowRequest) Accept() (Flow, error) {
	var f *flow
	var err error
	r.once.Do(func() {
		f = r.c.newFlow(r.id, r.Target, r.prio)
		res := &FlowResult{FlowID: r.id, OK: true, Rel: RelLossy}
		if r.deadline != nil {
			local := *r.deadline
			local.DlWin = defaultDeadlineWindow
			f.enableDeadline(local)
			peerWin := r.deadline.DlWin
			if peerWin == 0 {
				peerWin = defaultDeadlineWindow
			}
			f.dl.txWindow.Store(peerWin)
			res.Rel = RelDeadline
			res.DlTr = r.deadline.DlTr
			res.DlWin = defaultDeadlineWindow
		}
		if r.lossy != nil {
			f.enableLossy(*r.lossy)
			res.FEC = &FECSpec{Coder: "cauchy", Unordered: r.lossy.FEC != nil && r.lossy.FEC.Unordered}
			if r.lossy.FEC != nil && r.lossy.FEC.Coder != "" {
				res.FEC.Coder = r.lossy.FEC.Coder
			}
		}
		r.c.fmu.Lock()
		delete(r.c.pendingFlows, r.id)
		r.c.flows[r.id] = f
		r.c.fmu.Unlock()
		err = r.c.writeCtrl(Msg{T: MsgFlowResult, FlowResult: res})
	})
	if f == nil {
		return nil, errors.New("session: flow request already answered")
	}
	return f, err
}

// Reject refuses the flow.
func (r *FlowRequest) Reject(code ErrorCode) error {
	err := errors.New("session: flow request already answered")
	r.once.Do(func() {
		r.c.fmu.Lock()
		delete(r.c.pendingFlows, r.id)
		r.c.fmu.Unlock()
		err = r.c.writeCtrl(Msg{T: MsgFlowResult, FlowResult: &FlowResult{FlowID: r.id, Code: code}})
	})
	return err
}

func (c *Conn) handleFlowOpen(o FlowOpen) {
	deny := func(code ErrorCode) {
		_ = c.writeCtrl(Msg{T: MsgFlowResult, FlowResult: &FlowResult{FlowID: o.FlowID, Code: code}})
	}
	proto, ok := c.service(o.Target)
	if !ok {
		deny(TargetDenied)
		return
	}
	if code := admitRel(o, proto); code != OK {
		deny(code)
		return
	}
	// Flow ids are QUIC varints (62 bits). An id that does not fit could not
	// be addressed by datagrams, and one already open or still awaiting the
	// application's decision must not be reused: a second request would
	// replace the first in c.flows.
	c.fmu.Lock()
	_, open := c.flows[o.FlowID]
	_, pend := c.pendingFlows[o.FlowID]
	n := len(c.flows) + len(c.pendingFlows)
	okID := o.FlowID != 0 && o.FlowID < maxFlowID && !open && !pend && n < maxFlows
	if okID {
		c.pendingFlows[o.FlowID] = struct{}{}
	}
	c.fmu.Unlock()
	if !okID {
		deny(LimitExceeded)
		return
	}
	req := &FlowRequest{Target: o.Target, c: c, id: o.FlowID, prio: peerPrio(o.Prio)}
	if o.Rel == RelDeadline {
		req.deadline = &o
	}
	if o.Rel == RelLossy {
		if o.LossPPM == 0 {
			o.LossPPM = 1000000
		}
		if o.LatMs == 0 {
			o.LatMs = 20
		}
		req.lossy = &o
	}
	select {
	case c.flowReqs <- req:
	default:
		c.fmu.Lock()
		delete(c.pendingFlows, o.FlowID)
		c.fmu.Unlock()
		deny(LimitExceeded)
	}
}

// AcceptFlow returns the next authorised flow request (device side).
func (c *Conn) AcceptFlow(ctx context.Context) (*FlowRequest, error) {
	for {
		select {
		case r := <-c.flowReqs:
			if !c.granted(r.Target) { // shrunk away while queued
				_ = r.Reject(TargetDenied)
				continue
			}
			return r, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.done:
			return nil, net.ErrClosed
		}
	}
}

func (c *Conn) datagramLoop() {
	for {
		p, err := c.q.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		id, n, err := readVarint(p)
		if err != nil {
			continue
		}
		if id == 0 { // the kick: dropped, never counted as data
			c.kicksRecv.Add(1)
			continue
		}
		c.fmu.Lock()
		f := c.flows[id]
		c.fmu.Unlock()
		if f == nil {
			continue
		}
		f.onDatagram(p[n:])
	}
}

// admitRel is the single seam for reliability classes on the device
// (spec/wire.md section 8.1, reliability.md section 2): it returns OK or
// RelUnsupported. The Deadline task replaces relImplemented; nothing else
// here changes. Parameters are validated for every class even when the class
// is not implemented, so a malformed request is never half accepted.
func admitRel(o FlowOpen, proto string) ErrorCode {
	if proto != ProtoUDP || !validRelParams(o) || !relImplemented(o.Rel) {
		return RelUnsupported
	}
	return OK
}

// relImplemented lists the classes this build serves.
func relImplemented(rel string) bool { return rel == RelLossy || rel == RelDeadline }

// validRelParams checks the fields of reliability.md sections 5.1 and 6.1:
// a class carries only its own parameters and they are in range.
func validRelParams(o FlowOpen) bool {
	switch o.Rel {
	case RelDeadline:
		if o.LossPPM != 0 || o.LatMs != 0 || o.OvhPPM != 0 || o.FEC != nil {
			return false
		}
		switch o.DlTr {
		case "", "auto", "stream", "datagram":
		default:
			return false
		}
		return o.DlMs >= 10 && o.DlMs <= 60000 && (o.DlWin == 0 || (o.DlWin >= 256 && o.DlWin <= 65536))
	case RelLossy:
		return o.DlMs == 0 && o.DlTr == "" && o.DlWin == 0 && o.LossPPM <= 1_000_000 && o.OvhPPM <= 1_000_000 && (o.LatMs == 0 || (o.LatMs <= 1000 && o.LossPPM > 0 && (o.FEC == nil || o.FEC.Coder == "" || o.FEC.Coder == "cauchy" || o.FEC.Coder == "rlc")))
	}
	return false // unknown class
}
