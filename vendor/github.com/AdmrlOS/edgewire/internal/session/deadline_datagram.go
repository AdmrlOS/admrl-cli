package session

import (
	"errors"
	"time"

	"github.com/AdmrlOS/quic-go"
)

var deadlineLimitProbe = make([]byte, 65536)

// quic-go rejects this impossible-size
// frame before Add, without sending or allocating an internal queue slot.
func (c *Conn) deadlineDatagramLimit() int64 {
	var size *quic.DatagramTooLargeError
	if errors.As(c.q.SendDatagram(deadlineLimitProbe), &size) {
		return size.MaxDatagramPayloadSize
	}
	return 0
}

type deadlinePending struct {
	message     deadlineMessage
	id          uint32
	next        time.Time
	interval    time.Duration
	sent        bool
	resolved    chan struct{}
	queued      bool
	inTransport bool
}

func (d *deadlineFlow) dgMax() int { return int(d.dgLimit.Load()) - len(appendVarint(nil, d.f.id)) - 9 }

func (d *deadlineFlow) datagram(m deadlineMessage) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.next-d.low >= d.txWindow.Load() {
		if len(d.waiting) >= 4096 {
			d.terminal(m.terminal, deadlineExpired)
			return
		}
		d.waiting = append(d.waiting, m)
		return
	}
	id := d.next
	d.next++
	stats := d.f.c.q.ConnectionStats()
	rto := deadlineRTO(stats.SmoothedRTT, stats.MeanDeviation)
	d.pending[id] = &deadlinePending{message: m, id: id, interval: rto, resolved: make(chan struct{})}
	d.transmit(d.pending[id], time.Now())
}

// resolve cancels all library-queued copies before releasing the window slot.
func (d *deadlineFlow) resolve(id uint32) {
	if p := d.pending[id]; p != nil {
		if p.resolved != nil {
			close(p.resolved)
		}
		delete(d.pending, id)
	}
}
func (d *deadlineFlow) advance() {
	for d.low != d.next && d.pending[d.low] == nil {
		d.low++
	}
}
func (d *deadlineFlow) transmit(p *deadlinePending, now time.Time) {
	if !now.Before(p.message.until) || len(p.message.body) > d.dgMax() {
		d.resolve(p.id)
		d.terminal(p.message.terminal, deadlineExpired)
		d.advance()
		return
	}
	if p.queued {
		return
	}
	b := deadlineData{ID: p.id, Low: d.low, Body: p.message.body}.appendTo(appendVarint(nil, d.f.id))
	// Queue admission is deadline-aware; the one connection sender alone enters
	// quic-go's expiry-aware queue with the original message deadline.
	if d.f.c.queueDeadline(b, p.message.until, d.f.prio, p.resolved, func(err error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		p.queued = false
		if err != nil {
			p.inTransport = false
		}
		// A successful copy cannot retry while inTransport. Preserve a
		// packetization callback that ran before SendDatagram returned.
		p.next = maxTime(p.next, time.Now().Add(p.interval))
		if err == nil && !p.sent {
			p.sent = true
			if d.f.metered {
				d.f.c.count(true, len(p.message.body))
			}
		}
		var size *quic.DatagramTooLargeError
		if errors.As(err, &size) {
			d.dgLimit.Store(size.MaxDatagramPayloadSize)
		}
	}) {
		p.queued = true
		p.next = now.Add(p.interval)
	}
}
func (d *deadlineFlow) tick(now time.Time) {
	d.mu.Lock()
	stats := d.f.c.q.ConnectionStats()
	for _, p := range d.pending {
		if !now.Before(p.message.until) || len(p.message.body) > d.dgMax() {
			d.resolve(p.id)
			d.terminal(p.message.terminal, deadlineExpired)
			continue
		}
		if !p.queued && !p.inTransport && !now.Before(p.next) && p.message.until.Sub(now) >= stats.SmoothedRTT/2 {
			previous := p.interval
			p.interval = min(p.interval*3/2, time.Minute)
			d.transmit(p, now)
			if !p.queued {
				p.interval = previous
			}
		}
	}
	d.advance()
	waiting := d.waiting
	d.waiting = nil
	d.mu.Unlock()
	for _, m := range waiting {
		if now.Before(m.until) {
			d.datagram(m)
		} else {
			d.terminal(m.terminal, deadlineExpired)
		}
	}
}
func (d *deadlineFlow) onDatagram(b []byte) {
	if len(b) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch b[0] {
	case dlAckKind:
		a, err := parseDeadlineAck(b, d.txWindow.Load())
		if err != nil || deadlineAhead(a.Cum, d.next) {
			return
		}
		for id := range d.pending {
			if a.covers(id) {
				d.terminal(d.pending[id].message.terminal, deadlineAcknowledged)
				d.resolve(id)
			}
		}
		d.advance()
	case dlDataKind:
		data, err := parseDeadlineData(b)
		if err != nil || d.open.DlTr == "stream" {
			return
		}
		if len(d.f.in) == cap(d.f.in) {
			return
		} // leave unacknowledged for a retry
		gap := data.ID != d.rx.ack().Cum
		fresh := d.rx.receive(data.ID, data.Low)
		if fresh {
			if trace := d.f.c.cfg.deadlineTrace; trace != nil {
				trace("receive", data.Body, time.Now())
			}
			select {
			case d.f.in <- append([]byte(nil), data.Body...):
				d.f.c.dlDelivered.Add(1)
			default:
			}
		}
		now := time.Now()
		if !d.ackPending {
			d.ackDue = now.Add(5 * time.Millisecond)
		}
		d.ackPending = true
		d.ackCount++
		if d.ackCount >= 2 || gap || !fresh {
			d.ackDue = now
		}
		time.AfterFunc(max(time.Until(d.ackDue), time.Until(d.lastAck.Add(time.Millisecond))), func() { d.ack(time.Now()) })
	}
}
func (d *deadlineFlow) ack(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.f.done:
		return
	default:
	}
	if !d.ackPending || now.Before(d.ackDue) || now.Sub(d.lastAck) < time.Millisecond {
		return
	}
	b, _ := d.rx.ack().appendTo(appendVarint(nil, d.f.id))
	if !d.f.c.queueDeadline(b, time.Time{}, Critical, d.f.done, nil) {
		time.AfterFunc(time.Millisecond, func() { d.ack(time.Now()) })
		return
	}
	d.ackPending = false
	d.ackCount = 0
	d.lastAck = now
}
