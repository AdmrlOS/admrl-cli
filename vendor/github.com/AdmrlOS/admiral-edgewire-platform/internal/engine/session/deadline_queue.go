package session

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/AdmrlOS/quic-go"
)

type deadlinePacket struct {
	body     []byte
	until    time.Time
	priority Priority
	done     <-chan struct{}
	complete func(error)
}
type deadlineSendQueue struct {
	bandwidth   BandwidthEstimate // set before the first admission
	once        sync.Once
	mu          sync.Mutex
	packets     []deadlinePacket
	wake        chan struct{}
	queuedBytes int
	credit      [numPriorities]int
	rateBuckets [10]struct {
		tick  int64
		bytes int
	}
}

// capacity and recordSent require q.mu. Ten 100 ms buckets estimate the
// trailing-second send rate; one packet is the cold-start minimum.
func (q *deadlineSendQueue) capacity(now time.Time) int {
	tick := now.UnixMilli() / 100
	bytes := 0
	for _, b := range q.rateBuckets {
		if tick >= b.tick && tick-b.tick < 10 {
			bytes += b.bytes
		}
	}
	return max(1200, bytes)
}
func (q *deadlineSendQueue) recordSent(now time.Time, n int) {
	tick := now.UnixMilli() / 100
	b := &q.rateBuckets[tick%10]
	if b.tick != tick {
		b.tick = tick
		b.bytes = 0
	}
	b.bytes += n
}

func (c *Conn) queueDeadline(b []byte, until time.Time, priority Priority, done <-chan struct{}, complete func(error)) bool {
	q := &c.dlQueue
	q.once.Do(func() { q.wake = make(chan struct{}, 1); go c.sendDeadlinePackets() })
	q.mu.Lock()
	if len(q.packets) >= 4096 || q.queuedBytes+len(b) > q.capacity(time.Now()) || (!until.IsZero() && !q.bandwidthAllows(q.bandwidth, len(b), time.Until(until))) {
		q.mu.Unlock()
		return false
	}
	q.packets = append(q.packets, deadlinePacket{b, until, priority, done, complete})
	q.queuedBytes += len(b)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// sendQueuedDatagram preserves Lossy's synchronous error/metering boundary,
// while the only SendDatagram caller remains the connection queue worker.
func (c *Conn) sendQueuedDatagram(b []byte, priority Priority, done <-chan struct{}, until time.Time) error {
	result := make(chan error, 1)
	if !c.queueDeadline(append([]byte(nil), b...), until, priority, done, func(err error) { result <- err }) {
		c.sched.dgDropped.Add(1)
		return errBudget
	}
	select {
	case err := <-result:
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			c.sched.dgDropped.Add(1)
			return errBudget
		}
		return err
	case <-done:
		return net.ErrClosed
	case <-c.done:
		return net.ErrClosed
	}
}
func (c *Conn) sendDeadlinePackets() {
	c.sendDeadlinePacketsWith(func(b []byte, until time.Time) error {
		var outcome func(quic.DatagramOutcome)
		id, n, err := readVarint(b)
		if err == nil && len(b) > n && b[n] == dlDataKind {
			data, err := parseDeadlineData(b[n:])
			c.fmu.Lock()
			f := c.flows[id]
			c.fmu.Unlock()
			if err == nil && f != nil && f.dl != nil {
				d := f.dl
				d.mu.Lock()
				p := d.pending[data.ID]
				if p != nil {
					p.inTransport = true
				}
				var terminal *deadlineTerminal
				if p != nil {
					terminal = p.message.terminal
				}
				d.mu.Unlock()
				if p != nil {
					outcome = func(v quic.DatagramOutcome) {
						if v == quic.DatagramPacketized {
							d.markTransmitted(terminal)
						}
						if trace := c.cfg.deadlineTrace; trace != nil {
							stage := "discarded"
							if v == quic.DatagramPacketized {
								stage = "packetize"
							} else if v == quic.DatagramExpired {
								stage = "expired"
							}
							trace(stage, data.Body, time.Now())
						}
						d.mu.Lock()
						p.inTransport = false
						p.next = time.Now().Add(p.interval)
						d.mu.Unlock()
						if v == quic.DatagramExpired {
							d.terminal(terminal, deadlineExpired)
						}
					}
				}
			}
		}
		if trace := c.cfg.lossyTrace; trace != nil && n+8 <= len(b) {
			c.fmu.Lock()
			f := c.flows[id]
			c.fmu.Unlock()
			if f != nil && f.tx != nil && b[n] == fecKindData {
				body := append([]byte(nil), b[n+8:]...)
				trace("admit", body, time.Now())
				previous := outcome
				outcome = func(v quic.DatagramOutcome) {
					if previous != nil {
						previous(v)
					}
					stage := "discarded"
					if v == quic.DatagramPacketized {
						stage = "packetize"
					} else if v == quic.DatagramExpired {
						stage = "expired"
					}
					trace(stage, body, time.Now())
				}
			}
		}
		err = c.q.SendDatagramDeadline(c.q.Context(), b, until, outcome)
		if trace := c.cfg.deadlineTrace; trace != nil && n < len(b) && b[n] == dlDataKind {
			if data, parseErr := parseDeadlineData(b[n:]); parseErr == nil {
				trace("admit", data.Body, time.Now())
			}
		}
		return err
	})
}

func (c *Conn) sendDeadlinePacketsWith(send func([]byte, time.Time) error) {
	q := &c.dlQueue
	var entries [numPriorities]schedEntry
	for p := range entries {
		entries[p].w = Priority(p).Weight()
	}
	for {
		q.mu.Lock()
		sort.SliceStable(q.packets, func(i, j int) bool {
			a, b := q.packets[i], q.packets[j]

			if a.until.IsZero() {
				return !b.until.IsZero()
			}
			if b.until.IsZero() {
				return false
			}
			return a.until.Before(b.until)
		})
		if len(q.packets) == 0 {
			q.mu.Unlock()
			select {
			case <-c.done:
				return
			case <-q.wake:
				continue
			}
		}
		// Weighted byte rounds use the same priorities and weights as streams;
		// EDF breaks ties within each class, never strict-priority starvation.
		pick := -1
		for pick < 0 {
			for i, p := range q.packets {
				if q.credit[p.priority] > 0 {
					pick = i
					break
				}
			}
			if pick < 0 {
				for p := range q.credit {
					q.credit[p] = Priority(p).Weight() * 1200
				}
			}
		}
		p := q.packets[pick]
		q.credit[p.priority] -= len(p.body)
		q.packets = append(q.packets[:pick], q.packets[pick+1:]...)
		q.queuedBytes -= len(p.body)
		q.mu.Unlock()
		select {
		case <-p.done:
			if p.complete != nil {
				p.complete(net.ErrClosed)
			}
			continue
		default:
		}
		if !p.until.IsZero() && !time.Now().Before(p.until) {
			if p.complete != nil {
				p.complete(os.ErrDeadlineExceeded)
			}
			continue
		}
		var err error
		if c.sched != nil {
			// Lossy already holds a flow ticket across this queue; Deadline
			// enters here, so charge its actual frames in the same domain.
			id, n, parseErr := readVarint(p.body)
			entry := &entries[p.priority]
			c.fmu.Lock()
			if f := c.flows[id]; f != nil {
				entry = &f.ent
			}
			c.fmu.Unlock()
			if !p.until.IsZero() && parseErr == nil && len(p.body) > n && p.body[n] == dlDataKind {
				err = c.sched.reserve(entry, deadlineWireBytes(len(p.body)-n-9), p.done, p.until)
			}
			if c.sched.bandwidth == nil && parseErr == nil && len(p.body) > n && p.body[n] == dlDataKind {
				t := c.sched.begin(entry)
				for left := len(p.body); left > 0; {
					var g int
					g, err = c.sched.acquire(&t, left, p.done, p.until, 0)
					if err != nil {
						break
					}
					left -= g
				}
				if err == nil {
					err = c.sched.pace(len(p.body), p.done, p.until)
				}
				t.end()
			} else if p.until.IsZero() {
				err = c.sched.pace(len(p.body), p.done, p.until)
			}
		}
		if err == nil {
			err = send(p.body, p.until)
		}
		if err == nil {
			q.mu.Lock()
			q.recordSent(time.Now(), len(p.body))
			q.mu.Unlock()
			c.dgSent.Add(1)
		}
		if p.complete != nil {
			p.complete(err)
		}
	}
}
