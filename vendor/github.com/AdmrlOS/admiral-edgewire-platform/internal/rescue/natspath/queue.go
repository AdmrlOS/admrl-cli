package natspath

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"net"
	"os"
	"sync"
	"time"
)

// queueConn is a PacketConn whose inbound packets are pushed with Deliver and
// whose outbound packets go to send. It backs the NATS path.
type queueConn struct {
	in     chan []byte
	send   func([]byte) error
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	rd     time.Time
	wake   chan struct{}
	events chan path.Event
	info   path.Info
}

func newQueueConn(send func([]byte) error, info path.Info) *queueConn {
	return &queueConn{in: make(chan []byte, 1024), send: send, done: make(chan struct{}),
		wake: make(chan struct{}), events: make(chan path.Event, 16), info: info}
}

// Deliver queues an inbound packet; it is dropped when the queue is full,
// which QUIC treats as ordinary loss.
func (q *queueConn) Deliver(p []byte) {
	select {
	case q.in <- append([]byte(nil), p...):
	default:
	}
}

func (q *queueConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		q.mu.Lock()
		rd, wake := q.rd, q.wake
		q.mu.Unlock()
		var timer <-chan time.Time
		var t *time.Timer
		if !rd.IsZero() {
			d := time.Until(rd)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			timer = t.C
		}
		select {
		case p := <-q.in:
			stop(t)
			return copy(b, p), path.VirtualRemote(), nil
		case <-q.done:
			stop(t)
			return 0, nil, net.ErrClosed
		case <-timer:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake: // deadline changed; re-evaluate
			stop(t)
		}
	}
}

func (q *queueConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-q.done:
		return 0, net.ErrClosed
	default:
	}
	if err := q.send(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (q *queueConn) Close() error {
	q.once.Do(func() { close(q.done); close(q.events) })
	return nil
}

func (q *queueConn) LocalAddr() net.Addr { return path.VirtualLocal() }

func (q *queueConn) SetDeadline(t time.Time) error { return q.SetReadDeadline(t) }

func (q *queueConn) SetReadDeadline(t time.Time) error {
	q.mu.Lock()
	q.rd = t
	close(q.wake)
	q.wake = make(chan struct{})
	q.mu.Unlock()
	return nil
}

func (q *queueConn) SetWriteDeadline(time.Time) error { return nil }
func (q *queueConn) Path() path.Info                  { return q.info }
func (q *queueConn) Events() <-chan path.Event        { return q.events }

func stop(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}
