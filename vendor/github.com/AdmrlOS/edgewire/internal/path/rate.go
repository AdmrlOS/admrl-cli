package path

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// RateConn is a token bucket on egress and another on ingress, both at the
// grant's limits.mbps. Egress writes block until tokens are available so
// quic-go's pacer and congestion controller see back-pressure instead of
// silent drops. Ingress cannot push back on the sender, so packets beyond the
// budget are dropped: without it a peer (or anyone able to reach the path)
// could make the device decrypt and process traffic at line rate regardless
// of the plan the session was granted.
type RateConn struct {
	PathConn
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
	done   chan struct{}

	rmu     sync.Mutex
	rtokens float64
	rlast   time.Time
	dropped atomic.Uint64
}

// NewRate limits c to mbps megabits per second. mbps <= 0 returns c as is.
func NewRate(c PathConn, mbps int) PathConn {
	if mbps <= 0 {
		return c
	}
	rate := float64(mbps) * 1e6 / 8
	burst := rate / 100 // 10 ms
	if burst < 16*1024 {
		burst = 16 * 1024
	}
	return &RateConn{PathConn: c, rate: rate, burst: burst, tokens: burst, last: time.Now(), done: make(chan struct{}),
		rtokens: burst, rlast: time.Now()}
}

func (r *RateConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if err := r.wait(len(b)); err != nil {
		return 0, err
	}
	return r.PathConn.WriteTo(b, a)
}

func (r *RateConn) wait(n int) error {
	// GSO super-packets must pay for every segment before the socket send.
	if n > int(r.burst) {
		for n > 0 {
			chunk := min(n, int(r.burst))
			if err := r.wait(chunk); err != nil {
				return err
			}
			n -= chunk
		}
		return nil
	}
	need := float64(n)
	for {
		r.mu.Lock()
		// Serialize closure with token admission, including the ready-credit
		// path and timer wakeups. Writes admitted before Close may finish;
		// Close must not wait for a potentially blocked socket write.
		select {
		case <-r.done:
			r.mu.Unlock()
			return net.ErrClosed
		default:
		}
		now := time.Now()
		r.tokens += now.Sub(r.last).Seconds() * r.rate
		if r.tokens > r.burst {
			r.tokens = r.burst
		}
		r.last = now
		if r.tokens >= need {
			r.tokens -= need
			r.mu.Unlock()
			break
		}
		wait := time.Duration((need - r.tokens) / r.rate * float64(time.Second))
		if wait < time.Nanosecond {
			wait = time.Nanosecond
		}
		r.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-r.done:
			t.Stop()
			return net.ErrClosed
		}
	}
	return nil
}

func (r *RateConn) Close() error {
	r.mu.Lock()
	select {
	case <-r.done:
	default:
		close(r.done)
	}
	r.mu.Unlock()
	return r.PathConn.Close()
}

// ReadFrom returns the next packet that fits the ingress budget; packets
// beyond it are discarded (see IngressDropped).
func (r *RateConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := r.PathConn.ReadFrom(b)
		if err != nil {
			return n, a, err
		}
		if r.admit(float64(n)) {
			return n, a, nil
		}
		r.dropped.Add(1)
	}
}

// admit takes n bytes from the ingress bucket if available. Unlike egress,
// an oversize packet gets no debt allowance: the bucket is at least 16 KiB,
// well above any datagram QUIC sends.
func (r *RateConn) admit(n float64) bool {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	now := time.Now()
	r.rtokens += now.Sub(r.rlast).Seconds() * r.rate
	if r.rtokens > r.burst {
		r.rtokens = r.burst
	}
	r.rlast = now
	if r.rtokens < n {
		return false
	}
	r.rtokens -= n
	return true
}

// IngressDropped is the number of received packets discarded for exceeding
// the ingress rate.
func (r *RateConn) IngressDropped() uint64 { return r.dropped.Load() }
