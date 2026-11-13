package edgewire

import (
	"context"
	"time"
)

// recoverConn retains the original connection as a stable handle; replacement
// owns its own pool reference. Reliable UDP deliberately does not rebind.
func (c *Conn) recoverConn(wait bool) (*Conn, error) {
	if err := c.state(); err == ErrClosed {
		return nil, err
	}
	c.recoveryMu.Lock()
	if c.replacement != nil {
		n := c.replacement
		c.recoveryMu.Unlock()
		return n, nil
	}
	if c.recoveryErr != nil {
		err := c.recoveryErr
		c.recoveryMu.Unlock()
		return nil, err
	}
	if c.state() != ErrSessionLost {
		c.recoveryMu.Unlock()
		return nil, nil
	}
	if c.recovering == nil {
		c.recovering = make(chan struct{})
		go c.rebind()
	}
	done := c.recovering
	c.recoveryMu.Unlock()
	if !wait {
		return nil, nil
	}
	c.mu.Lock()
	rd := c.rd
	c.mu.Unlock()
	var timeout <-chan time.Time
	var timer *time.Timer
	if !rd.IsZero() {
		timer = time.NewTimer(max(time.Until(rd), 0))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-done:
		c.recoveryMu.Lock()
		defer c.recoveryMu.Unlock()
		return c.replacement, c.recoveryErr
	case <-c.done:
		return nil, ErrClosed
	case <-timeout:
		return nil, ErrTimeout
	}
}
func (c *Conn) rebind() {
	ctx, cancel := context.WithTimeout(c.p.client.ctx, 30*time.Second)
	defer cancel()
	go func() {
		select {
		case <-c.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	c.p.stop()
	var replacement *Conn
	for ctx.Err() == nil {
		n, err := c.p.client.Open(ctx, c.o)
		if err == nil {
			replacement = n
			break
		}
		if !IsRetryable(err) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	c.mu.Lock()
	closed := c.closed
	rd, wd := c.rd, c.wd
	c.mu.Unlock()
	if replacement != nil {
		if closed {
			replacement.Close()
			replacement = nil
		} else {
			replacement.SetReadDeadline(rd)
			replacement.SetWriteDeadline(wd)
		}
	}
	c.recoveryMu.Lock()
	c.replacement = replacement
	if replacement == nil {
		c.recoveryErr = ErrSessionLost
	}
	close(c.recovering)
	c.recoveryMu.Unlock()
}
