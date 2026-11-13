package session

import (
	"context"
	"io"
)

// MessageFlow preserves one complete message per Read/Write. A short Read
// returns io.ErrShortBuffer without consuming the message.
type MessageFlow interface {
	Flow
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	MaxMessageSize() int
}

func (f *flow) MaxMessageSize() int {
	if f.dl != nil && f.dl.open.DlTr == "datagram" {
		return f.dl.dgMax()
	}
	if f.tx != nil && f.tx.control != nil {
		if _, ok := f.tx.coder.(rlcCoder); ok {
			return int(f.c.deadlineDatagramLimit()) - len(appendVarint(nil, f.id)) - 12
		}
		return int(f.c.deadlineDatagramLimit()) - len(appendVarint(nil, f.id)) - 11 // 9-byte partial repair header plus the symbol length prefix
	}
	return MaxMessage
}
func (f *flow) Write(b []byte) (int, error) {
	if err := f.Send(b); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (f *flow) Read(b []byte) (int, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()
	if f.readPending == nil {
		p, err := f.Recv(context.Background())
		if err != nil {
			return 0, err
		}
		f.readPending = p
	}
	if len(b) < len(f.readPending) {
		return 0, io.ErrShortBuffer
	}
	n := copy(b, f.readPending)
	f.readPending = nil
	return n, nil
}
