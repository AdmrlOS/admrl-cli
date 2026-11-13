package session

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// MaxMessage is the largest message frame payload (spec/wire.md section 7.2):
// the largest UDP payload.
const MaxMessage = 65507

// ErrMessageTooLarge is returned by SendMessage for a payload above
// MaxMessage; nothing is sent or counted.
var ErrMessageTooLarge = &Error{Code: MessageTooLarge, Reason: "message above 65507 bytes"}

// MessageStream is a mode 1 stream (spec/wire.md section 7.2): ordered,
// lossless messages with preserved boundaries. Both ends of a stream opened
// with WithMessageMode implement it (assert from net.Conn, or use
// OpenMessageStream). Raw Read/Write on it fail.
type MessageStream interface {
	// SendMessage submits one message; it blocks while the stream is
	// congested (backpressure, never a drop).
	SendMessage(p []byte) error
	// RecvMessage returns the next message, io.EOF after the peer's FIN.
	// A frame above MaxMessage resets the stream with MESSAGE_TOO_LARGE.
	RecvMessage() ([]byte, error)
	CloseWrite() error
	Close() error
}

// MsgStream implements MessageStream on top of Stream.
type MsgStream struct {
	*Stream
	rmu sync.Mutex
	br  *bufio.Reader
	wmu sync.Mutex
}

func newMsgStream(s *Stream) *MsgStream {
	s.msg = true
	return &MsgStream{Stream: s}
}

var errRawOnMessage = errors.New("session: message stream: use SendMessage/RecvMessage")

func (m *MsgStream) Read([]byte) (int, error)  { return 0, errRawOnMessage }
func (m *MsgStream) Write([]byte) (int, error) { return 0, errRawOnMessage }

// SendMessage writes varint length || payload as one scheduled write, so
// frames of concurrent senders never interleave.
func (m *MsgStream) SendMessage(p []byte) error {
	if len(p) > MaxMessage {
		return ErrMessageTooLarge
	}
	if err := m.ack(); err != nil {
		return err
	}
	buf := appendVarint(make([]byte, 0, len(p)+4), uint64(len(p)))
	buf = append(buf, p...)
	m.wmu.Lock()
	defer m.wmu.Unlock()
	n, err := m.c.sched.write(&m.ent, m.prio, buf, m.qs.Write, m.done, m.writeDeadline)
	if err == nil && n == len(buf) && m.metered {
		m.c.count(true, len(p)) // payload only, once, at submission
	}
	return streamErr(err)
}

// RecvMessage implements MessageStream.
func (m *MsgStream) RecvMessage() ([]byte, error) {
	m.rmu.Lock()
	defer m.rmu.Unlock()
	if err := m.ack(); err != nil {
		return nil, err
	}
	if m.br == nil {
		m.br = bufio.NewReaderSize(rawReader{m.qs}, 4096)
	}
	n, err := readVarintFrom(m.br)
	if err != nil {
		return nil, streamErr(err)
	}
	if n > MaxMessage {
		m.abort(MessageTooLarge)
		return nil, &Error{Code: MessageTooLarge, Reason: "peer sent a frame above 65507 bytes"}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(m.br, p); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, streamErr(err)
	}
	if m.metered && !m.delivery.service.Load() {
		m.c.count(false, len(p)) // client to service, delivered once
	}
	return p, nil
}

type rawReader struct{ r io.Reader }

func (r rawReader) Read(b []byte) (int, error) { return r.r.Read(b) }

func readVarintFrom(br io.ByteReader) (uint64, error) {
	b0, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	n := 1 << (b0 >> 6)
	v := uint64(b0 & 0x3f)
	for i := 1; i < n; i++ {
		b, err := br.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		v = v<<8 | uint64(b)
	}
	return v, nil
}

// OpenMessageStream opens a mode 1 stream to a udp service.
func OpenMessageStream(ctx context.Context, s Session, target string, opts ...StreamOption) (MessageStream, error) {
	c, err := s.OpenStream(ctx, target, append(opts, WithMessageMode())...)
	if err != nil {
		return nil, err
	}
	ms, ok := c.(MessageStream)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("session: %T is not a message stream", c)
	}
	return ms, nil
}

var _ net.Conn = (*MsgStream)(nil)
