package quic

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/quic-go/internal/utils"
	"github.com/AdmrlOS/quic-go/internal/utils/ringbuffer"
	"github.com/AdmrlOS/quic-go/internal/wire"
	"github.com/AdmrlOS/quic-go/qlog"
	"github.com/AdmrlOS/quic-go/qlogwriter"
)

const (
	maxDatagramSendQueueLen = 32
	maxDatagramRcvQueueLen  = 128
)

type datagramQueue struct {
	expired   atomic.Uint64
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent      chan struct{} // used to notify Add that a datagram was dequeued

	rcvMx    sync.Mutex
	rcvQueue [][]byte
	rcvd     chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger  utils.Logger
	qlogger qlogwriter.Recorder
}

func newDatagramQueue(hasData func(), logger utils.Logger, qlogger qlogwriter.Recorder) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
		qlogger: qlogger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	return h.AddContext(context.Background(), f, time.Time{})
}

func (h *datagramQueue) AddContext(ctx context.Context, f *wire.DatagramFrame, expiry time.Time) error {
	f.ExpiresAt = expiry
	if !expiry.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, expiry)
		defer cancel()
	}
	h.sendMx.Lock()

	for {
		if err := ctx.Err(); err != nil {
			h.sendMx.Unlock()
			return err
		}
		// don't queue frames after the connection is closed
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return h.closeErr
		default:
		}

		if h.sendQueue.Len() < maxDatagramSendQueueLen {
			h.sendQueue.PushBack(f)
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain any stale notification, so we don't wake up immediately below
		default:
		}
		h.sendMx.Unlock()
		// The queue is full. Wait until a frame is dequeued.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-h.closed:
			return h.closeErr
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	var expired []*wire.DatagramFrame
	defer func() {
		h.sendMx.Unlock()
		for _, f := range expired {
			if f.OnOutcome != nil {
				f.OnOutcome(uint8(DatagramExpired))
			}
		}
	}()
	for !h.sendQueue.Empty() {
		f := h.sendQueue.PeekFront()
		if f.ExpiresAt.IsZero() || time.Now().Before(f.ExpiresAt) {
			return f
		}
		_ = h.sendQueue.PopFront()
		h.expired.Add(1)
		expired = append(expired, f)
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.DatagramDropped{Direction: qlog.DirectionSending, Raw: qlog.RawInfo{Length: len(f.Data), PayloadLength: qlog.OmitLength}, Trigger: "expired"})
		}
		select {
		case h.sent <- struct{}{}:
		default:
		}
	}
	return nil
}

func (h *datagramQueue) Pop() { h.pop(DatagramPacketized) }

func (h *datagramQueue) pop(outcome DatagramOutcome) {
	h.sendMx.Lock()
	f := h.sendQueue.PopFront()
	defer func() {
		h.sendMx.Unlock()
		if f.OnOutcome != nil {
			f.OnOutcome(uint8(outcome))
		}
	}()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	data := make([]byte, len(f.Data))
	copy(data, f.Data)
	var queued bool
	h.rcvMx.Lock()
	if len(h.rcvQueue) < maxDatagramRcvQueueLen {
		h.rcvQueue = append(h.rcvQueue, data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()

	if !queued {
		if h.logger.Debug() {
			h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
		}
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.DatagramDropped{
				Direction: qlog.DirectionReceiving,
				Raw:       qlog.RawInfo{Length: len(f.Data), PayloadLength: qlog.OmitLength},
				Trigger:   "buffer_full",
			})
		}
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	for {
		h.rcvMx.Lock()
		if len(h.rcvQueue) > 0 {
			data := h.rcvQueue[0]
			h.rcvQueue = h.rcvQueue[1:]
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.sendMx.Lock()
	h.closeErr = e
	close(h.closed)
	var discarded []*wire.DatagramFrame
	for !h.sendQueue.Empty() {
		discarded = append(discarded, h.sendQueue.PopFront())
	}
	h.sendMx.Unlock()
	for _, f := range discarded {
		if f.OnOutcome != nil {
			f.OnOutcome(uint8(DatagramDiscarded))
		}
	}
}
