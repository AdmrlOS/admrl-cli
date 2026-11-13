package session

import (
	"encoding/binary"
	"errors"
)

const (
	dlDataKind            = 2
	dlAckKind             = 3
	defaultDeadlineWindow = 4096
)

var errDeadlineFrame = errors.New("session: malformed deadline frame")

// Sequence comparisons are valid within the negotiated window, always < 2^31.
func deadlineAhead(a, b uint32) bool { return int32(a-b) > 0 }

type deadlineData struct {
	ID, Low uint32
	Body    []byte
}

func (d deadlineData) appendTo(b []byte) []byte {
	b = append(b, dlDataKind)
	b = binary.BigEndian.AppendUint32(b, d.ID)
	b = binary.BigEndian.AppendUint32(b, d.Low)
	return append(b, d.Body...)
}
func parseDeadlineData(b []byte) (deadlineData, error) {
	if len(b) < 9 || b[0] != dlDataKind {
		return deadlineData{}, errDeadlineFrame
	}
	return deadlineData{binary.BigEndian.Uint32(b[1:5]), binary.BigEndian.Uint32(b[5:9]), b[9:]}, nil
}

type deadlineRange struct{ Start, Len uint32 }
type deadlineAck struct {
	Cum    uint32
	Ranges []deadlineRange
}

func (a deadlineAck) appendTo(b []byte) ([]byte, error) {
	if !a.valid(65536) {
		return nil, errDeadlineFrame
	}
	b = append(b, dlAckKind)
	b = binary.BigEndian.AppendUint32(b, a.Cum)
	b = append(b, byte(len(a.Ranges)))
	for _, r := range a.Ranges {
		b = appendVarint(b, uint64(r.Start))
		b = appendVarint(b, uint64(r.Len))
	}
	return b, nil
}
func (a deadlineAck) valid(w uint32) bool {
	if len(a.Ranges) > 16 {
		return false
	}
	var end uint64
	for _, r := range a.Ranges {
		e := uint64(r.Start) + uint64(r.Len)
		if r.Start == 0 || r.Len == 0 || uint64(r.Start) < end || e > uint64(w) {
			return false
		}
		end = e
	}
	return true
}
func parseDeadlineAck(b []byte, w uint32) (deadlineAck, error) {
	if len(b) < 6 || b[0] != dlAckKind || b[5] > 16 {
		return deadlineAck{}, errDeadlineFrame
	}
	a := deadlineAck{Cum: binary.BigEndian.Uint32(b[1:5])}
	count := int(b[5])
	b = b[6:]
	for i := 0; i < count; i++ {
		s, n, err := readVarint(b)
		if err != nil {
			return a, errDeadlineFrame
		}
		b = b[n:]
		l, n, err := readVarint(b)
		if err != nil || s > 65536 || l > 65536 {
			return a, errDeadlineFrame
		}
		b = b[n:]
		a.Ranges = append(a.Ranges, deadlineRange{uint32(s), uint32(l)})
	}
	if len(b) != 0 || !a.valid(w) {
		return a, errDeadlineFrame
	}
	return a, nil
}
func (a deadlineAck) covers(id uint32) bool {
	if deadlineAhead(a.Cum, id) {
		return true
	}
	off := id - a.Cum
	for _, r := range a.Ranges {
		if off >= r.Start && off-r.Start < r.Len {
			return true
		}
	}
	return false
}

// Circular bitmap: advancing low clears exactly the slots leaving the window.
// The caller serializes access to the per-direction receiver.
type deadlineWindow struct {
	base, size uint32
	// head maps base to a bitmap slot; id % size aliases across uint32 wrap
	// when the negotiated size does not divide 2^32.
	head uint32
	bits []uint64
}

func newDeadlineWindow(w uint32) *deadlineWindow {
	return &deadlineWindow{size: w, bits: make([]uint64, (w+63)/64)}
}
func (w *deadlineWindow) set(id uint32, on bool) {
	i := (w.head + (id - w.base)) % w.size
	mask := uint64(1) << (i % 64)
	if on {
		w.bits[i/64] |= mask
	} else {
		w.bits[i/64] &= ^mask
	}
}
func (w *deadlineWindow) has(id uint32) bool {
	i := (w.head + (id - w.base)) % w.size
	return w.bits[i/64]&(uint64(1)<<(i%64)) != 0
}
func (w *deadlineWindow) receive(id, low uint32) bool {
	if deadlineAhead(low, w.base) {
		delta := low - w.base
		if delta >= w.size {
			clear(w.bits)
		} else {
			for i := uint32(0); i < delta; i++ {
				w.set(w.base+i, false)
			}
		}
		w.head = (w.head + delta) % w.size
		w.base = low
	}
	if id-w.base >= w.size || w.has(id) {
		return false
	}
	w.set(id, true)
	return true
}
func (w *deadlineWindow) ack() deadlineAck {
	a := deadlineAck{Cum: w.base}
	i := uint32(0)
	for i < w.size && w.has(w.base+i) {
		i++
		a.Cum++
	}
	for i < w.size {
		if !w.has(w.base + i) {
			i++
			continue
		}
		start := i
		for i < w.size && w.has(w.base+i) {
			i++
		}
		a.Ranges = append(a.Ranges, deadlineRange{w.base + start - a.Cum, i - start})
	}
	if len(a.Ranges) > 16 {
		a.Ranges = a.Ranges[len(a.Ranges)-16:]
	}
	return a
}
