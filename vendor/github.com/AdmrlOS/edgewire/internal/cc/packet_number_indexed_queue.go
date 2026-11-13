// Adapted from apernet/hysteria ca8fbd874fd6ca82413948de6dc5924405e103e1.
// Copyright 2023 Toby. MIT license: LICENSE.hysteria.
package cc

// packetNumberIndexedQueue retains only present entries, never packet-number
// holes. Sends are ordered; removals and lookups may be arbitrarily reordered.
// Like the sampler, it is owned by the connection's single event goroutine.
// Missing transport retirement notifications can still retain live entries.
type packetNumberIndexedQueue[T any] struct {
	entries     map[int64]*packetQueueEntry[T]
	first, last *packetQueueEntry[T]
	lastPacket  int64
	highWater   int
	free        *packetQueueEntry[T]
	freeCount   int
}

type packetQueueEntry[T any] struct {
	packet     int64
	entry      T
	prev, next *packetQueueEntry[T]
}

func newPacketNumberIndexedQueue[T any](_ int) *packetNumberIndexedQueue[T] {
	return &packetNumberIndexedQueue[T]{lastPacket: invalidPacketNumber}
}

// Emplace rejects duplicate or out-of-order sends until the queue is empty.
func (p *packetNumberIndexedQueue[T]) Emplace(packetNumber int64, entry *T) bool {
	if packetNumber == invalidPacketNumber || entry == nil || (!p.IsEmpty() && packetNumber <= p.lastPacket) {
		return false
	}
	if p.entries == nil {
		p.entries = make(map[int64]*packetQueueEntry[T])
	}
	e := p.free
	if e == nil {
		e = new(packetQueueEntry[T])
	} else {
		p.free = e.next
		p.freeCount--
	}
	*e = packetQueueEntry[T]{packet: packetNumber, entry: *entry, prev: p.last}
	if p.last != nil {
		p.last.next = e
	} else {
		p.first = e
	}
	p.last = e
	p.lastPacket = packetNumber
	p.entries[packetNumber] = e
	p.highWater = max(p.highWater, len(p.entries))
	return true
}

// GetEntry borrows mutable storage until that packet is removed. Callers must
// finish using it before Remove/RemoveUpTo; removed storage may be reused.
func (p *packetNumberIndexedQueue[T]) GetEntry(packetNumber int64) *T {
	if e := p.entries[packetNumber]; e != nil {
		return &e.entry
	}
	return nil
}

func (p *packetNumberIndexedQueue[T]) Remove(packetNumber int64, f func(T)) bool {
	e := p.entries[packetNumber]
	if e == nil {
		return false
	}
	if f != nil {
		f(e.entry)
	}
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		p.first = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		p.last = e.prev
	}
	delete(p.entries, packetNumber)
	// Borrowed GetEntry pointers expire at removal. Clear payload references
	// before reuse; never move or recycle an entry that is still present.
	*e = packetQueueEntry[T]{next: p.free}
	p.free = e
	p.freeCount++
	// Maps do not shrink on delete. Compact geometrically above a bounded
	// 128-entry cache, avoiding churn on small bursts and empty/small flows.
	if len(p.entries) == 0 {
		if p.highWater > 128 {
			p.entries = nil
		}
		p.lastPacket = invalidPacketNumber
		p.highWater = 0
	} else if len(p.entries) < p.highWater/4 {
		if p.highWater > 128 {
			entries := make(map[int64]*packetQueueEntry[T], len(p.entries))
			for pn, entry := range p.entries {
				entries[pn] = entry
			}
			p.entries = entries
		}
		p.highWater = len(p.entries)
	}
	for p.freeCount > max(128, p.highWater) {
		p.free = p.free.next
		p.freeCount--
	}
	return true
}

// RemoveUpTo removes only entries strictly below an authoritative retirement
// boundary. An ACK or loss for a higher packet is not such a boundary.
func (p *packetNumberIndexedQueue[T]) RemoveUpTo(packetNumber int64) {
	for p.first != nil && p.first.packet < packetNumber {
		p.Remove(p.first.packet, nil)
	}
}

func (p *packetNumberIndexedQueue[T]) IsEmpty() bool               { return len(p.entries) == 0 }
func (p *packetNumberIndexedQueue[T]) NumberOfPresentEntries() int { return len(p.entries) }

// EntrySlotsUsed counts live entry slots, not total retained memory. The map
// and freelist keep bounded small caches and otherwise shrink geometrically.
func (p *packetNumberIndexedQueue[T]) EntrySlotsUsed() int { return len(p.entries) }
func (p *packetNumberIndexedQueue[T]) FirstPacket() int64 {
	if p.first == nil {
		return invalidPacketNumber
	}
	return p.first.packet
}

// LastPacket includes a removed tail until the queue becomes empty.
func (p *packetNumberIndexedQueue[T]) LastPacket() int64 { return p.lastPacket }
