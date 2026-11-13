package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// FECParams enables forward error correction on a datagram flow: after
// every Group data datagrams the sender emits one parity datagram, and the
// receiver rebuilds one lost datagram per group.
type FECParams struct {
	// Group is the number of data datagrams per parity datagram, 2..16.
	// Overhead is 1/Group extra datagrams.
	Group int
	// Coder names a registered Coder; empty means "xor". Both ends must
	// have it registered, otherwise the flow runs without FEC.
	Coder string
	// Window is how long the receiver holds a gap open waiting for a
	// late datagram or the parity datagram before giving up on it and
	// delivering the rest. Local setting, not negotiated. Default 20 ms.
	Window time.Duration
}

const (
	minFECGroup = 2
	maxFECGroup = 16
	// fecHdr is kind(1) + group(4) + index(1) + k(1).
	fecHdr = 7
	// fecMaxAhead bounds receiver state: a datagram this many groups past
	// the head makes the receiver give up on older gaps.
	fecMaxAhead = 32
)

// Datagram kinds inside an FEC flow (wire.md section 8a).
const (
	fecKindData   = 0
	fecKindParity = 1
)

// FECSpec is the negotiated form of FECParams carried in flow_open and
// echoed in flow_result.
type FECSpec struct {
	K         int    `cbor:"-"` // local test/helper configuration; never negotiated
	Unordered bool   `cbor:"unordered,omitempty"`
	Coder     string `cbor:"coder,omitempty"`
}

func (p *FECParams) validate() error {
	if p.Group < minFECGroup || p.Group > maxFECGroup {
		return fmt.Errorf("session: FEC group %d outside %d..%d", p.Group, minFECGroup, maxFECGroup)
	}
	if p.Coder == "" {
		p.Coder = "xor"
	}
	if _, err := newCoder(p.Coder, p.Group); err != nil {
		return err
	}
	return nil
}

// ErrUnrecoverable is returned by a Coder when too many shards are missing.
var ErrUnrecoverable = errors.New("session: fec: too many shards missing")

// Coder is the erasure code behind an FEC flow. All shards passed to one
// call have the same length; the framing layer pads and length-prefixes the
// datagrams. The built-in "xor" coder produces one parity shard and so
// repairs one loss per group. A Reed-Solomon implementation (several parity
// shards) plugs in through RegisterCoder without wire changes: parity
// datagrams already carry their shard index.
type Coder interface {
	// Parity is the number of parity shards produced for one group.
	Parity() int
	// Encode returns Parity() shards for the data shards.
	Encode(data [][]byte) ([][]byte, error)
	// Reconstruct fills the nil entries of data. parity has Parity()
	// entries, nil where the parity shard was not received. It returns
	// ErrUnrecoverable if the missing shards exceed what parity covers.
	Reconstruct(data, parity [][]byte) error
}

// CoderFactory builds a Coder for groups of k data shards.
type CoderFactory func(k int) (Coder, error)

var (
	coderMu sync.RWMutex
	coders  = map[string]CoderFactory{"xor": func(int) (Coder, error) { return xorCoder{}, nil }}
)

// RegisterCoder makes a Coder available to FECParams.Coder. Names must match
// on both ends. It panics on a duplicate name, like database/sql.Register.
func RegisterCoder(name string, f CoderFactory) {
	coderMu.Lock()
	defer coderMu.Unlock()
	if _, dup := coders[name]; dup || name == "" || f == nil {
		panic("session: bad or duplicate fec coder " + name)
	}
	coders[name] = f
}

func newCoder(name string, k int) (Coder, error) {
	coderMu.RLock()
	f := coders[name]
	coderMu.RUnlock()
	if f == nil {
		return nil, fmt.Errorf("session: unknown fec coder %q", name)
	}
	return f(k)
}

type xorCoder struct{}

func (xorCoder) Parity() int { return 1 }

func (xorCoder) Encode(data [][]byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("session: fec: no shards")
	}
	p := make([]byte, len(data[0]))
	for _, d := range data {
		if len(d) != len(p) {
			return nil, errors.New("session: fec: unequal shards")
		}
		for i, b := range d {
			p[i] ^= b
		}
	}
	return [][]byte{p}, nil
}

func (xorCoder) Reconstruct(data, parity [][]byte) error {
	missing := -1
	for i, d := range data {
		if d != nil {
			continue
		}
		if missing >= 0 {
			return ErrUnrecoverable
		}
		missing = i
	}
	if missing < 0 {
		return nil
	}
	if len(parity) == 0 || parity[0] == nil {
		return ErrUnrecoverable
	}
	out := append([]byte(nil), parity[0]...)
	for i, d := range data {
		if i == missing {
			continue
		}
		if len(d) != len(out) {
			return errors.New("session: fec: unequal shards")
		}
		for j, b := range d {
			out[j] ^= b
		}
	}
	data[missing] = out
	return nil
}

// shard frames a payload for the coder: 2-byte length then the bytes.
func shard(p []byte) []byte {
	s := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(s, uint16(len(p))) // #nosec G115 -- datagrams are far below 64 KiB
	copy(s[2:], p)
	return s
}

func pad(s []byte, n int) []byte {
	if len(s) >= n {
		return s
	}
	out := make([]byte, n)
	copy(out, s)
	return out
}

// payload extracts the datagram from a (possibly padded) shard.
func payload(s []byte) ([]byte, bool) {
	if len(s) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(s))
	if 2+n > len(s) {
		return nil, false
	}
	return s[2 : 2+n], true
}

// fecTx is the sending half of an FEC flow.
type fecTx struct {
	mu         sync.Mutex
	k          int
	coder      Coder
	group      uint32
	shards     [][]byte
	control    *lossyControl
	onNotice   func()
	flushTimer *time.Timer
	closed     bool
	rlcSources [][]byte
	rlcRatio   float64
	rlcKey     uint16
}

func newFECTx(k int, c Coder) *fecTx { return &fecTx{k: k, coder: c, shards: make([][]byte, 0, k)} }

// send transmits p as a data datagram through tx, then, when the group is
// complete, its parity datagrams. The data datagram goes out immediately so
// FEC adds no latency to it.
func (t *fecTx) send(id uint64, p []byte, tx func([]byte) error, parityTx func()) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.coder.(rlcCoder); ok {
		return t.sendRLC(id, p, tx, parityTx)
	}
	if t.control != nil {
		t.control.recordData(len(p))
		if len(t.shards) == 0 {
			var unmet bool
			if _, ok := t.coder.(*cauchyCoder); ok {
				var m int
				t.k, m, unmet = t.control.chooseMDS(len(p))
				if t.k > 0 {
					t.coder, _ = newCauchy(t.k, m)
				}
			} else {
				t.k, unmet = t.control.choose(len(p))
			}
			if t.control.notice(unmet) && t.onNotice != nil {
				t.onNotice()
			}
		}
	}
	b := appendVarint(make([]byte, 0, len(p)+12), id)
	b = append(b, fecKindData)
	b = binary.BigEndian.AppendUint32(b, t.group)
	b = append(b, byte(len(t.shards)), byte(t.k))
	if _, ok := t.coder.(*cauchyCoder); ok {
		b = append(b, byte(t.coder.Parity()))
	}
	if err := tx(append(b, p...)); err != nil {
		return err
	}
	if t.k == 0 {
		t.group++
		return nil
	}
	t.shards = append(t.shards, shard(p))
	if len(t.shards) < t.k {
		if t.control != nil {
			if t.flushTimer != nil {
				t.flushTimer.Stop()
			}
			g := t.group
			delay := min(20*time.Millisecond, time.Duration(t.control.open.LatMs)*time.Millisecond/4)
			t.flushTimer = time.AfterFunc(delay, func() {
				t.mu.Lock()
				defer t.mu.Unlock()
				if !t.closed && t.group == g && len(t.shards) > 0 {
					t.flush(id, tx, parityTx, true)
				}
			})
		}
		return nil
	}
	t.flush(id, tx, parityTx, false)
	return nil
}

// flush shortens a paused group with virtual zero symbols, preserving the
// immutable coding dimensions already advertised by its source packets.
func (t *fecTx) flush(id uint64, tx func([]byte) error, parityTx func(), partial bool) {
	if t.flushTimer != nil {
		t.flushTimer.Stop()
	}
	actual := len(t.shards)
	if partial {
		if _, ok := t.coder.(*cauchyCoder); !ok {
			return
		}
		for len(t.shards) < t.k {
			t.shards = append(t.shards, []byte{0, 0})
		}
	}
	size := 0
	for _, s := range t.shards {
		size = max(size, len(s))
	}
	for i := range t.shards {
		t.shards[i] = pad(t.shards[i], size)
	}
	par, err := t.coder.Encode(t.shards)
	g := t.group
	t.group++
	t.shards = t.shards[:0]
	if err != nil {
		return // data already sent; a missing parity only costs protection
	}
	for j, s := range par {
		pb := appendVarint(make([]byte, 0, len(s)+12), id)
		kind := byte(fecKindParity)
		if partial {
			kind = 2
		}
		pb = append(pb, kind)
		pb = binary.BigEndian.AppendUint32(pb, g)
		pb = append(pb, byte(j), byte(t.k))
		if _, ok := t.coder.(*cauchyCoder); ok {
			pb = append(pb, byte(t.coder.Parity()))
		}
		if partial {
			pb = append(pb, byte(actual))
		}
		frame := append(pb, s...)
		if j > 0 && t.control != nil && !partial && t.control.burst > 1.5 {
			remaining := time.Duration(t.control.open.LatMs)*time.Millisecond - time.Duration(t.k-1)*t.control.interval - 10*time.Millisecond
			gap := min(time.Duration(t.control.burst)*t.control.interval, max(0, remaining)/time.Duration(max(1, len(par)-1)))
			if gap > 0 {
				time.AfterFunc(time.Duration(j)*gap, func() {
					t.mu.Lock()
					defer t.mu.Unlock()
					if !t.closed && t.control.allowParity(len(s)) && tx(frame) == nil {
						parityTx()
					}
				})
				continue
			}
		}
		if t.control != nil && !t.control.allowParity(len(s)) {
			continue
		}
		if tx(frame) == nil {
			parityTx()
		}
	}
}

// fecRx is the receiving half. It delivers datagrams in sequence, rebuilds
// a single missing datagram per group from parity, and gives up on a gap
// after the reorder window.
type fecRx struct {
	mu        sync.Mutex
	k         int
	coder     Coder
	window    time.Duration
	out       func([]byte)
	onRecover func()
	onLost    func(n int)

	groups       map[uint32]*fecGroup
	nextG        uint32
	nextI        int
	timer        *time.Timer
	armed        bool
	armG         uint32
	armI         int
	closed       bool
	unordered    bool
	stats        FlowStats
	rawRun       uint64
	rlc          *rlcDecoder
	rlcOriginal  map[uint32]bool
	rlcDelivered map[uint32]bool
}

type fecGroup struct {
	data      [][]byte
	parity    [][]byte
	k         int
	seen      time.Time
	arrived   []time.Time
	parityAt  time.Time
	coder     Coder
	repaired  []bool
	delivered []bool
	actual    int // source count after an authenticated partial-close repair
}

func newFECRx(k int, c Coder, window time.Duration, out func([]byte), onRecover func(), onLost func(int)) *fecRx {
	if window <= 0 {
		window = defaultFECWindow
	}
	r := &fecRx{k: k, coder: c, window: window, out: out, onRecover: onRecover, onLost: onLost, groups: map[uint32]*fecGroup{}}
	return r
}

func (r *fecRx) close() {
	r.mu.Lock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
}

func (r *fecRx) group(g uint32, k int) *fecGroup {
	x := r.groups[g]
	if x == nil {
		x = &fecGroup{data: make([][]byte, max(k, 1)), parity: make([][]byte, r.coder.Parity()), k: k, seen: time.Now(), arrived: make([]time.Time, max(k, 1))}
		r.groups[g] = x
	}
	return x
}

// admit reports whether group g can be stored, resynchronising if the
// sender is far ahead of us (a long outage).
func (r *fecRx) admit(g uint32) bool {
	d := int32(g - r.nextG) // wrap-safe distance
	if d < 0 {
		return false // already delivered or skipped
	}
	if d > fecMaxAhead {
		r.resync(g - fecMaxAhead)
	}
	return true
}

// resync gives up on everything before group to in O(len(groups)). A peer
// can send any 32-bit group number, so skipping group by group would let one
// datagram pin a CPU for billions of iterations under mu.
func (r *fecRx) resync(to uint32) {
	span := int64(int32(to - r.nextG)) // groups being abandoned, > 0
	lost := span
	for g, x := range r.groups {
		if int64(int32(g-r.nextG)) < span {
			lost += int64(len(x.data) - 1)
			if g == r.nextG {
				lost -= int64(r.nextI)
			}
		}
	}
	for g, x := range r.groups {
		if int64(int32(g-r.nextG)) >= span {
			continue // stays
		}
		from := 0
		if g == r.nextG {
			from = r.nextI
		}
		for _, d := range x.data[from:] {
			if d != nil {
				lost-- // present but abandoned: not counted as lost, as skip() did
			}
		}
		delete(r.groups, g)
	}
	r.onLost(int(lost))
	r.stats.Observed += uint64(lost)
	r.stats.LostRaw += uint64(lost)
	r.stats.LostFinal += uint64(lost)
	r.nextG, r.nextI = to, 0
}

// frame handles one datagram body (after the flow id).
func (r *fecRx) frame(b []byte) {
	if _, ok := r.coder.(rlcCoder); ok {
		r.frameRLC(b)
		return
	}
	if len(b) < fecHdr {
		return
	}
	kind, g, idx := b[0], binary.BigEndian.Uint32(b[1:5]), int(b[5])
	k := int(b[6])
	partial := kind == 2
	actual := k
	if partial {
		if _, ok := r.coder.(*cauchyCoder); !ok || len(b) < 9 || k < 2 || k > 64 || b[8] < 1 || int(b[8]) >= k {
			return
		}
		actual = int(b[8])
		kind = fecKindParity
	}
	if (k != 0 && k < 2) || (kind == fecKindData && idx >= max(k, 1)) || (kind == fecKindParity && (k == 0 || idx >= 64)) || kind > fecKindParity {
		return
	}
	header := fecHdr
	coder := r.coder
	if _, ok := r.coder.(*cauchyCoder); ok {
		if len(b) < 8 || k > 64 || int(b[7]) < 1 || int(b[7]) > 64 {
			return
		}
		if k > 0 {
			var err error
			coder, err = newCauchy(k, int(b[7]))
			if err != nil {
				return
			}
		}
		header = 8
	}
	if kind == fecKindParity && idx >= coder.Parity() {
		return
	}
	if partial {
		header++
	}
	body := b[header:]
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.admit(g) {
		return
	}
	x := r.group(g, k)
	if x.coder == nil {
		x.coder = coder
		x.repaired = make([]bool, max(k, 1))
		x.delivered = make([]bool, max(k, 1))
		x.parity = make([][]byte, coder.Parity())
	}
	if x.k != k || x.coder.Parity() != coder.Parity() {
		return
	}
	if partial {
		if (x.actual != 0 && x.actual != actual) || r.nextG == g && r.nextI > actual {
			return
		}
		if x.actual == 0 {
			for i := actual; i < k; i++ {
				if x.data[i] != nil {
					return
				}
			}
		}
		x.actual = actual
		for i := actual; i < k; i++ {
			x.data[i] = make([]byte, len(body))
		}
	}
	switch kind {
	case fecKindData:
		if x.data[idx] != nil {
			return
		}
		x.data[idx] = shard(body)
		x.arrived[idx] = time.Now()
		r.stats.Rx++
	case fecKindParity:
		if idx >= len(x.parity) || x.parity[idx] != nil {
			return
		}
		x.parity[idx] = append([]byte(nil), body...)
		if x.parityAt.IsZero() {
			x.parityAt = time.Now()
		}
	default:
		return
	}
	if r.unordered {
		r.recover(x)
		for i := 0; i < len(x.data); i++ {
			if x.actual > 0 && i >= x.actual {
				break
			}
			if x.data[i] == nil || x.delivered[i] {
				continue
			}
			if p, ok := payload(x.data[i]); ok {
				r.out(append([]byte(nil), p...))
				x.delivered[i] = true
			}
		}
	}
	r.drain()
}

// drain delivers everything deliverable and arms or stops the gap timer.
// Caller holds mu.
func (r *fecRx) drain() {
	for {
		x := r.groups[r.nextG]
		if x != nil && x.actual > 0 && r.nextI == x.actual {
			delete(r.groups, r.nextG)
			r.nextG++
			r.nextI = 0
			continue
		}
		if x == nil || x.data[r.nextI] == nil {
			if x != nil && r.recover(x) {
				continue
			}
			break
		}
		if !r.unordered {
			if p, ok := payload(x.data[r.nextI]); ok {
				r.out(append([]byte(nil), p...))
			}
		}
		r.advance()
	}
	r.rearm()
}

func (r *fecRx) advance() {
	x := r.groups[r.nextG]
	r.stats.Observed++
	if x.data[r.nextI] == nil || (len(x.repaired) > r.nextI && x.repaired[r.nextI]) {
		r.stats.LostRaw++
		r.rawLoss()
	} else {
		r.rawRun = 0
	}
	r.nextI++
	if r.nextI == len(r.groups[r.nextG].data) {
		delete(r.groups, r.nextG)
		r.nextG++
		r.nextI = 0
	}
}

// recover tries to rebuild the missing data shards of x from parity.
func (r *fecRx) recover(x *fecGroup) bool {
	size, have := 0, 0
	for _, p := range x.parity {
		if p != nil {
			size = len(p)
			have++
		}
	}
	if have == 0 {
		return false
	}
	missing := 0
	data := make([][]byte, len(x.data))
	for i, d := range x.data {
		if d == nil {
			missing++
			continue
		}
		data[i] = pad(d, size)
	}
	if missing == 0 || missing > x.coder.Parity() {
		return false
	}
	if err := x.coder.Reconstruct(data, x.parity); err != nil {
		return false
	}
	n := 0
	for i := range x.data {
		if x.data[i] == nil && data[i] != nil {
			x.data[i] = data[i]
			x.repaired[i] = true
			n++
			r.onRecover()
		}
	}
	return n > 0
}

// skip gives up on the datagram at the head position.
func (r *fecRx) skip() {
	x := r.groups[r.nextG]
	if x == nil {
		// Nothing of this group ever arrived: all its remaining datagrams are lost.
		r.onLost(1)
		r.stats.LostRaw++
		r.stats.Observed++
		r.rawLoss()
		r.stats.LostFinal++
		r.nextG++
		r.nextI = 0
		return
	}
	if x.data[r.nextI] == nil {
		r.onLost(1)
		r.stats.LostFinal++
	}
	r.advance()
}

// rearm manages the gap timer: it runs while delivery is blocked behind a
// missing datagram that later datagrams prove was sent.
func (r *fecRx) rearm() {
	blocked := false
	for g := range r.groups {
		if x := r.groups[g]; g != r.nextG || x.anyAfter(r.nextI) {
			blocked = true
			break
		}
	}
	if !blocked {
		if r.armed && r.timer != nil {
			r.timer.Stop()
		}
		r.armed = false
		return
	}
	if r.armed && r.armG == r.nextG && r.armI == r.nextI {
		return
	}
	r.armed, r.armG, r.armI = true, r.nextG, r.nextI
	if r.timer == nil {
		r.timer = time.AfterFunc(r.gapDelay(), r.expire)
	} else {
		r.timer.Reset(r.gapDelay())
	}
}

// anyAfter reports evidence, from datagrams after position i or from a
// parity datagram, that the group's datagram at i was sent.
func (x *fecGroup) anyAfter(i int) bool {
	for _, d := range x.data[i:] {
		if d != nil {
			return true
		}
	}
	for _, p := range x.parity {
		if p != nil {
			return true
		}
	}
	return false
}

func (r *fecRx) gapDelay() time.Duration {
	first := time.Now()
	for g, x := range r.groups {
		if g != r.nextG {
			if x.seen.Before(first) {
				first = x.seen
			}
			continue
		}
		if !x.parityAt.IsZero() && x.parityAt.Before(first) {
			first = x.parityAt
		}
		for _, at := range x.arrived[r.nextI:] {
			if !at.IsZero() && at.Before(first) {
				first = at
			}
		}
	}
	return max(0, time.Until(first.Add(r.window)))
}

func (r *fecRx) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.armed {
		return
	}
	if r.armG != r.nextG || r.armI != r.nextI {
		r.armed = false
		r.rearm()
		return
	}
	r.armed = false
	r.skip()
	// Groups wholly missing in front of the next one seen are gone too;
	// waiting a window for each would make a long outage recover slowly.
	for len(r.groups) > 0 && r.groups[r.nextG] == nil {
		r.skip()
	}
	r.drain()
}
