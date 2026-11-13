package session

import (
	"fmt"
)

type rlcCoder struct{}

func (rlcCoder) Parity() int                          { return 1 }
func (rlcCoder) Encode([][]byte) ([][]byte, error)    { return nil, ErrUnrecoverable }
func (rlcCoder) Reconstruct([][]byte, [][]byte) error { return ErrUnrecoverable }
func init()                                           { RegisterCoder("rlc", func(int) (Coder, error) { return rlcCoder{}, nil }) }

// TinyMT32 with the fixed RFC 8682 parameter set. RFC 8681 DT=15 uses
// nonzero low-byte samples, one generator initialized per 16-bit repair key.
type tinyMT [4]uint32

func newTinyMT(seed uint32) *tinyMT {
	s := &tinyMT{seed, 0x8f7011ee, 0xfc78ff1f, 0x3793fdff}
	for i := uint32(1); i < 8; i++ {
		s[i&3] ^= i + 1812433253*(s[(i-1)&3]^(s[(i-1)&3]>>30))
	}
	for i := 0; i < 8; i++ {
		s.step()
	}
	return s
}
func (s *tinyMT) step() {
	x := (s[0] & 0x7fffffff) ^ s[1] ^ s[2]
	x ^= x << 1
	y := s[3] ^ (s[3] >> 1) ^ x
	s[0], s[1], s[2], s[3] = s[1], s[2], x^(y<<10), y
	if y&1 != 0 {
		s[1] ^= 0x8f7011ee
		s[2] ^= 0xfc78ff1f
	}
}
func (s *tinyMT) next() uint32 {
	s.step()
	t := s[0] + (s[2] >> 8)
	v := s[3] ^ t
	if t&1 != 0 {
		v ^= 0x3793fdff
	}
	return v
}
func rlcCoefficients(n int, seed uint16) []byte {
	r := newTinyMT(uint32(seed))
	c := make([]byte, n)
	for i := range c {
		for c[i] == 0 {
			c[i] = byte(r.next())
		}
	}
	return c
}
func rlcRepair(src [][]byte, seed uint16) []byte {
	n := 0
	for _, s := range src {
		n = max(n, len(s))
	}
	out := make([]byte, n)
	c := rlcCoefficients(len(src), seed)
	for i, s := range src {
		for j, b := range s {
			out[j] ^= gfMul(c[i], b)
		}
	}
	return out
}

type rlcEquation struct {
	start       uint32
	coeff, body []byte
}

// rlcDecoder retains at most W known symbols and 2W equations. An equation
// involving a source evicted from the window is discarded, never truncated.
type rlcDecoder struct {
	window  int
	newest  uint32
	started bool
	known   map[uint32][]byte
	eqs     []rlcEquation
}

func newRLCDecoder(w int) *rlcDecoder { return &rlcDecoder{window: w, known: map[uint32][]byte{}} }
func (d *rlcDecoder) advance(id uint32) {
	if !d.started || int32(id-d.newest) > 0 {
		d.newest = id
		d.started = true
	}
	for id := range d.known {
		if int32(d.newest-id) >= int32(d.window) {
			delete(d.known, id)
		}
	}
	keep := d.eqs[:0]
	for _, e := range d.eqs {
		for len(e.coeff) > 0 && e.coeff[0] == 0 {
			e.start++
			e.coeff = e.coeff[1:]
		}
		if len(e.coeff) > 0 && int32(d.newest-e.start) < int32(d.window) {
			keep = append(keep, e)
		}
	}
	d.eqs = keep
}
func (d *rlcDecoder) source(id uint32, s []byte) {
	d.advance(id)
	if int32(d.newest-id) >= int32(d.window) {
		return
	}
	d.known[id] = append([]byte(nil), s...)
	d.solve()
}
func (d *rlcDecoder) repair(start uint32, n int, seed uint16, b []byte) error {
	if n < 1 || n > d.window || n > 64 || len(b) < 2 || len(b) > 65537 {
		return fmt.Errorf("session: RLC invalid repair")
	}
	d.advance(start + uint32(n-1))
	if int32(d.newest-start) >= int32(d.window) {
		return nil
	}
	if len(d.eqs) >= 2*d.window {
		d.eqs = d.eqs[1:]
	}
	d.insert(rlcEquation{start, rlcCoefficients(n, seed), append([]byte(nil), b...)})
	d.propagate()
	return nil
}

// solve substitutes newly known sources into the retained independent basis.
func (d *rlcDecoder) solve() {
	pending := d.eqs
	d.eqs = nil
	for _, e := range pending {
		d.insert(e)
	}
	d.propagate()
}
func (d *rlcDecoder) propagate() {
	for {
		progress := false
		for _, e := range d.eqs {
			single := -1
			for j, c := range e.coeff {
				if c != 0 {
					if single >= 0 {
						single = -2
						break
					}
					single = j
				}
			}
			if single >= 0 {
				id := e.start + uint32(single)
				if d.known[id] == nil {
					d.known[id] = append([]byte(nil), e.body...)
					progress = true
				}
			}
		}
		if !progress {
			return
		}
		pending := d.eqs
		d.eqs = nil
		for _, e := range pending {
			d.insert(e)
		}
	}
}

// insert incrementally reduces one equation against the independent pivots.
func (d *rlcDecoder) insert(e rlcEquation) {
	base := d.newest - uint32(d.window-1)
	coeff := make([]byte, d.window)
	body := append([]byte(nil), e.body...)
	for j, c := range e.coeff {
		if c == 0 {
			continue
		}
		id := e.start + uint32(j)
		if s := d.known[id]; s != nil {
			if len(s) > len(body) {
				return
			}
			for k, b := range s {
				body[k] ^= gfMul(c, b)
			}
		} else {
			offset := int32(id - base)
			if offset < 0 || int(offset) >= len(coeff) {
				return
			}
			coeff[offset] = c
		}
	}
	for _, p := range d.eqs {
		pivot := -1
		for j, c := range p.coeff {
			if c != 0 {
				pivot = int(int32(p.start + uint32(j) - base))
				break
			}
		}
		if pivot < 0 || pivot >= len(coeff) || coeff[pivot] == 0 {
			continue
		}
		factor := coeff[pivot]
		for j, c := range p.coeff {
			offset := int32(p.start + uint32(j) - base)
			if offset >= 0 && int(offset) < len(coeff) {
				coeff[offset] ^= gfMul(factor, c)
			}
		}
		body = pad(body, max(len(body), len(p.body)))
		for j, b := range p.body {
			body[j] ^= gfMul(factor, b)
		}
	}
	pivot := -1
	for j, c := range coeff {
		if c != 0 {
			pivot = j
			break
		}
	}
	if pivot < 0 {
		return
	}
	inv := gfInv(coeff[pivot])
	for j, c := range coeff {
		coeff[j] = gfMul(c, inv)
	}
	for j, b := range body {
		body[j] = gfMul(b, inv)
	}
	for i := range d.eqs {
		p := &d.eqs[i]
		offset := int32(base + uint32(pivot) - p.start)
		if offset < 0 || int(offset) >= len(p.coeff) || p.coeff[offset] == 0 {
			continue
		}
		factor := p.coeff[offset]
		row := make([]byte, d.window)
		for j, c := range p.coeff {
			pos := int32(p.start + uint32(j) - base)
			if pos >= 0 && int(pos) < len(row) {
				row[pos] = c
			}
		}
		for j, c := range coeff {
			row[j] ^= gfMul(factor, c)
		}
		p.start = base
		p.coeff = row
		p.body = pad(p.body, max(len(p.body), len(body)))
		for j, b := range body {
			p.body[j] ^= gfMul(factor, b)
		}
	}
	d.eqs = append(d.eqs, rlcEquation{base, coeff, body})
}
