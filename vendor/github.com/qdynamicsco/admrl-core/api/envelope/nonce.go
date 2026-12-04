package envelope

import (
	"sync"
	"time"
)

// MaxNonces bounds a NonceSet.
const MaxNonces = 4096

// NonceSet remembers the nonces of accepted envelopes until each one's
// statement expires (plus Skew), at most MaxNonces of them; when full, the
// expired ones go first and then the oldest. Safe for concurrent use; the
// zero value is ready.
type NonceSet struct {
	mu    sync.Mutex
	until map[[NonceSize]byte]int64
	order [][NonceSize]byte // insertion order, same keys as until
}

// Add records the nonce of an opened statement. It returns ErrReplay when
// the nonce is held and not yet expired at now, ErrMalformed for a nonce of
// the wrong size; nothing is recorded then.
func (s *NonceSet) Add(st *Statement, now time.Time) error {
	if st == nil || len(st.Nonce) != NonceSize {
		return ErrMalformed
	}
	var k [NonceSize]byte
	copy(k[:], st.Nonce)
	t := now.Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = map[[NonceSize]byte]int64{}
	}
	if u, ok := s.until[k]; ok {
		if u >= t {
			return ErrReplay
		}
		s.prune(t) // drops k with the other expired entries
	}
	if len(s.order) >= MaxNonces {
		s.prune(t)
	}
	if len(s.order) >= MaxNonces {
		delete(s.until, s.order[0])
		s.order = s.order[1:]
	}
	s.until[k] = st.Expires + Skew
	s.order = append(s.order, k)
	return nil
}

// Len is the number of nonces held.
func (s *NonceSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.order)
}

// prune drops the entries expired at t.
func (s *NonceSet) prune(t int64) {
	keep := s.order[:0]
	for _, k := range s.order {
		if s.until[k] >= t {
			keep = append(keep, k)
		} else {
			delete(s.until, k)
		}
	}
	clear(s.order[len(keep):])
	s.order = keep
}
