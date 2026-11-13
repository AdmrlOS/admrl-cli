package session

import (
	"encoding/binary"
	"time"
)

func (t *fecTx) sendRLC(id uint64, p []byte, tx func([]byte) error, parityTx func()) error {
	c := t.control
	c.recordData(len(p))
	b := appendVarint(nil, id)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint32(b, t.group)
	if err := tx(append(b, p...)); err != nil {
		return err
	}
	t.rlcSources = append(t.rlcSources, shard(p))
	w := min(64, max(1, int((time.Duration(c.open.LatMs)*time.Millisecond-10*time.Millisecond)/max(time.Millisecond, c.interval))))
	if len(t.rlcSources) > w {
		t.rlcSources = t.rlcSources[len(t.rlcSources)-w:]
	}
	t.group++
	k, m, unmet := c.chooseMDS(len(p))
	if c.notice(unmet) && t.onNotice != nil {
		t.onNotice()
	}
	if k == 0 {
		return nil
	}
	t.rlcRatio += float64(m) / float64(k)
	for t.rlcRatio >= 1 {
		t.rlcRatio--
		repair := rlcRepair(t.rlcSources, t.rlcKey)
		b := appendVarint(nil, id)
		b = append(b, 1)
		b = binary.BigEndian.AppendUint32(b, t.group-uint32(len(t.rlcSources)))
		b = append(b, byte(len(t.rlcSources)))
		b = binary.BigEndian.AppendUint16(b, t.rlcKey)
		b = binary.BigEndian.AppendUint16(b, uint16(len(repair)))
		t.rlcKey++
		if c.allowParity(len(repair)) && tx(append(b, repair...)) == nil {
			parityTx()
		}
	}
	return nil
}

func (r *fecRx) frameRLC(b []byte) {
	if len(b) < 5 || b[0] > 1 {
		return
	}
	id := binary.BigEndian.Uint32(b[1:5])
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if r.rlc == nil {
		r.rlc = newRLCDecoder(64)
		r.rlcOriginal = map[uint32]bool{}
		r.rlcDelivered = map[uint32]bool{}
	}
	if b[0] == 0 {
		if len(b) > 65540 {
			return
		}
		if int32(id-r.nextG) < 0 {
			return
		}
		if int32(id-r.nextG) > 128 {
			return
		}
		if r.rlc.known[id] == nil {
			r.stats.Rx++
			r.rlcOriginal[id] = true
		}
		r.rlc.source(id, shard(b[5:]))
	} else {
		if len(b) < 10 || b[5] < 1 || b[5] > 64 || int32(id+uint32(b[5])-1-r.nextG) > 128 || int(binary.BigEndian.Uint16(b[8:10])) != len(b)-10 {
			return
		}
		if r.rlc.repair(id, int(b[5]), binary.BigEndian.Uint16(b[6:8]), b[10:]) != nil {
			return
		}
	}
	if r.unordered {
		for id, s := range r.rlc.known {
			if int32(id-r.nextG) < 0 || r.rlcDelivered[id] {
				continue
			}
			if p, ok := payload(s); ok {
				r.out(append([]byte(nil), p...))
				r.rlcDelivered[id] = true
			}
		}
	}
	r.drainRLC()
}
func (r *fecRx) drainRLC() {
	for {
		s := r.rlc.known[r.nextG]
		if s == nil {
			break
		}
		p, ok := payload(s)
		if !ok {
			break
		}
		if !r.unordered {
			r.out(append([]byte(nil), p...))
		}
		delete(r.rlcDelivered, r.nextG)
		r.stats.Observed++
		if !r.rlcOriginal[r.nextG] {
			r.stats.LostRaw++
			r.rawLoss()
			r.onRecover()
		} else {
			r.rawRun = 0
		}
		delete(r.rlcOriginal, r.nextG)
		r.nextG++
	}
	for id := range r.rlcDelivered {
		if int32(id-r.nextG) < 0 {
			delete(r.rlcDelivered, id)
		}
	}
	for id := range r.rlcOriginal {
		if int32(r.nextG-id) > 64 {
			delete(r.rlcOriginal, id)
		}
	}
	if r.rlc.started && int32(r.rlc.newest-r.nextG) >= 0 {
		if !r.armed {
			r.armed = true
			r.timer = time.AfterFunc(r.window, func() {
				r.mu.Lock()
				defer r.mu.Unlock()
				if r.closed {
					return
				}
				r.armed = false
				for int32(r.rlc.newest-r.nextG) >= 0 && r.rlc.known[r.nextG] == nil {
					r.stats.Observed++
					r.stats.LostRaw++
					r.stats.LostFinal++
					r.rawLoss()
					r.onLost(1)
					r.nextG++
				}
				r.drainRLC()
			})
		}
	} else if r.timer != nil {
		r.timer.Stop()
		r.armed = false
	}
}
