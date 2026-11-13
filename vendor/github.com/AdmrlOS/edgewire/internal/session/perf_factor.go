package session

import (
	"encoding/binary"
	"fmt"
	"os"
	"time"
)

func factorLossyTrace(stage string, body []byte, at time.Time) {
	if len(body) < 16 {
		return
	}
	seq := binary.BigEndian.Uint64(body[:8])
	if seq >= 1980 {
		return
	}
	fmt.Fprintf(os.Stderr, "FACTOR_LOSSY ns=%d stage=%s size=%d seq=%d sent_ns=%d\n", at.UnixNano(), stage, len(body), seq, binary.BigEndian.Uint64(body[8:16]))
}

var factorTracing = os.Getenv("EW_FACTOR_TRACE") != ""

// perfLatencyMode is process-local diagnostic control, fixed at construction.
func (s *sched) perfLatencyMode() {
	switch os.Getenv("EW_FACTOR_MODE") {
	case "off":
		s.bulkPolicy = BulkFirst
	case "on":
		s.forceLatency = true
	}
}
