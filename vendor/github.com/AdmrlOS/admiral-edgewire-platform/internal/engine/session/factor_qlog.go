package session

import (
	"bytes"
	"context"
	"fmt"
	"github.com/AdmrlOS/quic-go/qlog"
	"github.com/AdmrlOS/quic-go/qlogwriter"
	"github.com/AdmrlOS/quic-go/qlogwriter/jsontext"
	"os"
	"strings"
	"sync"
	"time"
)

// Selective synchronous diagnostics avoid writing millions of packet events.
type factorTrace struct{}
type factorRecorder struct{ mu sync.Mutex }

func (*factorTrace) SupportsSchemas(string) bool      { return true }
func (*factorTrace) AddProducer() qlogwriter.Recorder { return &factorRecorder{} }
func (*factorRecorder) Close() error                  { return nil }
func (r *factorRecorder) RecordEvent(ev qlogwriter.Event) {
	name := ev.Name()
	var frames []qlog.Frame
	switch v := ev.(type) {
	case qlog.PacketSent:
		frames = v.Frames
	case qlog.PacketReceived:
		frames = v.Frames
	}
	relevant := strings.Contains(name, "parameters_set")
	for _, f := range frames {
		switch f.Frame.(type) {
		case *qlog.DataBlockedFrame, *qlog.StreamDataBlockedFrame, *qlog.MaxDataFrame, *qlog.MaxStreamDataFrame:
			relevant = true
		}
	}
	if !relevant {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var b bytes.Buffer
	if ev.Encode(jsontext.NewEncoder(&b), time.Now()) != nil {
		return
	}
	body := b.String()
	if strings.Contains(name, "parameters_set") || strings.Contains(body, "data_blocked") || strings.Contains(body, "max_data") || strings.Contains(body, "max_stream_data") {
		fmt.Fprintf(os.Stderr, "FACTOR_FC ns=%d name=%s data=%s\n", time.Now().UnixNano(), name, body)
	}
}
func factorConnectionTracer(ctx context.Context, client bool, id qlog.ConnectionID) qlogwriter.Trace {
	if factorTracing {
		return &factorTrace{}
	}
	return qlog.DefaultConnectionTracer(ctx, client, id)
}
