package pqcstream

import (
	"io"
	"time"
)

// NegotiateClient is the client half of NegotiateServer: wait for the
// device's proposal, accept it, and run the hybrid handshake. When the
// device makes no proposal (older firmware) the bytes already read are
// replayed and the raw stream is returned.
//
// Kept outside pqc_stream.go so that file stays a byte-for-byte copy of the
// device's (see drift_test.go).
func NegotiateClient(raw io.ReadWriteCloser, timeout time.Duration) (io.ReadWriteCloser, bool, error) {
	cancelDeadline := setReadDeadline(raw, timeout)
	resp, ok, err := peekExpected(raw, PQCProposal)
	if !ok {
		cancelDeadline()
		return NewFallbackStream(raw, resp), false, err
	}
	if _, err := raw.Write(PQCAccept); err != nil {
		cancelDeadline()
		return raw, false, err
	}
	leftovers := resp[len(PQCProposal):]
	// The server's handshake message is a blocking read too: keep the
	// deadline until the handshake is done (as NegotiateServer does).
	secured, err := NewPQCStream(NewFallbackStream(raw, leftovers), false)
	cancelDeadline()
	return secured, true, err
}
