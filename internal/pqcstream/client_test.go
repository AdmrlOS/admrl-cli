package pqcstream

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

// The CLI's client half against the device's server half, both directions.
func TestNegotiateClientAgainstServer(t *testing.T) {
	a, b := net.Pipe()
	type res struct {
		s   io.ReadWriteCloser
		pqc bool
		err error
	}
	srv := make(chan res, 1)
	go func() { s, p, err := NegotiateServer(a, 5*time.Second); srv <- res{s, p, err} }()
	cli, pqc, err := NegotiateClient(b, 5*time.Second)
	if err != nil || !pqc {
		t.Fatalf("client: pqc=%v err=%v", pqc, err)
	}
	r := <-srv
	if r.err != nil || !r.pqc {
		t.Fatalf("server: pqc=%v err=%v", r.pqc, r.err)
	}

	payload := make([]byte, 200<<10)
	_, _ = rand.Read(payload)
	go func() { _, _ = cli.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(r.s, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("client->server: %v", err)
	}
	go func() { _, _ = r.s.Write([]byte("SSH-2.0-device\r\n")) }()
	line := make([]byte, 16)
	if _, err := io.ReadFull(cli, line); err != nil || string(line) != "SSH-2.0-device\r\n" {
		t.Fatalf("server->client: %q %v", line, err)
	}
}

// Firmware without the PQC layer speaks SSH straight away: the client must
// hand those bytes through untouched.
func TestNegotiateClientFallsBackToPlainSSH(t *testing.T) {
	a, b := net.Pipe()
	banner := "SSH-2.0-OpenSSH_9.9\r\n"
	go func() { _, _ = a.Write([]byte(banner)) }()
	s, pqc, _ := NegotiateClient(b, 2*time.Second)
	if pqc {
		t.Fatal("negotiated PQC with a plain SSH server")
	}
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(s, got); err != nil || string(got) != banner {
		t.Fatalf("banner lost: %q %v", got, err)
	}
}

// Bug 35: the deadline must cover the server's handshake message too. A
// device that proposes, reads the accept and then stalls must time out.
func TestNegotiateClientHandshakeStallTimesOut(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		_, _ = a.Write(PQCProposal)
		buf := make([]byte, len(PQCAccept))
		_, _ = io.ReadFull(a, buf)
		// ...and never send the key exchange.
	}()
	done := make(chan error, 1)
	go func() { _, _, err := NegotiateClient(b, 300*time.Millisecond); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled handshake succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handshake read has no deadline")
	}
}
