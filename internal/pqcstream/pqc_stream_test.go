package pqcstream

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestPQCStream_NegotiateAndTransmit(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	var serverStream io.ReadWriteCloser
	var serverUpgraded bool
	var serverErr error

	var clientStream io.ReadWriteCloser
	var clientUpgraded bool
	var clientErr error

	// Run Server
	go func() {
		defer wg.Done()
		serverStream, serverUpgraded, serverErr = NegotiateServer(c1, 5*time.Second)
	}()

	// Run Client
	go func() {
		defer wg.Done()
		// Read PQC proposal from server
		prop := make([]byte, len(PQCProposal))
		if _, err := io.ReadFull(c2, prop); err != nil {
			clientErr = err
			return
		}
		if !bytes.Equal(prop, PQCProposal) {
			clientErr = io.ErrUnexpectedEOF
			return
		}
		// Send ACK
		if _, err := c2.Write(PQCAccept); err != nil {
			clientErr = err
			return
		}
		// Initialize client-side PQC stream
		stream, err := NewPQCStream(c2, false)
		if err != nil {
			clientErr = err
			return
		}
		clientStream = stream
		clientUpgraded = true
	}()

	wg.Wait()

	if serverErr != nil {
		t.Fatalf("NegotiateServer failed: %v", serverErr)
	}
	if clientErr != nil {
		t.Fatalf("NegotiateClient failed: %v", clientErr)
	}
	if !serverUpgraded || !clientUpgraded {
		t.Fatalf("expected both to upgrade, server=%v client=%v", serverUpgraded, clientUpgraded)
	}
	defer serverStream.Close()
	defer clientStream.Close()

	// 1. Client -> Server test: payload larger than maxChunkSize (32KB) to test fragmentation
	largePayload := make([]byte, 70000)
	_, _ = rand.Read(largePayload)

	go func() {
		_, _ = clientStream.Write(largePayload)
	}()

	recvBuf := make([]byte, len(largePayload))
	if _, err := io.ReadFull(serverStream, recvBuf); err != nil {
		t.Fatalf("Server ReadFull failed: %v", err)
	}

	if !bytes.Equal(recvBuf, largePayload) {
		t.Fatalf("Client -> Server data mismatch")
	}

	// 2. Server -> Client test: smaller packet
	msgServer := []byte("hello from server over quantum-safe tunnel")
	go func() {
		_, _ = serverStream.Write(msgServer)
	}()

	clientBuf := make([]byte, len(msgServer))
	if _, err := io.ReadFull(clientStream, clientBuf); err != nil {
		t.Fatalf("Client ReadFull failed: %v", err)
	}
	if !bytes.Equal(clientBuf, msgServer) {
		t.Fatalf("Server -> Client data mismatch")
	}

	// Test deadlines
	now := time.Now().Add(time.Second)
	_ = serverStream.(interface{ SetDeadline(time.Time) error }).SetDeadline(now)
	_ = serverStream.(interface{ SetReadDeadline(time.Time) error }).SetReadDeadline(now)
	_ = serverStream.(interface{ SetWriteDeadline(time.Time) error }).SetWriteDeadline(now)
}

func TestPQCStream_FallbackOnNonPQCClient(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	var serverStream io.ReadWriteCloser
	var serverUpgraded bool
	var serverErr error

	legacyClientGreeting := []byte("SSH-2.0-OpenSSH_9.0\r\n")
	legacyServerGreeting := []byte("SSH-2.0-AdmrlInit_1.0\r\n")

	// Server runs NegotiateServer
	go func() {
		defer wg.Done()
		serverStream, serverUpgraded, serverErr = NegotiateServer(c1, 2*time.Second)
	}()

	// Legacy client ignores PQC proposal and speaks standard SSH directly
	go func() {
		defer wg.Done()
		// Discard proposal from server
		prop := make([]byte, len(PQCProposal))
		_, _ = io.ReadFull(c2, prop)
		// Send standard greeting
		_, _ = c2.Write(legacyClientGreeting)
	}()

	wg.Wait()

	if serverErr != nil {
		t.Fatalf("server returned error: %v", serverErr)
	}
	if serverUpgraded {
		t.Fatalf("expected server NOT to upgrade on legacy client")
	}
	defer serverStream.Close()

	// Verify server receives the legacy client greeting via fallbackStream without losing bytes
	received := make([]byte, len(legacyClientGreeting))
	if _, err := io.ReadFull(serverStream, received); err != nil {
		t.Fatalf("failed reading from fallback stream: %v", err)
	}
	if !bytes.Equal(received, legacyClientGreeting) {
		t.Fatalf("got %q, want %q", string(received), string(legacyClientGreeting))
	}

	// Verify server can still write to client via fallback
	go func() {
		_, _ = serverStream.Write(legacyServerGreeting)
	}()
	clientRecv := make([]byte, len(legacyServerGreeting))
	if _, err := io.ReadFull(c2, clientRecv); err != nil {
		t.Fatalf("failed reading legacy greeting: %v", err)
	}
	if !bytes.Equal(clientRecv, legacyServerGreeting) {
		t.Fatalf("got %q, want %q", string(clientRecv), string(legacyServerGreeting))
	}
}

func FuzzPQCStream_FallbackPeek(f *testing.F) {
	f.Add([]byte("ADMRL_PQC_V1\n"))
	f.Add([]byte("PQC_ACK\n"))
	f.Add([]byte("SSH-2.0-OpenSSH\r\n"))
	f.Add([]byte("RANDOM_CORRUPTED_BYTES_12345"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		reader := bytes.NewReader(data)
		_, _, _ = peekExpected(reader, PQCAccept)

		reader2 := bytes.NewReader(data)
		_, _, _ = peekExpected(reader2, PQCProposal)
	})
}
