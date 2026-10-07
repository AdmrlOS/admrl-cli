// internal/pkg/pqcstream/pqc_stream.go
package pqcstream

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	maxChunkSize = 32 * 1024
	gcmTagSize   = 16
	hdrSize      = 2
	frameSize    = hdrSize + maxChunkSize + gcmTagSize
)

var (
	PQCProposal = []byte("ADMRL_PQC_V1\n")
	PQCAccept   = []byte("PQC_ACK\n")
)

type fallbackStream struct {
	io.Reader
	io.WriteCloser
	raw io.ReadWriteCloser
}

func NewFallbackStream(raw io.ReadWriteCloser, peeked []byte) io.ReadWriteCloser {
	if len(peeked) == 0 {
		return raw
	}
	return &fallbackStream{
		Reader:      io.MultiReader(bytes.NewReader(peeked), raw),
		WriteCloser: raw,
		raw:         raw,
	}
}

func (f *fallbackStream) SetDeadline(t time.Time) error {
	if c, ok := f.raw.(interface{ SetDeadline(time.Time) error }); ok {
		return c.SetDeadline(t)
	}
	return nil
}

func (f *fallbackStream) SetReadDeadline(t time.Time) error {
	if c, ok := f.raw.(interface{ SetReadDeadline(time.Time) error }); ok {
		return c.SetReadDeadline(t)
	}
	return nil
}

func (f *fallbackStream) SetWriteDeadline(t time.Time) error {
	if c, ok := f.raw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return c.SetWriteDeadline(t)
	}
	return nil
}

// setReadDeadline configures timeouts natively.
func setReadDeadline(r io.Reader, d time.Duration) func() {
	if c, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = c.SetReadDeadline(time.Now().Add(d))
		return func() { _ = c.SetReadDeadline(time.Time{}) }
	}
	return func() {}
}

// peekExpected handles Streams (TCP/NATS) AND Datagrams (SCTP/WebRTC) gracefully
// without triggering `io.ErrShortBuffer` by using a 16KB window.
func peekExpected(raw io.Reader, expected []byte) ([]byte, bool, error) {
	var buf []byte
	readBuf := make([]byte, 16384)

	for len(buf) < len(expected) {
		n, err := raw.Read(readBuf)
		if n > 0 {
			buf = append(buf, readBuf[:n]...)

			// Validate prefix matches what we have so far
			checkLen := len(buf)
			if checkLen > len(expected) {
				checkLen = len(expected)
			}
			if !bytes.Equal(buf[:checkLen], expected[:checkLen]) {
				// Mismatch immediately signals fallback
				return buf, false, nil
			}
		}
		if err != nil {
			return buf, false, err
		}
	}
	return buf, true, nil
}

// Note: Downgrade is permitted safely here because the inner protocol (e.g. SSH)
// enforces strict identity binding, encryption, and downgrade protection.
func NegotiateServer(raw io.ReadWriteCloser, timeout time.Duration) (io.ReadWriteCloser, bool, error) {
	if _, err := raw.Write(PQCProposal); err != nil {
		return raw, false, err
	}

	cancelDeadline := setReadDeadline(raw, timeout)
	// Don't defer cancelDeadline directly here in case we need to return early with it cleared

	resp, ok, err := peekExpected(raw, PQCAccept)
	if !ok {
		cancelDeadline() // Clear before returning fallback
		return NewFallbackStream(raw, resp), false, err
	}

	leftovers := resp[len(PQCAccept):]
	// NewPQCStream does heavy blocking reads; Keep the deadline active!
	secured, err := NewPQCStream(NewFallbackStream(raw, leftovers), true)

	cancelDeadline() // Safely clear it now that the full handshake is done
	return secured, true, err
}

type PQCStream struct {
	raw       io.ReadWriteCloser
	gcmRead   cipher.AEAD
	gcmWrite  cipher.AEAD
	readSeq   uint64
	writeSeq  uint64
	readNonce []byte
	txNonce   []byte
	txBuf     []byte
	rxNetBuf  []byte
	rxNetLen  int
	rxDataMem []byte
	rxDataOut []byte

	muWrite sync.Mutex
	muRead  sync.Mutex

	// Thread-safe error state
	muErr    sync.Mutex
	fatalErr error
}

func (p *PQCStream) setErr(err error) {
	if err == nil {
		return
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return // Do not permanently poison stream on temporary deadline timeouts
	}
	p.muErr.Lock()
	defer p.muErr.Unlock()
	if p.fatalErr == nil {
		p.fatalErr = err
	}
}

func (p *PQCStream) getErr() error {
	p.muErr.Lock()
	defer p.muErr.Unlock()
	return p.fatalErr
}

func NewPQCStream(raw io.ReadWriteCloser, isServer bool) (*PQCStream, error) {
	x25519Curve := ecdh.X25519()
	xPriv, err := x25519Curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xPubBytes := xPriv.PublicKey().Bytes()

	var sharedSecret []byte
	var transcript [32]byte

	// --- Multi-Entropy Hybrid E2E Negotiation ---
	if isServer {
		kemdk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		kemPubBytes := kemdk.EncapsulationKey().Bytes()
		serverMsg := append(xPubBytes, kemPubBytes...)

		if _, err := raw.Write(serverMsg); err != nil {
			return nil, err
		}

		clientMsg := make([]byte, 32+1088)
		if _, err := io.ReadFull(raw, clientMsg); err != nil {
			return nil, err
		}

		clientXPub, err := x25519Curve.NewPublicKey(clientMsg[:32])
		if err != nil {
			return nil, err
		}
		xSecret, err := xPriv.ECDH(clientXPub)
		if err != nil {
			return nil, err
		}
		kemSecret, err := kemdk.Decapsulate(clientMsg[32:])
		if err != nil {
			return nil, fmt.Errorf("PQC decapsulation auth failed: %w", err)
		}

		transcript = sha256.Sum256(append(serverMsg, clientMsg...))
		sharedSecret = append(xSecret, kemSecret...)

		clear(xSecret)
		clear(kemSecret)
	} else {
		serverMsg := make([]byte, 32+1184)
		if _, err := io.ReadFull(raw, serverMsg); err != nil {
			return nil, err
		}

		serverXPub, err := x25519Curve.NewPublicKey(serverMsg[:32])
		if err != nil {
			return nil, err
		}
		serverKemPub, err := mlkem.NewEncapsulationKey768(serverMsg[32:])
		if err != nil {
			return nil, err
		}
		xSecret, err := xPriv.ECDH(serverXPub)
		if err != nil {
			return nil, err
		}

		kemSecret, kemCiphertext := serverKemPub.Encapsulate()
		clientMsg := append(xPubBytes, kemCiphertext...)
		sharedSecret = append(xSecret, kemSecret...)

		transcript = sha256.Sum256(append(serverMsg, clientMsg...))

		if _, err := raw.Write(clientMsg); err != nil {
			return nil, err
		}

		clear(xSecret)
		clear(kemSecret)
	}

	serverKey, err := hkdf.Key(sha256.New, sharedSecret, transcript[:], "PQC-V2-SERVER", 32)
	if err != nil {
		return nil, err
	}
	clientKey, err := hkdf.Key(sha256.New, sharedSecret, transcript[:], "PQC-V2-CLIENT", 32)
	if err != nil {
		return nil, err
	}
	clear(sharedSecret)

	var writeKey, readKey []byte
	if isServer {
		writeKey, readKey = serverKey, clientKey
	} else {
		writeKey, readKey = clientKey, serverKey
	}

	blockW, err := aes.NewCipher(writeKey)
	if err != nil {
		return nil, err
	}
	gcmW, err := cipher.NewGCM(blockW)
	if err != nil {
		return nil, err
	}

	blockR, err := aes.NewCipher(readKey)
	if err != nil {
		return nil, err
	}
	gcmR, err := cipher.NewGCM(blockR)
	if err != nil {
		return nil, err
	}

	clear(serverKey)
	clear(clientKey)

	return &PQCStream{
		raw:       raw,
		gcmWrite:  gcmW,
		gcmRead:   gcmR,
		readNonce: make([]byte, 12),
		txNonce:   make([]byte, 12),
		txBuf:     make([]byte, frameSize),
		rxNetBuf:  make([]byte, frameSize),
		rxDataMem: make([]byte, maxChunkSize),
	}, nil
}

func (p *PQCStream) Write(b []byte) (int, error) {
	p.muWrite.Lock()
	defer p.muWrite.Unlock()

	if err := p.getErr(); err != nil {
		return 0, err
	}
	total := len(b)

	// Handles WebRTC Empty-Ping packets transparently.
	if total == 0 {
		binary.LittleEndian.PutUint64(p.txNonce[4:], p.writeSeq)
		p.writeSeq++

		// Encode length first so we can use the header as AAD
		binary.LittleEndian.PutUint16(p.txBuf[0:2], uint16(gcmTagSize))

		sealed := p.gcmWrite.Seal(p.txBuf[:hdrSize], p.txNonce, nil, p.txBuf[:hdrSize])
		if _, err := p.raw.Write(sealed); err != nil {
			p.setErr(err)
			return 0, err
		}
		return 0, nil
	}

	for len(b) > 0 {
		chunkLen := len(b)
		if chunkLen > maxChunkSize {
			chunkLen = maxChunkSize
		}

		binary.LittleEndian.PutUint64(p.txNonce[4:], p.writeSeq)
		p.writeSeq++

		// Store frame length early and use the prepopulated memory segment as AAD
		binary.LittleEndian.PutUint16(p.txBuf[0:2], uint16(chunkLen+gcmTagSize))
		sealed := p.gcmWrite.Seal(p.txBuf[:hdrSize], p.txNonce, b[:chunkLen], p.txBuf[:hdrSize])

		if _, err := p.raw.Write(sealed); err != nil {
			p.setErr(err)
			return total - len(b), err
		}
		b = b[chunkLen:]
	}
	return total, nil
}

func (p *PQCStream) Read(b []byte) (int, error) {
	// Must not lock or read frames if caller is asking for 0 bytes (io.Reader spec).
	if len(b) == 0 {
		return 0, nil
	}

	p.muRead.Lock()
	defer p.muRead.Unlock()

	// Wrap stream handling in a loop so empty-ping Keepalives don't return (0, nil)
	// which falsely implies EOF to io.Readers.
	for {
		if len(p.rxDataOut) > 0 {
			n := copy(b, p.rxDataOut)
			p.rxDataOut = p.rxDataOut[n:]
			return n, nil
		}

		if err := p.getErr(); err != nil {
			return 0, err
		}

		for p.rxNetLen < hdrSize {
			n, err := p.raw.Read(p.rxNetBuf[p.rxNetLen:])
			if n > 0 {
				p.rxNetLen += n
			}
			if p.rxNetLen >= hdrSize {
				break
			}
			if err != nil {
				p.setErr(err)
				return 0, err
			}
		}

		packetLen := binary.LittleEndian.Uint16(p.rxNetBuf[0:2])
		totalFrame := hdrSize + int(packetLen)
		if totalFrame > frameSize {
			err := fmt.Errorf("PQC wire corruption: size frame violation")
			p.setErr(err)
			return 0, err
		}

		for p.rxNetLen < totalFrame {
			n, err := p.raw.Read(p.rxNetBuf[p.rxNetLen:])
			if n > 0 {
				p.rxNetLen += n
			}
			if p.rxNetLen >= totalFrame {
				break
			}
			if err != nil {
				p.setErr(err)
				return 0, err
			}
		}

		encrypted := p.rxNetBuf[hdrSize:totalFrame]
		binary.LittleEndian.PutUint64(p.readNonce[4:], p.readSeq)

		// Use the header bytes (which assert the length) as Additional Authenticated Data
		decrypted, err := p.gcmRead.Open(p.rxDataMem[:0], p.readNonce, encrypted, p.rxNetBuf[:hdrSize])
		if err != nil {
			err = fmt.Errorf("PQC integrity MAC validation error on block #%d: %w", p.readSeq, err)
			p.setErr(err)
			return 0, err
		}

		p.readSeq++

		// Shift remaining network bytes to front
		p.rxNetLen -= totalFrame
		if p.rxNetLen > 0 {
			copy(p.rxNetBuf, p.rxNetBuf[totalFrame:totalFrame+p.rxNetLen])
		}

		// Handle empty keepalives by continuing to the next frame
		if len(decrypted) == 0 {
			continue
		}

		n := copy(b, decrypted)
		p.rxDataOut = decrypted[n:]
		return n, nil
	}
}

func (p *PQCStream) Close() error {
	p.setErr(io.ErrClosedPipe)
	return p.raw.Close()
}

func (p *PQCStream) SetDeadline(t time.Time) error {
	if c, ok := p.raw.(interface{ SetDeadline(time.Time) error }); ok {
		return c.SetDeadline(t)
	}
	return nil
}

func (p *PQCStream) SetReadDeadline(t time.Time) error {
	if c, ok := p.raw.(interface{ SetReadDeadline(time.Time) error }); ok {
		return c.SetReadDeadline(t)
	}
	return nil
}

func (p *PQCStream) SetWriteDeadline(t time.Time) error {
	if c, ok := p.raw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return c.SetWriteDeadline(t)
	}
	return nil
}
