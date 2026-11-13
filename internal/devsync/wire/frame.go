// Package devsync is the wire contract for developer sessions and file
// uploads (`admrl dev`, `admrl cp`): the frame codec and payload structs
// carried over an EdgeWire rescue session between the CLI and the device.
//
// A frame is `type u8 | len u32 BE | payload`, payload at most MaxPayload
// bytes. Frame types 0x40..0x4B are defined here; types below 0x40 are the
// exec frames, reused unchanged for the output of RUN streams. Payloads are
// CBOR structs with keyasint tags; Marshal and Unmarshal fix the encoder
// options so every implementation produces identical bytes.
package wire

import (
	"encoding/binary"
	"errors"
	"io"
)

// Frame types owned by devsync. The values are part of the wire contract.
const (
	FrameHello    byte = 0x40 // c2s Hello
	FrameReady    byte = 0x41 // s2c Ready
	FrameManifest byte = 0x42 // c2s Manifest
	FrameNeed     byte = 0x43 // s2c Need
	FrameBlob     byte = 0x44 // c2s Blob
	FrameApply    byte = 0x45 // c2s Apply
	FrameApplied  byte = 0x46 // s2c Applied
	FrameRenew    byte = 0x47 // c2s Renew
	FrameRenewed  byte = 0x48 // s2c Renewed
	FrameRun      byte = 0x49 // c2s Run
	FrameEnd      byte = 0x4A // c2s End
	FrameEnded    byte = 0x4B // s2c Ended
)

// Exec frame types reused on RUN streams. These values MUST match
// admiral-init internal/workload/wexec/frame.go. FrameError is also the
// ERROR frame of the control stream (payload Error).
const (
	FrameStdin  byte = 0x03 // c2d raw bytes; zero length = stdin EOF
	FrameStdout byte = 0x04 // d2c raw bytes (tty mode: all output)
	FrameStderr byte = 0x05 // d2c raw bytes (non-tty only)
	FrameResize byte = 0x06 // c2d rows u16 BE, cols u16 BE
	FrameSignal byte = 0x07 // c2d one byte signal number
	FrameExit   byte = 0x08 // d2c JSON ExitStatus (wexec)
	FrameError  byte = 0x09 // d2c error; control stream payload is Error
)

const (
	// MaxPayload is the largest frame payload either side may send.
	MaxPayload = 65536
	// BlobPiece is the size of one Blob data piece.
	BlobPiece  = 60 * 1024
	headerSize = 5
)

// ErrFrameTooLarge is returned for a payload over MaxPayload, on write or on
// read.
var ErrFrameTooLarge = errors.New("devsync: frame payload exceeds 65536 bytes")

// WriteFrame writes one frame to w in a single Write call.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > MaxPayload {
		return ErrFrameTooLarge
	}
	buf := make([]byte, headerSize+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:], uint32(len(payload))) // #nosec G115 -- bounded by MaxPayload above
	copy(buf[headerSize:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads one frame from r. A clean end of stream before the first
// header byte returns io.EOF; a truncated frame returns io.ErrUnexpectedEOF.
// The length is checked before the payload is allocated.
func ReadFrame(r io.Reader) (typ byte, payload []byte, err error) {
	var hdr [headerSize]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > MaxPayload {
		return hdr[0], nil, ErrFrameTooLarge
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return hdr[0], nil, err
	}
	return hdr[0], payload, nil
}
