// Package exectest is a fake device for the workload exec protocol, used by
// tests: it answers relay requests on cmd.<id>.exec.<S>.relay and runs a
// script on the PQC-negotiated frame stream. Direct offers are seen but
// never answered, so clients fall back to the relay.
package exectest

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/internal/pqcstream"
)

// relayConn is the device end of the relay stream (empty message = EOF).
type relayConn struct {
	nc   *nats.Conn
	tx   string
	sub  *nats.Subscription
	msgs chan []byte
	done chan struct{}
	once sync.Once
	rest []byte
}

func newRelayConn(t *testing.T, nc *nats.Conn, tx, rx string) *relayConn {
	t.Helper()
	r := &relayConn{nc: nc, tx: tx, msgs: make(chan []byte, 1024), done: make(chan struct{})}
	sub, err := nc.Subscribe(rx, func(m *nats.Msg) {
		select {
		case r.msgs <- append([]byte(nil), m.Data...):
		case <-r.done:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	r.sub = sub
	_ = nc.Flush()
	return r
}

func (r *relayConn) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		select {
		case b := <-r.msgs:
			if len(b) == 0 {
				return 0, io.EOF
			}
			r.rest = b
		case <-r.done:
			return 0, io.ErrClosedPipe
		}
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

func (r *relayConn) Write(p []byte) (int, error) {
	for off := 0; off < len(p); off += 32 << 10 {
		end := min(off+32<<10, len(p))
		if err := r.nc.Publish(r.tx, p[off:end]); err != nil {
			return off, err
		}
	}
	return len(p), nil
}

func (r *relayConn) Close() error {
	r.once.Do(func() {
		_ = r.nc.Publish(r.tx, nil)
		_ = r.nc.Flush()
		_ = r.sub.Unsubscribe()
		close(r.done)
	})
	return nil
}

type Device struct {
	Mu          sync.Mutex
	RelayBody   []string
	Sessions    []string
	OfferSeen   chan string
	AnswerRelay string // reply to the relay request ("" = OK)
}

// StartDevice answers relay requests on cmd.D.exec.<S>.relay and runs
// script on the PQC-negotiated stream.
func StartDevice(t *testing.T, url, devID string, script func(c execproto.StartRequest, rw io.ReadWriter)) *Device {
	t.Helper()
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	d := &Device{OfferSeen: make(chan string, 4)}
	// Direct offers are never answered: the client falls back to the relay.
	if _, err := nc.Subscribe("cmd."+devID+".exec.*.offer", func(m *nats.Msg) { d.OfferSeen <- m.Subject }); err != nil {
		t.Fatal(err)
	}
	_, err = nc.Subscribe("cmd."+devID+".exec.*.relay", func(m *nats.Msg) {
		parts := strings.Split(m.Subject, ".")
		session := parts[3]
		d.Mu.Lock()
		d.RelayBody = append(d.RelayBody, string(m.Data))
		d.Sessions = append(d.Sessions, session)
		answer := d.AnswerRelay
		d.Mu.Unlock()
		if answer != "" {
			_ = m.Respond([]byte(answer))
			return
		}
		rc := newRelayConn(t, nc, "edge."+devID+".exec."+session+".s2c", "cmd."+devID+".exec."+session+".c2s")
		_ = m.Respond([]byte("OK"))
		go func() {
			defer rc.Close()
			stream, _, err := pqcstream.NegotiateServer(rc, 5*time.Second)
			if err != nil {
				return
			}
			f, err := execproto.Read(stream)
			if err != nil || f.Type != execproto.TypeStart {
				return
			}
			var st execproto.StartRequest
			if json.Unmarshal(f.Payload, &st) != nil {
				return
			}
			script(st, stream)
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.Flush()
	return d
}

func Started(rw io.Writer, tty bool) {
	b, _ := json.Marshal(execproto.Started{V: 1, Container: "default-workload", Shell: "/bin/ash", TTY: tty})
	_ = execproto.Write(rw, execproto.TypeStarted, b)
}

func Exit(rw io.Writer, code, sig int) {
	b, _ := json.Marshal(execproto.Exit{Code: code, Signal: sig})
	_ = execproto.Write(rw, execproto.TypeExit, b)
}

func ErrFrame(rw io.Writer, code, msg string) {
	b, _ := json.Marshal(execproto.Error{Code: code, Message: msg})
	_ = execproto.Write(rw, execproto.TypeError, b)
}
