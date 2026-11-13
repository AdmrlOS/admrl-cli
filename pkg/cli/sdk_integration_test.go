package cli

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSDKRecoveryEventsVisible(t *testing.T) {
	var logs lockedBuf
	e := &Env{stderr: &logs}
	h := sdkLog{Handler: slog.NewTextHandler(io.Discard, nil), e: e}
	l := slog.New(h)
	for _, event := range []string{"degraded", "recovered", "signalling-reconnected", "renewal-retry"} {
		l.Info("edgewire", "event", event)
	}
	for _, text := range []string{"path degraded; recovering", "path recovered", "signalling reconnected", "grant renewal failed; retrying"} {
		if !strings.Contains(logs.String(), text) {
			t.Errorf("missing %s: %s", text, logs.String())
		}
	}
}
func TestSDKForwardUDP(t *testing.T) {
	newEWFixture(t)
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := &Env{ctx: ctx, stdin: emptyStdin(), stdout: io.Discard, stderr: &lockedBuf{}, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "edge-1", "udp", addr}) }()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(e.stderr.(*lockedBuf).String(), "forwarding UDP") && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(e.stderr.(*lockedBuf).String(), "forwarding UDP") {
		cancel()
		t.Fatalf("no UDP listener: %s", e.stderr.(*lockedBuf).String())
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		_, port, _ := net.SplitHostPort(addr)
		c, err := net.Dial("udp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		for _, text := range []string{"first", "second message"} {
			if _, err = c.Write([]byte(text)); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 64)
			n, err := c.Read(b)
			if err != nil || string(b[:n]) != text {
				t.Fatalf("%s: %q %v", host, b[:n], err)
			}
		}
		c.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("UDP did not stop")
	}
}
