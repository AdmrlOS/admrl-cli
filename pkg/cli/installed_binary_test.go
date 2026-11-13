package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run the exact requested installed executable against the local signed-grant,
// NATS and private-device fixture; never contact a real device or API.
func TestInstalledBinaryEdgewireStdio(t *testing.T) {
	binary := os.Getenv("ADMRL_TEST_BINARY")
	if binary == "" {
		t.Skip("ADMRL_TEST_BINARY not set")
	}
	newEWFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "edgewire", "stdio", "edge-1", "web")
	cmd.Env = append(os.Environ(), "ADMRL_NO_AUTO_LOGIN=1")
	cmd.Stdin = strings.NewReader("installed-binary-loopback")
	out, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			t.Fatalf("%v: %s", err, e.Stderr)
		}
		t.Fatal(err)
	}
	if string(out) != "installed-binary-loopback" {
		t.Fatalf("unexpected echo %q", out)
	}
}

func TestInstalledBinaryEdgewireForward(t *testing.T) {
	binary := os.Getenv("ADMRL_TEST_BINARY")
	if binary == "" {
		t.Skip("ADMRL_TEST_BINARY not set")
	}
	newEWFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "edgewire", "forward", "edge-1", "web", addr)
	cmd.Env = append(os.Environ(), "ADMRL_NO_AUTO_LOGIN=1")
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	var c net.Conn
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		c, err = net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err = c.Write([]byte("installed-forward")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len("installed-forward"))
	if _, err = io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "installed-forward" {
		t.Fatalf("unexpected payload %q", b)
	}
}
