package cli

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCustomerForwardRenewsAndClosesBothLoopbacks(t *testing.T) {
	f := newEWFixture(t)
	f.mu.Lock()
	f.shortCustomer = true
	f.mu.Unlock()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	e := &Env{ctx: ctx, stdin: emptyStdin(), stdout: io.Discard, stderr: &lockedBuf{}, now: time.Now}
	if err = e.needStore(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "edge-1", "web", addr}) }()
	deadline := time.Now().Add(8 * time.Second)
	for !strings.Contains(e.stderr.(*lockedBuf).String(), "forwarding") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	_, port, _ := net.SplitHostPort(addr)
	var peers []net.Conn
	defer func() {
		for _, c := range peers {
			c.Close()
		}
	}()
	for _, host := range []string{"127.0.0.1", "::1"} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, c)
	}
	echo := func() {
		for _, c := range peers {
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 5)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
				t.Fatalf("echo: %v", err)
			}
		}
	}
	echo()
	for {
		accepted := false
		for _, s := range f.host.Sessions() {
			if s.Grant.Rev >= 2 {
				accepted = true
			}
		}
		if accepted {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("device never accepted customer renewal")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if f.renewals.Load() == 0 {
		t.Fatal("no real renewal")
	}
	echo()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("forward close blocked")
	}
}
