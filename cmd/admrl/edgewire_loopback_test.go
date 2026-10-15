package main

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/session"
)

// echoSession answers every stream with an echo.
type echoSession struct{ session.Session }

func (echoSession) OpenStream(context.Context, string, ...session.StreamOption) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(b, b); _ = b.Close() }()
	return a, nil
}

func needIPv6(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	l.Close()
}

func echoOK(t *testing.T, addr string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hi"))
	buf := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%s: %q %v", addr, buf, err)
	}
}

func closeAll(lns []net.Listener) {
	for _, l := range lns {
		l.Close()
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func TestListenLocalLoopbackBothFamilies(t *testing.T) {
	needIPv6(t)
	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		p := freePort(t)
		addr := net.JoinHostPort(host, p)
		lns, err := listenLocal(context.Background(), echoSession{}, addr, "web")
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if len(lns) != 2 {
			t.Fatalf("%s: %d listeners", host, len(lns))
		}
		echoOK(t, "127.0.0.1:"+p)
		echoOK(t, "[::1]:"+p)
		echoOK(t, "localhost:"+p)
		closeAll(lns)
	}
}

func TestListenLocalInUse(t *testing.T) {
	needIPv6(t)
	for _, held := range []string{"[::1]:0", "127.0.0.1:0"} {
		h, err := net.Listen("tcp", held)
		if err != nil {
			t.Fatal(err)
		}
		_, p, _ := net.SplitHostPort(h.Addr().String())
		go func() {
			for {
				c, err := h.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		lns, err := listenLocal(context.Background(), echoSession{}, "127.0.0.1:"+p, "web")
		if err == nil || !strings.Contains(err.Error(), "already in use by another program") {
			closeAll(lns)
			t.Fatalf("%s: err %v", held, err)
		}
		if lns != nil {
			t.Fatalf("listeners returned: %v", lns)
		}
		// The other family must not have been left bound by us.
		other := "[::1]:" + p
		if held == "[::1]:0" {
			other = "127.0.0.1:" + p
		}
		if l, err := net.Listen("tcp", other); err != nil {
			t.Errorf("%s left bound: %v", other, err)
		} else {
			l.Close()
		}
		h.Close()
	}
}

func TestListenLocalPortZero(t *testing.T) {
	needIPv6(t)
	lns, err := listenLocal(context.Background(), echoSession{}, "127.0.0.1:0", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(lns)
	if len(lns) != 2 {
		t.Fatalf("%d listeners", len(lns))
	}
	_, p0, _ := net.SplitHostPort(lns[0].Addr().String())
	_, p1, _ := net.SplitHostPort(lns[1].Addr().String())
	if p0 == "0" || p0 != p1 {
		t.Fatalf("ports %s %s", p0, p1)
	}
	if n, _ := strconv.Atoi(p0); n == 0 {
		t.Fatal("port 0")
	}
	echoOK(t, "[::1]:"+p0)
}

func TestListenLocalNonLoopbackSingle(t *testing.T) {
	lns, err := listenLocal(context.Background(), echoSession{}, "0.0.0.0:0", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(lns)
	if len(lns) != 1 {
		t.Fatalf("%d listeners", len(lns))
	}
}
