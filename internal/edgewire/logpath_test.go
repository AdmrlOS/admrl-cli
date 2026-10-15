package edgewire

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/path"
)

func TestLogPathDedupes(t *testing.T) {
	var buf bytes.Buffer
	c := &Conn{opts: Options{Log: log.New(&buf, "", 0)}}
	d := path.Info{Kind: path.Direct, LocalType: "host", RemoteType: "host"}
	c.logPath(d)
	c.logPath(d)
	if n := strings.Count(buf.String(), "direct path"); n != 1 {
		t.Fatalf("direct logged %d times: %q", n, buf.String())
	}
	c.logPath(path.Info{Kind: path.NATS})
	c.logPath(d)
	if n := strings.Count(buf.String(), "\n"); n != 3 {
		t.Fatalf("want 3 lines: %q", buf.String())
	}
}

// A different pair with the same candidate types is a real change; RTT alone is not.
func TestLogPathEndpointsAndRTT(t *testing.T) {
	var buf bytes.Buffer
	c := &Conn{opts: Options{Log: log.New(&buf, "", 0)}}
	d := path.Info{Kind: path.Direct, LocalType: "host", RemoteType: "host", Local: "10.0.0.1:1", Remote: "10.0.0.2:2"}
	c.logPath(d)
	d.RTT = time.Millisecond
	c.logPath(d)
	d.Remote = "10.0.0.3:2"
	c.logPath(d)
	if n := strings.Count(buf.String(), "\n"); n != 2 {
		t.Fatalf("want 2 lines: %q", buf.String())
	}
}
