package edgewire

import (
	"bytes"
	"log"
	"strings"
	"testing"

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
