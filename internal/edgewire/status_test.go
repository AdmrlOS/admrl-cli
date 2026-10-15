package edgewire

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/path"
)

func TestPathStatus(t *testing.T) {
	for _, tc := range []struct {
		i    path.Info
		want string
	}{
		{path.Info{Kind: path.Direct, LocalType: "host", RemoteType: "host"}, "[mesh] direct path (host -> host), up 3m12s"},
		{path.Info{Kind: path.Direct, LocalType: "srflx", RemoteType: "host", RTT: 12400 * time.Microsecond}, "[mesh] direct path (srflx -> host), up 3m12s, rtt 12ms"},
		{path.Info{Kind: path.Direct, LocalType: "host", RemoteType: "host", Local: "192.168.15.10:51234", Remote: "192.168.15.75:40011"}, "[mesh] direct path 192.168.15.10:51234 (host) -> 192.168.15.75:40011 (host), up 3m12s"},
		{path.Info{Kind: path.RelayUDP, Local: "203.0.113.5:6000", Remote: "198.51.100.2:7000"}, "[mesh] relayed path (" + path.RelayUDP.String() + ") via 203.0.113.5:6000 -> 198.51.100.2:7000, up 3m12s"},
		{path.Info{Kind: path.NATS}, "[mesh] relaying through the mesh, up 3m12s"},
		{path.Info{Kind: path.RelayUDP}, "[mesh] relayed path (" + path.RelayUDP.String() + "), up 3m12s"},
	} {
		if got := PathStatus(tc.i, 3*time.Minute+12*time.Second+300*time.Millisecond); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}

// PathStatus is pure: it neither logs nor touches the dedupe state.
func TestPathStatusLeavesDedupe(t *testing.T) {
	var buf bytes.Buffer
	c := &Conn{opts: Options{Log: log.New(&buf, "", 0)}}
	d := path.Info{Kind: path.Direct, LocalType: "host", RemoteType: "host"}
	c.logPath(d)
	_ = PathStatus(d, time.Second)
	c.logPath(d)
	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Fatalf("want 1 line: %q", buf.String())
	}
}
