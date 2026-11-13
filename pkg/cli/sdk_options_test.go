package cli

import (
	"io"
	"strings"
	"testing"
)

func TestSDKForwardInvalidOverrides(t *testing.T) {
	for _, flag := range [][]string{{"--cc", "reno"}, {"--rate", "-1"}, {"--liveness", "slow"}, {"--priority", "critical"}, {"--preset", "unknown"}} {
		args := append([]string{"edgewire", "forward"}, flag...)
		args = append(args, "device", "web", "127.0.0.1:0")
		code, msg := runWith(t, emptyStdin(), io.Discard, args...)
		if code != 2 || !strings.Contains(msg, "invalid") {
			t.Errorf("%v: code=%d %s", flag, code, msg)
		}
	}
}
