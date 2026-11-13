package cli

import (
	"github.com/AdmrlOS/edgewire"
	"testing"
	"time"
)

func TestPartialCustomLivenessPreservesFastDefaults(t *testing.T) {
	o, err := (&edgewireFlags{keepalive: 750 * time.Millisecond}).options()
	want := edgewire.LivenessBounds{ICEKeepaliveMs: 750, ICEDisconnectedMinMs: 1500, ICEDisconnectedMaxMs: 4000, RestartGraceMs: 250}
	if err != nil || o.CustomLiveness != want {
		t.Fatalf("got %+v, %v; want %+v", o.CustomLiveness, err, want)
	}
}
