package cli

import (
	"github.com/AdmrlOS/edgewire"
	"testing"
)

func TestSDKPresetLivenessMapping(t *testing.T) {
	for _, tc := range []struct {
		preset, liveness string
		want             edgewire.Liveness
	}{{"economy", "", edgewire.Economy}, {"fast", "", edgewire.Fast}, {"bulk", "", edgewire.Fast}, {"default", "economy", edgewire.Economy}} {
		f := edgewireFlags{preset: tc.preset, liveness: tc.liveness}
		o, err := f.options()
		if err != nil || o.Liveness != tc.want {
			t.Errorf("%+v: %+v %v", tc, o, err)
		}
	}
	for _, tc := range []struct {
		relay, direct bool
		want          edgewire.PathPolicy
	}{{true, false, edgewire.RelayOnly}, {false, true, edgewire.DirectOnly}, {false, false, edgewire.Auto}} {
		o, err := (&edgewireFlags{relay: tc.relay, direct: tc.direct}).options()
		if err != nil || o.PathPolicy != tc.want {
			t.Errorf("%+v: %+v %v", tc, o, err)
		}
	}
}
