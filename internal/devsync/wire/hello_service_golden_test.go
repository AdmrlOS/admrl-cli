package wire

import (
	"encoding/hex"
	"testing"
)

// CLI-only golden vector for Hello.Service (CBOR key 8). It lives in its own
// file because testdata/vectors.json is byte-identical to admrl-core's.
func TestHelloServiceGolden(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    Hello
		hex  string
	}{
		// {0: "dv_1", 1: "dev", 8: "web"}
		{"with service", Hello{Session: "dv_1", Mode: ModeDev, Service: "web"},
			"a3" + "00" + "64" + hex.EncodeToString([]byte("dv_1")) + "01" + "63" + hex.EncodeToString([]byte("dev")) + "08" + "63" + hex.EncodeToString([]byte("web"))},
		// no key 8 without a service: bytes identical to a Hello from before the field existed.
		{"without service", Hello{Session: "dv_1", Mode: ModeDev},
			"a2" + "00" + "64" + hex.EncodeToString([]byte("dv_1")) + "01" + "63" + hex.EncodeToString([]byte("dev"))},
	} {
		got, err := Marshal(tc.h)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != tc.hex {
			t.Errorf("%s: %x, want %s", tc.name, got, tc.hex)
		}
		var back Hello
		if err := Unmarshal(got, &back); err != nil || back.Session != tc.h.Session || back.Mode != tc.h.Mode || back.Service != tc.h.Service {
			t.Errorf("%s: round trip %+v %v", tc.name, back, err)
		}
	}
}
