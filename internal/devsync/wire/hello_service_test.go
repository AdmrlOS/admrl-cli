package wire

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestHelloServiceKey(t *testing.T) {
	b, err := cbor.Marshal(Hello{Session: "s", Mode: ModeDev, Service: "web"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m[8] != "web" || m[0] != "s" || m[1] != ModeDev || len(m) != 3 {
		t.Fatalf("Hello keys: %v", m)
	}
	b, _ = cbor.Marshal(Hello{Session: "s", Mode: ModeDev})
	m = nil
	_ = cbor.Unmarshal(b, &m)
	if _, ok := m[8]; ok {
		t.Fatal("empty Service must be omitted")
	}
}

// A CLI or agent built before Hello.Service decodes a Hello that carries it.
func TestHelloServiceDecodeCompat(t *testing.T) {
	type oldHello struct {
		Session string `cbor:"0,keyasint,omitempty"`
		Mode    string `cbor:"1,keyasint,omitempty"`
		Image   string `cbor:"7,keyasint,omitempty"`
	}
	b, _ := cbor.Marshal(Hello{Session: "s", Mode: ModeDev, Image: "i", Service: "web"})
	var o oldHello
	if err := cbor.Unmarshal(b, &o); err != nil || o != (oldHello{Session: "s", Mode: ModeDev, Image: "i"}) {
		t.Fatalf("old hello: %+v %v", o, err)
	}
	b, _ = cbor.Marshal(oldHello{Session: "s", Mode: ModeFiles})
	var n Hello
	if err := cbor.Unmarshal(b, &n); err != nil || n.Service != "" || n.Mode != ModeFiles {
		t.Fatalf("new hello on old payload: %+v %v", n, err)
	}
}
