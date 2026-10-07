package pqcstream

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The tunnel's PQC framing must match the device byte for byte, so this
// package is a verbatim copy of admrl-initram internal/pkg/pqcstream (which
// cannot be imported: it is internal). When the device checkout sits next
// to this repo (the usual workspace layout), fail if the copies drift.
// Override the location with ADMRL_INIT_DIR.
func TestMatchesDeviceCopy(t *testing.T) {
	dir := os.Getenv("ADMRL_INIT_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "admiral-init")
	}
	device := filepath.Join(dir, "internal", "pkg", "pqcstream", "pqc_stream.go")
	want, err := os.ReadFile(device)
	if err != nil {
		t.Skipf("device checkout not found (%v); set ADMRL_INIT_DIR to check for drift", err)
	}
	got, err := os.ReadFile("pqc_stream.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("pqc_stream.go differs from %s: copy it over (the wire format must match the device)", device)
	}
}
