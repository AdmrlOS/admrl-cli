package onboard

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const testGUID = "a1b2c3d4-e5f6-4789-8abc-def012345678"

func TestGUIDMixedEndian(t *testing.T) {
	g, err := ParseGUID(testGUID)
	if err != nil {
		t.Fatal(err)
	}
	// UEFI spec appendix A: the first three fields are little-endian.
	if want := unhex(t, "d4c3b2a1 f6e5 8947 8abc def012345678"); !bytes.Equal(g[:], want) {
		t.Fatalf("got % x", g)
	}
	if GUIDString(g) != testGUID {
		t.Fatalf("round trip %s", GUIDString(g))
	}
	for _, bad := range []string{"", "a1b2c3d4e5f647898abcdef012345678", "zzb2c3d4-e5f6-4789-8abc-def012345678"} {
		if _, err := ParseGUID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Hand-assembled from UEFI 2.10 sections 3.1.3 (EFI_LOAD_OPTION), 10.3.5.1
// (Hard Drive) and 10.3.5.4 (File Path).
func TestLoadOptionGolden(t *testing.T) {
	g, _ := ParseGUID(testGUID)
	hd := HardDriveNode(1, 2048, 1048576, g)
	wantHD := unhex(t, `04 01 2a00  01000000  0008000000000000  0000100000000000
		d4c3b2a1f6e589478abcdef012345678  02 02`)
	if !bytes.Equal(hd, wantHD) {
		t.Fatalf("HD node\n got % x\nwant % x", hd, wantHD)
	}
	fp := FilePathNode(`\EFI\a`)
	wantFP := unhex(t, `04 04 1200  5c00 4500 4600 4900 5c00 6100 0000`)
	if !bytes.Equal(fp, wantFP) {
		t.Fatalf("file path\n got % x\nwant % x", fp, wantFP)
	}
	dp := append(append(append([]byte{}, hd...), fp...), EndNode()...)
	opt, err := EncodeLoadOption(LoadOptionActive, "A", dp, UTF16LE("x", true))
	if err != nil {
		t.Fatal(err)
	}
	want := append(append(unhex(t, "01000000 4000 4100 0000"), dp...), unhex(t, "7800 0000")...)
	if !bytes.Equal(opt, want) {
		t.Fatalf("load option\n got % x\nwant % x", opt, want)
	}
	if LoadOptionDescription(opt) != "A" {
		t.Fatalf("description %q", LoadOptionDescription(opt))
	}
	k, err := KernelLoadOption("A", 1, 2048, 1048576, g, `\EFI\a`, "x")
	if err != nil || !bytes.Equal(k, opt) {
		t.Fatalf("KernelLoadOption differs: %v", err)
	}
}

func TestEFIVarPayloadAndNames(t *testing.T) {
	p := EFIVarPayload(EFIVarAttrs, []byte{0x03, 0x00})
	if !bytes.Equal(p, []byte{0x07, 0, 0, 0, 0x03, 0x00}) {
		t.Fatalf("% x", p)
	}
	if BootVarName(0x1a) != "Boot001A-8be4df61-93ca-11d2-aa0d-00e098032b8c" {
		t.Fatal(BootVarName(0x1a))
	}
	if LoadOptionDescription([]byte{1}) != "" || LoadOptionDescription(unhex(t, "01000000 0000 4100 4200")) != "" {
		t.Fatal("malformed option has a description")
	}
	if !bytes.Equal(UTF16LE("é", false), []byte{0xe9, 0x00}) {
		t.Fatal("utf16")
	}
}
