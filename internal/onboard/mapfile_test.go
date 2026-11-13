package onboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

const (
	shaA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	shaB = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752"
	shaC = "fd61a03af4f77d870fc21e05e7e80678095c92d808cfb3b5c279ee04c74aca13"
)

func sampleMap() *Map {
	return &Map{DiskBytes: 512110190592, Session: "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", Files: []File{
		{Name: FileInstaller, Size: 1048577000, SHA256: shaA, Extents: []Extent{
			{Offset: 538968064, Length: 536870912}, {Offset: 2147483648, Length: 511709184}}},
	}}
}

// The exact bytes: header, lines in contract order, then '#' padding to 4096.
func TestMapEncodeGolden(t *testing.T) {
	got, err := sampleMap().Encode()
	if err != nil {
		t.Fatal(err)
	}
	body := "admrl-onboard-map 1\n" +
		"disk_bytes 512110190592\n" +
		"session 6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f\n" +
		"file installer 1048577000 " + shaA + "\n" +
		"ext 538968064 536870912\n" +
		"ext 2147483648 511709184\n" +
		"end\n"
	r := 4096 - len(body)
	var pad strings.Builder
	for r >= 128 {
		pad.WriteString(strings.Repeat("#", 63) + "\n")
		r -= 64
	}
	pad.WriteString(strings.Repeat("#", r-1) + "\n")
	want := body + pad.String()
	if len(want) != 4096 {
		t.Fatalf("golden is %d bytes", len(want))
	}
	if string(got) != want {
		t.Fatalf("encode mismatch:\n got %q\nwant %q", got, want)
	}
	// Pin the bytes so a change to the padding rule is deliberate.
	sum := sha256.Sum256(got)
	if h := hex.EncodeToString(sum[:]); h != goldenMapSHA {
		t.Fatalf("golden sha256 changed: %s", h)
	}
	if !strings.HasPrefix(MapArg(538968064+1048576, 4096, got), "admrl.onboard=1,540016640,4096,"+goldenMapSHA) {
		t.Fatalf("cmdline arg: %s", MapArg(540016640, 4096, got))
	}
}

const goldenMapSHA = "0e44a66e4636e76a0d9536efa8ba4832702a0ae7562546f7dc84eb8cf242b9a3"

func TestMapStageGoldenAndRoundTrip(t *testing.T) {
	m := &Map{DiskBytes: 32 * GiB, StageDiskBytes: 32 * GiB, TargetBytes: 512110190592, TargetSerial: "SN0001TEST",
		Session: "s-1", CaptureUnpackedBytes: 123456789, Files: []File{
			{Name: FileInstaller, Size: 5000, SHA256: shaA, Extents: []Extent{{Offset: MiB, Length: 8192}}},
			{Name: FileCapture, Size: 4096, SHA256: shaB, Extents: []Extent{{Offset: 2 * MiB, Length: 4096}}},
			{Name: FileKit, Size: 1, SHA256: shaC, Extents: []Extent{{Offset: 3 * MiB, Length: 4096}}},
		}}
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head := "admrl-onboard-map 1\ndisk_bytes 34359738368\nstage_disk_bytes 34359738368\ntarget_bytes 512110190592\n" +
		"target_serial SN0001TEST\nsession s-1\ncapture_unpacked_bytes 123456789\nfile installer 5000 " + shaA + "\next 1048576 8192\n" +
		"file capture 4096 " + shaB + "\next 2097152 4096\nfile kit 1 " + shaC + "\next 3145728 4096\nend\n"
	if !bytes.HasPrefix(b, []byte(head)) || len(b) != 4096 {
		t.Fatalf("stage map:\n%q", b[:len(head)+8])
	}
	back, err := ParseMap(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := back.Encode()
	if !bytes.Equal(b, b2) {
		t.Fatal("round trip changed the bytes")
	}
	if back.File(FileKit) == nil || back.File(FileKit).Size != 1 {
		t.Fatalf("kit: %+v", back.File(FileKit))
	}
}

func TestMapPaddingEdges(t *testing.T) {
	for n := 4000; n <= 4200; n++ {
		p := padding(n)
		if (n+len(p))%Block != 0 {
			t.Fatalf("n=%d: padded to %d", n, n+len(p))
		}
		for _, l := range strings.SplitAfter(string(p), "\n") {
			if l == "" {
				continue
			}
			if !strings.HasPrefix(l, "#") || !strings.HasSuffix(l, "\n") || len(l) > 127 {
				t.Fatalf("n=%d: bad padding line %q", n, l)
			}
		}
	}
	if len(padding(4095)) != 4097 { // one byte cannot hold "#\n": a whole block more
		t.Fatalf("4095: %d", len(padding(4095)))
	}
	if padding(8192) != nil {
		t.Fatal("aligned input needs no padding")
	}
}

func TestMapValidate(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Map)
		want string
	}{
		{"no installer", func(m *Map) { m.Files[0].Name = FileCapture }, "installer file is required"},
		{"unknown file", func(m *Map) { m.Files[0].Name = "extra" }, "unknown file"},
		{"misaligned", func(m *Map) { m.Files[0].Extents[0].Offset++ }, "aligned"},
		{"short", func(m *Map) { m.Files[0].Size = 4 * GiB }, "extents cover"},
		{"extra extent", func(m *Map) {
			m.Files[0].Extents = append(m.Files[0].Extents, Extent{Offset: 3 * GiB, Length: 4096})
		}, "last extent is beyond"},
		{"past disk", func(m *Map) { m.DiskBytes = 2 * GiB }, "past the end"},
		{"sha", func(m *Map) { m.Files[0].SHA256 = strings.ToUpper(shaA) }, "sha256"},
		{"session", func(m *Map) { m.Session = "a b" }, "session"},
		{"serial without stage", func(m *Map) { m.TargetSerial = "X" }, "target_serial"},
		{"stage without target", func(m *Map) { m.StageDiskBytes = GiB }, "come together"},
	}
	for _, c := range cases {
		m := sampleMap()
		c.edit(m)
		if _, err := m.Encode(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
	}
}

func TestParseMapRejects(t *testing.T) {
	good, err := sampleMap().Encode()
	if err != nil {
		t.Fatal(err)
	}
	bad := func(s string) []byte { b := []byte(s); return append(b, padding(len(b))...) }
	for name, in := range map[string][]byte{
		"length":      good[:4095],
		"header":      bad("admrl-onboard-map 2\nend\n"),
		"no end":      bytes.Replace(good, []byte("end\n"), []byte("#nd\n"), 1),
		"after end":   bad(strings.Replace(string(good[:200]), "end\n", "end\next 1 2\n", 1)),
		"ext first":   bad("admrl-onboard-map 1\ndisk_bytes 4096\next 0 4096\nend\n"),
		"bad number":  bad("admrl-onboard-map 1\ndisk_bytes 0x10\nend\n"),
		"leading +":   bad("admrl-onboard-map 1\ndisk_bytes +4096\nend\n"),
		"unknown key": bad("admrl-onboard-map 1\nfoo 1\nend\n"),
	} {
		if _, err := ParseMap(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKernelCmdline(t *testing.T) {
	mb, _ := sampleMap().Encode()
	got := KernelCmdline(4096, 4096, mb)
	want := "rw quiet loglevel=3 console=tty0 console=ttyS0,115200 rdinit=/init admiral=autoinstaller admrl.onboard=1,4096,4096," + goldenMapSHA
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestSafeSerial(t *testing.T) {
	for in, want := range map[string]string{"  SN0001  ": "SN0001", "WD 123": "", "": "", "a/b": "", "S3Z9-NB0K_1.2": "S3Z9-NB0K_1.2"} {
		if got := SafeSerial(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
