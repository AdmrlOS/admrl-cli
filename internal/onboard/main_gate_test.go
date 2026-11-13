package onboard

import (
	"strings"
	"testing"
)

// Regression tests for the main-size gate (addendum E6/E8) and the stage
// directory exclusion (E9).

func zeroSHA() string { return strings.Repeat("0", 64) }

// x86-nvidia builds lay out 1 GiB boot slots (partition-layout.json
// boot_bytes): a capture that fits under the default 600 MiB head is
// refused once the head comes from the ISO.
func TestNvidiaHeadInPlaceGate(t *testing.T) {
	const unpacked = 20 * GiB
	need := MainNeed(unpacked)
	lowest := alignUp(AdmiralHeadBytes+need, MiB) + 64*MiB // 64 MiB to spare under the default head
	m := &Map{DiskBytes: 256 * GiB, Session: "s1", CaptureUnpackedBytes: unpacked, Files: []File{
		{Name: FileInstaller, Size: 4096, SHA256: zeroSHA(), Extents: []Extent{{Offset: lowest + 30*GiB, Length: 4096}}},
		{Name: FileCapture, Size: 4096, SHA256: zeroSHA(), Extents: []Extent{{Offset: lowest, Length: 4096}}},
		{Name: FileKit, Size: 4096, SHA256: zeroSHA(), Extents: []Extent{{Offset: lowest + GiB, Length: 4096}}},
	}}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := CheckInPlaceCapture(m, HeadBytes(DefaultBootBytes)); err != nil {
		t.Fatalf("600 MiB slots: %v", err)
	}
	nvidia := HeadBytes(LargeBootBytes)
	// The installer's arithmetic for 1 GiB boot slots.
	if nvidia != int64(layoutFirstBytes+layoutESPBytes+2*1024*MiB+layoutDataBytes) || nvidia/MiB != 3273 {
		t.Fatalf("head %d MiB", nvidia/MiB)
	}
	err := CheckInPlaceCapture(m, nvidia)
	if err == nil || !strings.Contains(err.Error(), "too low on the disk") || !strings.Contains(err.Error(), "--stage") {
		t.Fatalf("1 GiB slots: %v", err)
	}
	if EstimatedBootBytes(BoardX86Nvidia) != LargeBootBytes || EstimatedBootBytes(BoardX86) != DefaultBootBytes || HeadBytes(DefaultBootBytes) != AdmiralHeadBytes {
		t.Fatal("board estimates")
	}
}

// --stage: a capture whose unpacked size cannot fit on the target disk is
// refused by the estimate gate and by the map gate.
func TestStageMainGate(t *testing.T) {
	target := &Disk{Path: "/dev/sda", Bytes: 64 * GiB}
	r := &Report{Target: target, StageDisk: &Disk{Path: "/dev/sdb", Bytes: 256 * GiB}}
	unpacked := int64(80 * GiB) // more than the whole target disk
	p := CheckMainRoom(r, AdmiralHeadBytes, unpacked, 48*GiB)
	if len(p) != 1 || !strings.Contains(p[0], "/dev/sda (64.0 GiB) is too small for this capture") {
		t.Fatalf("estimate gate: %v", p)
	}
	m := &Map{DiskBytes: 256 * GiB, StageDiskBytes: 256 * GiB, TargetBytes: target.Bytes, Session: "s1", CaptureUnpackedBytes: unpacked, Files: []File{
		{Name: FileInstaller, Size: 4096, SHA256: zeroSHA(), Extents: []Extent{{Offset: MiB, Length: 4096}}},
		{Name: FileCapture, Size: 4096, SHA256: zeroSHA(), Extents: []Extent{{Offset: 2 * MiB, Length: 4096}}},
		{Name: FileKit, Size: 4096, SHA256: zeroSHA(), Extents: []Extent{{Offset: 3 * MiB, Length: 4096}}},
	}}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	err := CheckInPlaceCapture(m, AdmiralHeadBytes)
	if err == nil || !strings.Contains(err.Error(), "does not fit on the target disk") {
		t.Fatalf("map gate: %v", err)
	}
	// Exactly at the limit: main = target - GPT backup area - head.
	m.CaptureUnpackedBytes = 40 * GiB
	m.TargetBytes = AdmiralHeadBytes + MainNeed(m.CaptureUnpackedBytes) + gptTailBytes
	if err := CheckInPlaceCapture(m, AdmiralHeadBytes); err != nil {
		t.Fatalf("fits exactly: %v", err)
	}
	m.TargetBytes -= 512
	if CheckInPlaceCapture(m, AdmiralHeadBytes) == nil {
		t.Fatal("one sector short accepted")
	}
	if p := CheckMainRoom(&Report{Target: &Disk{Bytes: m.TargetBytes + 512}, StageDisk: &Disk{}}, AdmiralHeadBytes, 40*GiB, GiB); len(p) != 0 {
		t.Fatalf("estimate gate at the limit: %v", p)
	}
}

// The staging directory stays out even when --include names a parent.
func TestStageDirAlwaysExcluded(t *testing.T) {
	for _, in := range [][]string{{"/var/lib"}, {"/var"}, {DefaultStageDir}} {
		r := newCaptureRules(CaptureOptions{Include: in})
		for _, p := range []string{DefaultStageDir, DefaultStageDir + "/capture.tar", DefaultStageDir + "/installer.iso"} {
			if got := r.decide(p); got != selExclude {
				t.Errorf("decide(%s) = %d with --include %v, want selExclude", p, got, in)
			}
		}
		if r.decide("/var/lib/docker") != selInclude && in[0] != DefaultStageDir {
			t.Errorf("--include %v does not bring back /var/lib/docker", in)
		}
		if mountCaptured(DefaultStageDir, in, nil) || mountCaptured(DefaultStageDir+"/x", in, nil) {
			t.Errorf("a mount in the stage directory is captured with --include %v", in)
		}
	}
	r := newCaptureRules(CaptureOptions{})
	for _, p := range []string{"/var/log/lastlog", "/var/log/faillog"} {
		if r.decide(p) != selInclude {
			t.Errorf("%s not included by default", p)
		}
	}
	if r.decide("/var/log/syslog") != selInclude {
		t.Error("/var/log/syslog excluded")
	}
}

func TestParsePartitionLayout(t *testing.T) {
	for in, want := range map[string]int64{`{"boot_bytes":1073741824}`: GiB, `{"boot_bytes":629145600}` + "\n": 600 * MiB} {
		got, err := ParsePartitionLayout([]byte(in))
		if err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{`{"boot_bytes":0}`, `{}`, `{"boot_bytes":1048577}`, `{"boot_bytes":33554432}`, `{"boot_bytes":9663676416}`, `nope`} {
		if _, err := ParsePartitionLayout([]byte(in)); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestSparseRule(t *testing.T) {
	for _, c := range []struct {
		size, data int64
		want       bool
	}{
		{GiB, 16 << 10, true},
		{GiB, GiB/2 - 1, true},
		{GiB, GiB / 2, false},
		{SparseMinBytes, 0, false}, // not over 64 MiB
		{SparseMinBytes + 1, 0, true},
	} {
		if IsSparse(c.size, c.data) != c.want {
			t.Errorf("IsSparse(%d, %d) != %v", c.size, c.data, c.want)
		}
	}
	var files []SparseFile
	for i := 0; i < 12; i++ {
		files = append(files, SparseFile{Path: "/srv/f" + string(rune('a'+i)), Size: GiB, Data: 4096})
	}
	msg := (&SparseError{Files: files}).Error()
	for _, want := range []string{"/srv/fa: 1.0 GiB, 4096 bytes of data", "... and 2 more", "--exclude <path>", "--include-sparse"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "/srv/fk") {
		t.Errorf("more than 10 listed:\n%s", msg)
	}
}
