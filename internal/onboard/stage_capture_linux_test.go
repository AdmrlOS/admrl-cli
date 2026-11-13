//go:build linux

package onboard

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Capture and kit written straight onto a raw --stage device (a regular
// file stands in for it), then staged with the installer: the map lists all
// three and every file reads back from the device.
func TestRawStageCaptureAndKit(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "dev/sdb")
	if err := os.MkdirAll(filepath.Dir(dev), 0o700); err != nil {
		t.Fatal(err)
	}
	const devBytes = 64 << 20
	f, err := os.Create(dev) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(devBytes); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	h := &Host{Root: root}
	r := &Report{StageDisk: &Disk{Name: "sdb", Path: "/dev/sdb", Bytes: devBytes}, Target: &Disk{Name: "sda", Path: "/dev/sda", Bytes: 32 << 30, KernelSerial: "S1"}}
	iso, sum := isoPayload(3<<20 + 17)

	w, err := OpenRawStage(h, r, RawStageOffset(int64(len(iso))))
	if err != nil {
		t.Fatal(err)
	}
	capData := []byte(strings.Repeat("layer", 300000))
	if _, err := w.Write(capData); err != nil {
		t.Fatal(err)
	}
	next := w.End()
	capFile, err := w.Finish(FileCapture)
	if err != nil {
		t.Fatal(err)
	}
	capFile.UnpackedBytes = 3 * int64(len(capData))
	kw, err := OpenRawStage(h, r, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kw.Write([]byte("kit-tar")); err != nil {
		t.Fatal(err)
	}
	kitFile, err := kw.Finish(FileKit)
	if err != nil {
		t.Fatal(err)
	}
	if capFile.Offset != 5<<20 || kitFile.Offset != next || capFile.Size != int64(len(capData)) {
		t.Fatalf("%+v %+v", capFile, kitFile)
	}
	s := &Stager{Host: h, Report: r, Session: "s-raw", Download: BuildDownload{URL: serve(t, iso), SHA256: sum, Size: int64(len(iso))},
		Extra: []StageFile{capFile, kitFile}}
	st, err := s.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Map.File(FileCapture) == nil || st.Map.File(FileKit) == nil || st.Map.File(FileKit).SHA256 != kitFile.SHA256 ||
		st.Map.CaptureUnpackedBytes != capFile.UnpackedBytes {
		t.Fatalf("%+v", st.Map)
	}
	disk, err := os.Open(dev) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	for _, fl := range st.Map.Files {
		if err := VerifyFile(disk, fl); err != nil {
			t.Fatalf("%s: %v", fl.Name, err)
		}
	}
	if err := CheckInPlaceCapture(st.Map, AdmiralHeadBytes); err != nil {
		t.Fatalf("raw map that fits the target refused: %v", err)
	}

	// A file overlapping the installer, or past the device end, is refused.
	bad := capFile
	bad.Offset = MiB
	s.Extra = []StageFile{bad, kitFile}
	if _, err := s.Stage(context.Background()); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlap accepted: %v", err)
	}
	big, err := OpenRawStage(h, r, devBytes-2*MiB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := big.Write(make([]byte, 10)); err == nil {
		t.Fatal("write past the cleared tail accepted")
	}
	_ = big.Close()
	if _, err := OpenRawStage(h, r, MiB+1); err == nil {
		t.Fatal("unaligned offset accepted")
	}
	// In place, an extra without a path is refused.
	inPlace := &Stager{Host: h, Report: &Report{}, Extra: []StageFile{kitFile}}
	if _, err := inPlace.Stage(context.Background()); err == nil {
		t.Fatal("pathless in-place file accepted")
	}
}
