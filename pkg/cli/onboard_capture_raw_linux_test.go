//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// With --stage the capture and the kit go straight onto the raw device,
// after the room the installer takes; nothing is written to the root
// filesystem.
func TestOnboardWriteCaptureRaw(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	f.m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 256 * onboard.MiB, NoGPT: true})
	h := f.m.Host()
	rep := onboard.Preflight(h, onboard.Options{Stage: "sdb"})
	if rep.StageDisk == nil {
		t.Fatalf("preflight: %v", rep.Problems)
	}
	var out, errb lockedBuf
	r := &onboardRun{e: &Env{stdout: &out, stderr: &errb}, f: &onboardFlags{}, h: h, rep: rep, sess: startFixtureSession(t, f), capture: true}
	if err := r.collectKit(context.Background()); err != nil {
		t.Fatal(err)
	}
	installer := 20*onboard.MiB + 5
	files, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: installer})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "" || files[0].Offset != onboard.RawStageOffset(installer) || files[0].Size != int64(len("docker-save-archive")) ||
		files[1].Offset != files[0].Offset+onboard.MiB || files[1].Size <= 0 || l.calls != 1 {
		t.Fatalf("%+v", files)
	}
	dev, err := os.Open(filepath.Join(f.m.Root, "dev/sdb")) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	buf := make([]byte, files[0].Size)
	if _, err := dev.ReadAt(buf, files[0].Offset); err != nil || string(buf) != "docker-save-archive" {
		t.Fatalf("%q %v", buf, err)
	}
	if _, err := os.Stat(filepath.Join(f.m.Root, "var/lib/admrl-onboard")); err == nil {
		t.Fatal("raw capture wrote to the root filesystem")
	}
	if r.compose == nil {
		t.Fatal("no compose")
	}
}
