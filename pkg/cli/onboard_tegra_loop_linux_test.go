//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// The in-place Jetson --no-capture path (the bench, 14a D6) on a real
// ext4/xfs partition of a loop disk (root and ADMRL_ONBOARD_LOOP_TEST=1,
// onboard-priv): a used root whose free space is fragmented low. The
// installer is steered (also on a first run, when the stage directory does
// not exist yet) and the map is placed while the ballast below the floor
// is held, so CheckTegraStaged passes: every staged byte lies at or above
// head + MainNeed, and no ballast is left. Reviewer repro B1.
func TestOnboardTegraInPlacePlacementLoop(t *testing.T) {
	onboardtest.NeedLoop(t)
	for _, fstype := range []string{"ext4", "xfs"} {
		for _, fresh := range []bool{true, false} {
			name := fstype + "/rerun"
			if fresh {
				name = fstype + "/fresh"
			}
			t.Run(name, func(t *testing.T) {
				loop := onboardtest.LoopDisk(t, 8*onboard.GiB)
				mnt := onboardtest.MountFS(t, "/dev/"+loop+"p2", fstype)
				onboardtest.FragmentLow(t, mnt, 6000)
				stageDir := filepath.Join(mnt, "admrl-onboard")
				if !fresh {
					if err := os.MkdirAll(stageDir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				h := onboard.DefaultHost()
				rep := onboard.Preflight(h, onboard.Options{Disk: loop, StageDir: stageDir, AllowLoop: true, Handoff: onboard.HandoffKexec})
				if rep.Target == nil || rep.StagePart == nil {
					t.Fatalf("preflight: %v", rep.Problems)
				}
				rep.Tegra = true // the container is not a Jetson; the staging path is the same

				data := make([]byte, 60<<20)
				rand.New(rand.NewSource(1)).Read(data) // #nosec G404 -- test data
				sum := sha256.Sum256(data)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.ServeContent(w, r, "installer.iso", time.Time{}, bytes.NewReader(data))
				}))
				t.Cleanup(srv.Close)
				dl := onboard.BuildDownload{URL: srv.URL + "/installer.iso", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}

				f := newOnboardFixture(t)
				var out, errb lockedBuf
				r := &onboardRun{e: &Env{stdout: &out, stderr: &errb}, f: &onboardFlags{noCapture: true}, h: h, rep: rep, sess: startFixtureSession(t, f)}
				ctx := context.Background()
				if _, err := r.tegraFetch(ctx, dl); err != nil {
					t.Fatal(err)
				}
				if r.steer == nil {
					t.Fatalf("the installer download was not steered\n%s", errb.String())
				}
				staged, head, err := r.tegraStage(ctx, dl, nil)
				floor := onboard.TegraStagedFloor(head, 0)
				if staged != nil {
					low := int64(-1)
					for _, e := range staged.Map.File(onboard.FileInstaller).Extents {
						if low < 0 || e.Offset < low {
							low = e.Offset
						}
					}
					t.Logf("floor %d, installer lowest %d, map at %d", floor, low, staged.MapOffset)
				}
				if err != nil {
					t.Fatalf("staging refused after the full download: %v", err)
				}
				if staged.MapOffset < floor {
					t.Fatalf("map at %d below %d", staged.MapOffset, floor)
				}
				if r.steer != nil {
					t.Fatal("ballast still held after staging")
				}
				if left, _ := filepath.Glob(filepath.Join(stageDir, onboard.BallastPrefix+"*")); len(left) != 0 {
					t.Fatalf("ballast left: %v", left)
				}
				ents, _ := os.ReadDir(stageDir)
				var names []string
				for _, e := range ents {
					names = append(names, e.Name())
				}
				if strings.Join(names, ",") != "installer.iso,installer.iso.sha256,onboard.map" {
					t.Fatalf("stage dir %v", names)
				}
				// The map on the disk is what the cmdline names.
				disk, err := os.Open("/dev/" + loop) // #nosec G304 -- the test's loop disk
				if err != nil {
					t.Fatal(err)
				}
				defer disk.Close()
				got := make([]byte, staged.MapLength)
				if _, err := disk.ReadAt(got, staged.MapOffset); err != nil || !bytes.Equal(got, staged.MapBytes) {
					t.Fatalf("map on disk differs: %v", err)
				}
			})
		}
	}
}
