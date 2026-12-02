//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// Jetson Orin (Tegra234) steps of `admrl onboard` (device-onboard-arm64-
// design.md 4.1, contract 14b). None of them runs on x86.

// codeBoardUnavailable is the build route's refusal of an unknown or not
// ready --board (HTTP 400); its message names the valid ids.
const codeBoardUnavailable = "onboard_board_unavailable"

// buildErr is apiErr for the build request; the board refusal is shown as
// the backend words it.
func (r *onboardRun) buildErr(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Code == codeBoardUnavailable {
		return ae
	}
	return r.apiErr(err, "request the installer build")
}

// tegraBuildL4T checks the build reply's l4t_release against the boot
// firmware before anything is written (no ballast, download or --stage
// write yet). It reports whether a readable release was checked; without one
// (absent or unreadable) the media check after the download is the only check.
func (r *onboardRun) tegraBuildL4T(b *onboard.BuildStatus) (bool, error) {
	rel := b.L4TRelease
	if rel == "" {
		return false, nil
	}
	if !onboard.ValidL4TRelease(rel) {
		// The server value is unreadable, not a mismatch: the session is
		// not failed for it. The check after the download (CheckMedia)
		// is the one that remains.
		r.warnf("the installer build's l4t_release %q is not readable (expected N.N or N.N.N), so it cannot be checked before the download; the installer media is checked against the boot firmware (L4T %s) after the download instead",
			rel, onboard.L4TString(r.rep.ESRTVersion))
		return false, nil
	}
	if err := onboard.CheckL4T(r.rep.ESRTVersion, rel); err != nil {
		return true, fmt.Errorf("%w. Nothing was changed", err)
	}
	r.buildRelease = rel
	return true, nil
}

// tegraMedia downloads the installer before the capture, steered above
// Admiral's partitions and main in place (the installer keeps it for its
// rescue boot, 14b), reads its root filesystem and refuses an L4T release
// the firmware cannot boot. Nothing but the stage directory (or the
// --stage disk) is written.
func (r *onboardRun) tegraMedia(ctx context.Context, dl onboard.BuildDownload) error {
	rep := r.rep
	st, err := r.tegraFetch(ctx, dl)
	if err != nil {
		return err
	}
	if r.capture {
		// The capture steers its own ballast (the installer already sits
		// above the floor).
		r.steer.Remove()
		r.steer = nil
	}
	m, err := onboardNewHandoff(r.h, rep, r.e.stdout).Media(ctx, st)
	if m == nil {
		return fmt.Errorf("read the installer: %w. %s", err, r.downloadedNote(dl))
	}
	if err != nil {
		r.warnf("%v", err)
	}
	r.media = m
	if err := onboard.CheckMedia(rep, m); err != nil {
		return fmt.Errorf("%w. %s", err, r.downloadedNote(dl))
	}
	r.out("Installer L4T %s matches the boot firmware (L4T %s).", m.L4TRelease, onboard.L4TString(rep.ESRTVersion))
	if r.capture && len(m.DriverLibraries) == 0 {
		return fmt.Errorf("the installer has no NVIDIA driver manifest (%s), so the capture cannot point this system's driver libraries at Admiral's; use --no-capture", onboard.TegraDriverManifest)
	}
	return nil
}

// downloadedNote says what a refusal after the installer download leaves
// behind, and how to remove it.
func (r *onboardRun) downloadedNote(dl onboard.BuildDownload) string {
	if d := r.rep.StageDisk; d != nil {
		return fmt.Sprintf("The installer (%s) was written to the --stage disk %s, whose earlier contents are overwritten; nothing else was changed", onboard.HumanBytes(dl.Size), d.Path)
	}
	dir := r.rep.StageDir
	return fmt.Sprintf("The installer (%s) was downloaded to %s/%s; nothing else was changed. Remove it with: rm %s/%s %s/%s",
		onboard.HumanBytes(dl.Size), dir, onboard.InstallerName, dir, onboard.InstallerName, dir, onboard.InstallerSumName)
}

// tegraFetch downloads the installer (steered in place) and returns where
// it is. The ballast stays on r.steer until the map is written.
func (r *onboardRun) tegraFetch(ctx context.Context, dl onboard.BuildDownload) (*onboard.Staged, error) {
	if r.rep.StagePart != nil {
		if err := r.steerInstaller(ctx, dl); err != nil {
			return nil, err
		}
	}
	r.stager = r.newStager(ctx, dl, nil)
	r.out("Downloading the installer (%s).", onboard.HumanBytes(dl.Size))
	st, err := r.stager.FetchInstaller(ctx)
	r.closeLine()
	return st, err
}

// tegraStage writes the map (in place at or above head + MainNeed while
// the ballast below it is still held), then releases the ballast and
// refuses any staged file below that floor. It returns the head.
func (r *onboardRun) tegraStage(ctx context.Context, dl onboard.BuildDownload, extra []onboard.StageFile) (*onboard.Staged, int64, error) {
	head := r.tegraHead()
	if r.rep.StagePart != nil && r.stager != nil {
		r.stager.MapHead = head
	}
	st, err := r.stage(ctx, dl, extra)
	// The installer and map are written: the ballast can go (14b).
	r.steer.Remove()
	r.steer = nil
	if err != nil {
		return nil, head, err
	}
	if err := onboard.CheckTegraStaged(st, head); err != nil {
		return nil, head, err
	}
	return st, head, nil
}

// steerInstaller fills the stage filesystem with ballast and frees it above
// head + MainNeed, so the installer (and then the map) is written there. A
// filesystem without fallocate or FIEMAP runs unsteered; the staged check
// (CheckTegraStaged) still refuses a low installer before the handoff. The
// stage directory is created first: steering needs it to exist.
func (r *onboardRun) steerInstaller(ctx context.Context, dl onboard.BuildDownload) error {
	dir := r.h.P(r.rep.StageDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", r.rep.StageDir, err)
	}
	if !onboardSteerOn(dir, r.rep.StagePart) {
		return nil
	}
	left := max(dl.Size-onboard.InstallerHave(r.h, r.rep.StageDir, dl), 0)
	_, floor, err := r.stageFloor(left + 2*onboard.Block)
	if err != nil {
		return err
	}
	need := floor + left + left/4
	s, err := onboard.SteerCapture(ctx, dir, r.rep.StagePart.Start, onboard.SteerFloor(r.steerHead(), r.captureUnpackedEst), need, left+onboard.MiB)
	if errors.Is(err, onboard.ErrSteerUnsupported) {
		r.warnf("cannot steer the installer above Admiral's partitions (%v); writing it where the filesystem puts it", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("the installer: %w", err)
	}
	r.steer = s
	return nil
}

// tegraHead is the start of main from the media's boot slot size, else
// 1 GiB slots (the Tegra build's size).
func (r *onboardRun) tegraHead() int64 {
	if r.media != nil && r.media.BootBytes > 0 {
		return onboard.HeadBytes(r.media.BootBytes)
	}
	r.warnf("the installer image has no %s; assuming 1 GiB boot slots", onboard.PartitionLayoutPath)
	return onboard.HeadBytes(onboard.LargeBootBytes)
}

func (r *onboardRun) warnf(format string, a ...any) {
	fmt.Fprintf(r.e.stderr, "warning: "+format+"\n", a...)
}
