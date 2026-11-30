//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"golang.org/x/sys/unix"
)

// Capture (design spec 2, contract 6.1): the restore kit and the
// pre-admiral image, written before the installer is staged. The image is
// produced by onboard.NewLayerWriter (a separate change); this file owns the
// flow around it.

// Staged file names of the capture under the stage directory.
const (
	captureFileName = onboard.CaptureName
	kitFileName     = onboard.KitName
)

// Seams for tests.
var (
	// onboardKitRun runs the kit's read-only tools (blkid, dumpe2fs, xfs_info).
	onboardKitRun = onboard.RunTool
	// onboardScanSparse lists the large sparse files the capture would store.
	onboardScanSparse = onboard.ScanSparse
	// onboardCaptureEvery spaces the progress events posted while the
	// capture runs (addendum F3: at least one a minute, so the dashboard
	// never shows a live capture as stalled). The event call itself is
	// bounded to 10 s, so the longest gap is about 55 s.
	onboardCaptureEvery = 45 * time.Second
	// onboardStopUnit stops one systemd unit for --capture-stop.
	onboardStopUnit = func(ctx context.Context, unit string) error {
		out, err := exec.CommandContext(ctx, "systemctl", "stop", "--", unit).CombinedOutput() // #nosec G204 -- unit names validated by onboardFlags.validate
		if err != nil {
			return fmt.Errorf("systemctl stop %s: %v: %s", unit, err, firstOutputLine(out))
		}
		return nil
	}
)

func firstOutputLine(b []byte) string {
	s := string(b)
	for i, c := range s {
		if c == '\n' {
			return s[:i]
		}
	}
	return s
}

// captureAllowed refuses capture the fleet or the build cannot take, before
// anything is written.
func (r *onboardRun) captureAllowed() error {
	st := r.sess.Start
	if st.RequiresImageSignatures {
		return errors.New(r.policyFleetName() + " requires signed images; the captured OS cannot run there. Use --no-capture, or a fleet without required signatures")
	}
	if onboard.NewLayerWriter == nil {
		return errors.New(onboard.ErrCaptureUnavailable)
	}
	return nil
}

// captureOptions are the layer writer's options from the flags.
func (r *onboardRun) captureOptions() onboard.CaptureOptions {
	o := onboard.CaptureOptions{Root: r.h.P("/"), Include: r.f.include, Exclude: r.f.exclude, Hostname: r.rep.Host.Hostname, TTY: r.f.tty,
		IncludeSparse: r.f.includeSparse}
	if r.media != nil {
		o.TegraLibs = r.media.DriverLibraries
	}
	return o
}

// collectKit reads the restore kit facts (read-only; also on --dry-run).
func (r *onboardRun) collectKit(ctx context.Context) error {
	kc := &onboard.KitCollector{Host: r.h, Report: r.rep, Run: onboardKitRun}
	kb, warn, err := kc.Collect(ctx, r.captureOptions())
	for _, w := range warn {
		fmt.Fprintln(r.e.stderr, "warning: "+w)
	}
	if err != nil {
		return err
	}
	r.kit = kb
	return r.checkSparse(ctx)
}

// checkSparse refuses large sparse files before anything is written
// (addendum E10).
func (r *onboardRun) checkSparse(ctx context.Context) error {
	if r.f.includeSparse {
		return nil
	}
	r.out("Checking the captured files for sparse files.")
	found, err := onboardScanSparse(ctx, r.captureOptions())
	if err != nil {
		return fmt.Errorf("check for sparse files: %w", err)
	}
	if len(found) > 0 {
		return &onboard.SparseError{Files: found}
	}
	return nil
}

// captureEstimate is 0.6 x the used bytes of every filesystem the capture
// walks, each counted once; it also sets the unpacked estimate for the
// main-size gate (addendum D-5).
func (r *onboardRun) captureEstimate() int64 {
	used := r.captureUsed()
	r.captureUnpackedEst = onboard.CaptureUnpackedEstimate(used)
	return onboard.CaptureEstimate(used)
}

// captureUsed is the used bytes of / and every mount the capture walks,
// on any disk (addendum E9).
func (r *onboardRun) captureUsed() int64 {
	h := r.h
	if h.Statfs == nil {
		return 0
	}
	mounts := []string{"/"}
	sources := map[string]bool{} // btrfs subvolumes: one filesystem, a device number each
	for _, m := range onboard.WalkedMounts(h, r.captureOptions()) {
		if m.FSType == "btrfs" {
			if sources[m.Source] {
				continue
			}
			sources[m.Source] = true
		}
		if m.Point != "/" {
			mounts = append(mounts, m.Point)
		}
	}
	seen := map[uint64]bool{}
	var used int64
	for _, m := range mounts {
		if h.StatDev != nil {
			dev, err := h.StatDev(h.P(m))
			if err != nil || seen[dev] {
				continue
			}
			seen[dev] = true
		}
		if _, avail, total, err := h.Statfs(h.P(m)); err == nil && total > avail {
			used += total - avail
		}
	}
	return used
}

// capture writes the image and the kit and returns them for the map; the
// compose for the configuration route is kept on r.
func (r *onboardRun) writeCapture(ctx context.Context, dl onboard.BuildDownload) ([]onboard.StageFile, error) {
	if r.kit == nil {
		return nil, errors.New("internal: the restore kit was not collected")
	}
	if onboard.NewLayerWriter == nil {
		return nil, errors.New(onboard.ErrCaptureUnavailable)
	}
	for _, u := range r.f.captureStop {
		r.out("Stopping %s (it stays stopped).", u)
		if err := onboardStopUnit(ctx, u); err != nil {
			return nil, err
		}
	}
	r.out("Capturing this system (estimated %s). This reads every captured file once and can take a while.", onboard.HumanBytes(r.captureEst))
	r.event(ctx, onboard.EventBuilding, 8, "capturing the running system")
	lw := onboard.NewLayerWriter()
	opts := r.captureOptions()
	beat := &captureBeat{}
	defer r.startCaptureBeat(ctx, beat)()
	if r.rep.StageDisk != nil {
		return r.captureRaw(ctx, lw, opts, dl, beat)
	}
	dir := r.h.P(r.rep.StageDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", r.rep.StageDir, err)
	}
	capPath, kitPath := filepath.Join(dir, captureFileName), filepath.Join(dir, kitFileName)
	r.captureFiles = []string{capPath, kitPath}
	// Room the rest of the onboard still needs on this filesystem: the rest
	// of the installer download and the kit.
	later := dl.Size - onboard.InstallerHave(r.h, r.rep.StageDir, dl)
	later = max(later, 0) + onboard.KitEstimate
	steered := onboardSteerOn(dir, r.rep.StagePart)
	if steered {
		if err := r.steerCapture(ctx, dir, later); err != nil {
			r.dropCapture()
			return nil, err
		}
	}
	reserve := func(n int64) int64 {
		if steered {
			return n
		}
		return 0
	}
	if _, err := writeStageFile(capPath, reserve(r.captureEst), func(f *os.File) (int64, error) {
		g := &spaceGuard{f: f, beat: beat, check: func() error { return r.checkStageFree(later) }}
		res, err := lw.Write(ctx, g, r.kit, opts)
		r.captureRes = res
		return res.Bytes, err
	}); err != nil {
		r.dropCapture()
		return nil, fmt.Errorf("capture: %w", err)
	}
	if err := r.finishCapture(); err != nil {
		r.dropCapture()
		return nil, err
	}
	if _, err := writeStageFile(kitPath, reserve(onboard.KitEstimate), func(f *os.File) (int64, error) { return r.kit.WriteTo(f) }); err != nil {
		r.dropCapture()
		return nil, fmt.Errorf("restore kit: %w", err)
	}
	// The installer download needs the ballast's space; where it lands does
	// not matter. On a Jetson the installer is already above the floor and
	// the ballast stays until the map is written (14b).
	if !r.rep.Tegra {
		r.steer.Remove()
		r.steer = nil
	}
	files := []onboard.StageFile{{Name: onboard.FileCapture, Path: capPath, UnpackedBytes: r.captureRes.UnpackedBytes}, {Name: onboard.FileKit, Path: kitPath}}
	if steered {
		if err := onboard.CheckStagedCapture(files, r.rep.StagePart.Start, r.steerHead()); err != nil {
			r.dropCapture()
			return nil, err
		}
	}
	return files, nil
}

// onboardSteerOn reports whether dir really is on the stage partition, so
// its extents are disk offsets (a test host fakes the partition).
var onboardSteerOn = func(dir string, p *onboard.BlockDev) bool {
	var st unix.Stat_t
	if p == nil || unix.Stat(dir, &st) != nil {
		return false
	}
	return fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)) == p.MajMin
}

// steerHead is the start of main to steer the capture above: before the
// download the boot slot size is unknown, so the larger of the board's
// estimate and the installer's 1 GiB slots.
func (r *onboardRun) steerHead() int64 {
	return onboard.HeadBytes(max(onboard.EstimatedBootBytes(r.rep.Host.Board), onboard.LargeBootBytes))
}

// steerCapture fills the stage filesystem with ballast, then frees all of
// it above the installer's partitions (and below them only if the capture
// still lacks room), so the capture and kit are written there. A filesystem
// without fallocate or FIEMAP runs unsteered, as before.
func (r *onboardRun) steerCapture(ctx context.Context, dir string, later int64) error {
	_, floor, err := r.stageFloor(later)
	if err != nil {
		return err
	}
	// Room the capture needs with a generous allowance for an estimate miss:
	// ballast below the floor is released only if the space above it falls
	// short of this; the space guard reclaims more if that is not enough.
	need := floor + r.captureEst + r.captureEst/4 + onboard.CaptureGuardMargin
	s, err := onboard.SteerCapture(ctx, dir, r.rep.StagePart.Start, onboard.SteerFloor(r.steerHead(), r.captureUnpackedEst), need, r.captureEst+onboard.KitEstimate)
	if errors.Is(err, onboard.ErrSteerUnsupported) {
		fmt.Fprintf(r.e.stderr, "warning: cannot steer the capture above Admiral's partitions (%v); writing it where the filesystem puts it\n", err)
		return nil
	}
	r.steer = s
	return err
}

// captureRaw writes both files straight onto the --stage device after the
// space the installer will take.
func (r *onboardRun) captureRaw(ctx context.Context, lw onboard.LayerWriter, opts onboard.CaptureOptions, dl onboard.BuildDownload, beat *captureBeat) ([]onboard.StageFile, error) {
	w, err := onboard.OpenRawStage(r.h, r.rep, onboard.RawStageOffset(dl.Size))
	if err != nil {
		return nil, err
	}
	res, err := lw.Write(ctx, &beatWriter{w: w, beat: beat}, r.kit, opts)
	r.captureRes = res
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("capture: %w", err)
	}
	next := w.End()
	capFile, err := w.Finish(onboard.FileCapture)
	if err != nil {
		return nil, err
	}
	capFile.UnpackedBytes = res.UnpackedBytes
	if err := r.finishCapture(); err != nil {
		return nil, err
	}
	kw, err := onboard.OpenRawStage(r.h, r.rep, next)
	if err != nil {
		return nil, err
	}
	if _, err := r.kit.WriteTo(kw); err != nil {
		_ = kw.Close()
		return nil, fmt.Errorf("restore kit: %w", err)
	}
	kitFile, err := kw.Finish(onboard.FileKit)
	if err != nil {
		return nil, err
	}
	return []onboard.StageFile{capFile, kitFile}, nil
}

// finishCapture records the image in the kit and renders the compose.
func (r *onboardRun) finishCapture() error {
	res := r.captureRes
	ref := res.ImageRef
	if ref == "" {
		ref = r.kit.Kit().ImageRef
	}
	if !onboard.IsLocalImage(ref) {
		return fmt.Errorf("capture: the image reference %q is not under %s", ref, onboard.LocalImageHost)
	}
	if res.UnpackedBytes <= 0 {
		return errors.New("capture: the layer writer reported no unpacked size")
	}
	r.kit.SetImage(ref, res.Systemd)
	compose, err := onboard.PreAdmiralCompose(onboard.ComposeOptions{
		Systemd: res.Systemd, TTY: r.f.tty, Devices: r.f.devices})
	if err != nil {
		return err
	}
	r.compose = compose
	r.out("Captured %s as %s (%s).", r.rep.Host.Hostname, ref, onboard.HumanBytes(res.Bytes))
	if !res.Systemd {
		fmt.Fprintln(r.e.stderr, "warning: this system does not boot systemd: pre-admiral runs a shell that waits; start your service from its configuration")
	}
	return nil
}

// captureBeat counts the archive bytes written so far for the progress
// events (the layer writer runs on one goroutine, the event loop on
// another).
type captureBeat struct{ written atomic.Int64 }

func (b *captureBeat) add(n int) {
	if b != nil {
		b.written.Add(int64(n))
	}
}

// beatWriter counts what the raw --stage capture writes. It hides every
// interface but Write: the raw device has no WriterAt, so the archive takes
// its two-pass path either way.
type beatWriter struct {
	w    io.Writer
	beat *captureBeat
}

func (b *beatWriter) Write(p []byte) (int, error) {
	n, err := b.w.Write(p)
	b.beat.add(n)
	return n, err
}

// startCaptureBeat posts a progress event every onboardCaptureEvery while
// the capture runs, whether or not bytes are being written (the sizing pass
// of a raw capture and a long read of a big file write nothing), and
// returns the function that stops it and waits for the last post.
func (r *onboardRun) startCaptureBeat(ctx context.Context, beat *captureBeat) (stop func()) {
	bctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	start := time.Now()
	go func() {
		defer wg.Done()
		t := time.NewTicker(onboardCaptureEvery)
		defer t.Stop()
		for {
			select {
			case <-bctx.Done():
				return
			case <-t.C:
				written := beat.written.Load()
				pct := 8
				if r.captureEst > 0 && written >= r.captureEst {
					pct = 9
				}
				r.progress(bctx, onboard.EventBuilding, pct, fmt.Sprintf("capturing the running system: %s elapsed, %s written (estimated %s)",
					time.Since(start).Round(time.Second), onboard.HumanBytes(written), onboard.HumanBytes(r.captureEst)))
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { cancel(); wg.Wait() }) }
}

// spaceCheckEvery is how often (in bytes written) the in-place capture
// checks the free space of the stage filesystem, and the margin it keeps
// above its floor (onboard.CaptureGuardMargin, which the preflight also
// counts).
const spaceCheckEvery = onboard.CaptureGuardMargin

// spaceGuard is the in-place capture file: it fails the write before the
// stage filesystem drops below the free space the preflight keeps
// (addendum E9). WriteAt and Seek pass through (the archive patches its
// layer header in place).
type spaceGuard struct {
	f     *os.File
	beat  *captureBeat
	check func() error
	since int64 // bytes since the last check; the first write checks
	err   error
}

func (g *spaceGuard) Write(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	if g.since == 0 || g.since >= spaceCheckEvery {
		g.since = 0
		if err := g.check(); err != nil {
			g.err = err
			return 0, err
		}
	}
	g.since += int64(len(p))
	n, err := g.f.Write(p)
	g.beat.add(n)
	return n, err
}

func (g *spaceGuard) WriteAt(p []byte, off int64) (int, error) { return g.f.WriteAt(p, off) }

func (g *spaceGuard) Seek(off int64, whence int) (int64, error) { return g.f.Seek(off, whence) }

// checkStageFree fails when the stage filesystem has less free space than
// 5 percent of its size plus later (bytes still to be written there).
// Steering ballast left counts as free: the highest chunk is deleted first.
func (r *onboardRun) checkStageFree(later int64) error {
	avail, floor, err := r.stageFloor(later)
	for err == nil && avail < floor && r.steer.Reclaim() {
		avail, floor, err = r.stageFloor(later)
	}
	if err != nil {
		return err
	}
	if avail < floor {
		return fmt.Errorf("the capture is larger than estimated and %s would drop below 5 percent free (%s free); the capture files were removed. "+
			"Leave large paths out with --exclude <path>, free some space, stage on a spare disk with --stage <disk>, or use --no-capture", r.rep.StageDir, onboard.HumanBytes(avail))
	}
	return nil
}

// stageFloor is the available bytes of the stage filesystem and the floor
// the capture keeps: 5 percent of its size, later and one check interval
// (0, 0 without statfs).
func (r *onboardRun) stageFloor(later int64) (avail, floor int64, err error) {
	h := r.h
	if h.Statfs == nil {
		return 0, 0, nil
	}
	_, avail, total, err := h.Statfs(h.P(r.rep.StageDir))
	if err != nil {
		return 0, 0, fmt.Errorf("check the free space of %s: %w", r.rep.StageDir, err)
	}
	return avail, total/20 + later + spaceCheckEvery, nil
}

// writeStageFile creates path (0600), lets write fill it, and syncs it.
// With reserve > 0 it first preallocates that much past the end of the file
// and frees what was not used: a steered file then starts in one large
// allocation from the free space above Admiral's partitions, not in the
// small free fragments ext4 gives a small file.
func writeStageFile(path string, reserve int64, write func(*os.File) (int64, error)) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- fixed name under the stage directory
	if err != nil {
		return 0, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return 0, err
	}
	if reserve > 0 {
		_ = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, reserve) // #nosec G115 -- fd fits int; best effort
	}
	n, err := write(f)
	if err == nil && reserve > 0 {
		var st os.FileInfo
		if st, err = f.Stat(); err == nil {
			err = f.Truncate(st.Size()) // frees the preallocation past the end
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// dropCapture deletes the in-place capture files and the ballast after a
// failure and, the first time it deletes a file, says so on stderr.
func (r *onboardRun) dropCapture() {
	if r.captureDropped {
		return
	}
	r.captureDropped = true
	existed := false
	for _, p := range r.captureFiles {
		if _, err := os.Lstat(p); err == nil {
			existed = true
		}
	}
	r.removeCapture()
	if !existed {
		return
	}
	msg := "The capture files were deleted from " + r.rep.StageDir
	if _, err := os.Stat(filepath.Join(r.h.P(r.rep.StageDir), onboard.InstallerName)); err == nil {
		msg += "; the installer stays there for a rerun"
	}
	fmt.Fprintln(r.e.stderr, msg+".")
}

// removeCapture deletes the in-place capture files (they hold a copy of
// the whole system).
func (r *onboardRun) removeCapture() {
	r.steer.Remove()
	r.steer = nil
	for _, p := range r.captureFiles {
		_ = os.Remove(p)
	}
}

// configure creates the pre-admiral configuration. compose_invalid prints
// every error and warning with its path.
func (r *onboardRun) configure(ctx context.Context) error {
	if r.compose == nil {
		return nil
	}
	id, fleet, err := r.sess.Configuration(ctx, r.compose)
	var ce *onboard.ComposeInvalidError
	if errors.As(err, &ce) {
		for _, w := range ce.WarningLines() {
			fmt.Fprintln(r.e.stderr, "warning: "+w)
		}
		return ce
	}
	if err != nil {
		return r.apiErr(err, "create the pre-admiral configuration")
	}
	r.out("The device will join pre-admiral fleet %s and run configuration %s (its captured OS as the pre-admiral workload).", fleet, id)
	return nil
}
