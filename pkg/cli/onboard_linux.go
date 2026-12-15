//go:build linux

package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/version"
)

// Seams for tests: the machine, the handoff's system calls and the stage
// options. Tests never load a kernel or restart.
var (
	onboardHost       = onboard.DefaultHost
	onboardNewHandoff = onboard.NewHandoff
	onboardOptions    = func(o onboard.Options) onboard.Options { return o }
	// onboardCapture writes the capture and kit files (spec 2) and returns
	// them for the map.
	onboardCapture = (*onboardRun).writeCapture
	// onboardEventEvery spaces download progress events.
	onboardEventEvery = 10 * time.Second
)

// onboardRun is one invocation.
type onboardRun struct {
	e        *Env
	f        *onboardFlags
	h        *onboard.Host
	rep      *onboard.Report
	sess     *onboard.Session
	tty      bool
	lineOpen bool

	// Capture state.
	capture    bool
	kit        *onboard.KitBuilder
	captureEst int64
	// captureUnpackedEst is the unpacked layer estimate (addendum D-5).
	captureUnpackedEst int64
	captureRes         onboard.CaptureResult
	captureFiles       []string       // in place: files to delete on any failure before the handoff
	captureDropped     bool           // dropCapture ran
	steer              *onboard.Steer // in place: ballast steering the capture high on the disk
	compose            []byte
	// handedOff is set once the installer may start (kexec loaded or
	// BootNext set): from then on it needs the staged capture files.
	handedOff bool

	// Jetson: the installer media read after its download (L4T release,
	// driver libraries, boot slot size), and the stager that downloaded it.
	media  *onboard.InstallerMedia
	stager *onboard.Stager
	// buildL4T is set when the build reply named the installer's L4T
	// release and it was checked against the firmware before any write.
	buildL4T     bool
	buildRelease string
}

func (e *Env) onboard(ctx context.Context, f *onboardFlags) error {
	if err := f.validate(); err != nil {
		return err
	}
	c, err := api.New(e.apiFor(f.apiURL), version.UserAgent())
	if err != nil {
		return usageErr("%v", err)
	}
	r := &onboardRun{e: e, f: f, h: onboardHost(), tty: e.isTTY()}
	err = r.run(ctx, c)
	r.closeLine()
	if err != nil && ctx.Err() != nil {
		return r.interrupted()
	}
	return err
}

func (r *onboardRun) out(format string, a ...any) { fmt.Fprintf(r.e.stdout, format+"\n", a...) }

func (r *onboardRun) run(ctx context.Context, c *api.Client) (err error) {
	// The in-place capture is a copy of the whole system: every failure
	// (or interrupt) before the handoff started deletes it.
	defer func() {
		if err != nil && !r.handedOff {
			r.dropCapture()
		}
	}()
	opts := onboardOptions(onboard.Options{Disk: r.f.disk, Stage: r.f.stage, Handoff: r.f.handoff, BoardID: r.f.board})
	// Ballast a killed run left would read as used space.
	onboard.RemoveBallast(r.h.P(cmp.Or(opts.StageDir, onboard.DefaultStageDir)))
	rep := onboard.Preflight(r.h, opts)
	r.rep = rep
	r.printPreflight()
	if err := rep.Err(); err != nil {
		return &exitErr{code: exitError, err: err}
	}

	sess, err := onboard.Start(ctx, c, r.f.token, rep.Host)
	if err != nil {
		return r.apiErr(err, "start the onboard session")
	}
	r.sess = sess
	st := sess.Start
	r.capture = st.Capture && !r.f.noCapture
	r.out("Onboard session %s: profile %s, fleet %s.", sess.ID, quoteName(st.Profile), quoteName(r.joinFleet()))
	if st.RequiresDiskEncryption {
		return r.fail(errors.New(r.policyFleetName() + " requires disk encryption, which needs Secure Boot and a TPM; " +
			"an onboarded machine runs with Secure Boot off, so it cannot join this fleet. Use the USB installer, or a profile whose fleet does not require encryption"))
	}
	if !st.Capture && !r.f.noCapture {
		fmt.Fprintln(r.e.stderr, "warning: this onboard session was created with capture off: the running system is not kept")
	}
	if r.capture {
		if err := r.captureAllowed(); err != nil {
			return r.fail(err)
		}
		if err := r.collectKit(ctx); err != nil {
			return r.fail(err)
		}
		r.captureEst = r.captureEstimate()
	}

	board := rep.Host.Board
	arch := "amd64"
	if rep.Tegra {
		arch = "arm64"
	}
	r.out("Requesting the installer build (%s, %s).", board, arch)
	if _, err := sess.RequestBuild(ctx, board, arch, rep.Host.BoardID); err != nil {
		return r.fail(r.buildErr(err))
	}
	r.event(ctx, onboard.EventBuilding, 5, "installer build requested")
	b, err := sess.WaitBuild(ctx, func(b *onboard.BuildStatus) { r.out("  build %s", b.Status) })
	if err != nil {
		return r.fail(r.apiErr(err, "wait for the installer build"))
	}
	dl := *b.Download
	if dl.Size <= 0 || !sha256Re.MatchString(dl.SHA256) {
		return r.fail(errors.New("the installer build has no size or sha256; try again later"))
	}
	dl.SHA256 = strings.ToLower(dl.SHA256)
	if rep.Tegra {
		// Before any ballast, download or --stage write (also in a dry run).
		if r.buildL4T, err = r.tegraBuildL4T(b); err != nil {
			return r.fail(err)
		}
	}

	have := int64(0)
	if rep.StagePart != nil {
		have = onboard.InstallerHave(r.h, rep.StageDir, dl)
	}
	if p := onboard.CheckSize(r.h, rep, dl.Size, have); len(p) > 0 {
		return r.fail(&onboard.PreflightError{Problems: p})
	}
	if r.capture {
		if p := onboard.CheckCaptureSpace(rep, dl.Size, have, r.captureEst); len(p) > 0 {
			return r.fail(&onboard.PreflightError{Problems: p})
		}
		if p := onboard.CheckMainRoom(rep, onboard.HeadBytes(onboard.EstimatedBootBytes(board)), r.captureUnpackedEst, r.captureEst); len(p) > 0 {
			return r.fail(&onboard.PreflightError{Problems: p})
		}
	}
	r.printPlan(dl)
	if r.f.dryRun {
		r.out("Dry run: nothing was written. Run the command again without --dry-run to onboard.")
		return nil
	}
	if !r.f.yes {
		ok, err := r.confirm(ctx)
		if err != nil {
			return err
		}
		if !ok {
			r.event(ctx, onboard.EventFailed, 0, "not confirmed on the machine")
			fmt.Fprintln(r.e.stderr, "Not confirmed. Nothing was written.")
			return errSilent{code: exitError}
		}
	}

	var extra []onboard.StageFile
	if rep.Tegra {
		// The L4T check and the capture's driver library set come from the
		// media: download it first (above Admiral's partitions in place).
		if err := r.tegraMedia(ctx, dl); err != nil {
			return r.fail(err)
		}
	}
	if r.capture {
		x, err := onboardCapture(r, ctx, dl)
		if err != nil {
			return r.fail(err)
		}
		extra = x
	}
	var staged *onboard.Staged
	head := onboard.AdmiralHeadBytes
	if rep.Tegra {
		if staged, head, err = r.tegraStage(ctx, dl, extra); err != nil {
			return r.fail(err)
		}
	} else {
		if staged, err = r.stage(ctx, dl, extra); err != nil {
			return r.fail(err)
		}
		if r.capture {
			head = r.mainHead(ctx, staged)
		}
	}
	if err := onboard.CheckInPlaceCapture(staged.Map, head); err != nil {
		return r.fail(err)
	}
	r.out("Staged and verified: map at byte %d of %s (%d bytes).", staged.MapOffset, staged.DiskPath, staged.MapLength)
	r.event(ctx, onboard.EventStaged, 90, "installer staged and verified")
	if p := onboard.CheckMemory(r.h, rep, dl.Size); len(p) > 0 {
		return r.fail(&onboard.PreflightError{Problems: p})
	}
	if err := r.configure(ctx); err != nil {
		return r.fail(err)
	}
	return r.handoff(ctx, staged)
}

// mainHead is where the staged installer starts Admiral's main partition,
// from the boot slot size in its ISO (addendum E8; a manifest above 1 GiB
// is honoured). Without a readable manifest it says so and assumes the
// larger of the installer's legacy sizes: the installer picks 600 MiB, or
// 1 GiB when its boot payload needs more, and refuses more than that, so
// max(1 GiB, that rule) is 1 GiB (onboard.LargeBootBytes).
func (r *onboardRun) mainHead(ctx context.Context, staged *onboard.Staged) int64 {
	boot, err := onboardNewHandoff(r.h, r.rep, r.e.stdout).BootBytes(ctx, staged)
	switch {
	case err != nil && boot > 0:
		// The layout was read; only releasing the ISO mount failed. The
		// handoff clears a leftover mount before it mounts the ISO again.
		fmt.Fprintf(r.e.stderr, "warning: %v\n", err)
	case err != nil:
		fmt.Fprintf(r.e.stderr, "warning: cannot read the installer's partition layout (%v); assuming 1 GiB boot slots\n", err)
	case boot <= 0:
		fmt.Fprintf(r.e.stderr, "warning: the installer image has no %s; assuming 1 GiB boot slots\n", onboard.PartitionLayoutPath)
	}
	if boot <= 0 {
		boot = onboard.LargeBootBytes
	}
	return onboard.HeadBytes(boot)
}

func quoteName(ref onboard.Ref) string {
	if ref.Name != "" {
		return fmt.Sprintf("%q", ref.Name)
	}
	if ref.ID != "" {
		return ref.ID
	}
	return "-"
}

// ---- output ----

func (r *onboardRun) printPreflight() {
	rep := r.rep
	row := func(k, v string) {
		if v != "" {
			r.out("  %-13s %s", k+":", v)
		}
	}
	r.out("Preflight")
	hi := rep.Host
	row("Machine", strings.Join(nonEmpty(hi.Hostname, hi.OSRelease, "kernel "+hi.Kernel, hi.Arch, "board "+hi.Board), ", "))
	if rep.Target != nil {
		row("Target disk", rep.Target.Label())
	}
	switch {
	case rep.StageDisk != nil:
		row("Staging", "raw on "+rep.StageDisk.Label()+" (overwritten)")
	case rep.StagePart != nil:
		row("Staging", fmt.Sprintf("%s on /dev/%s (%s, %s free)", rep.StageDir, rep.StagePart.Name, rep.StageFS, onboard.HumanBytes(rep.StageFree)))
	}
	if rep.MemTotal > 0 {
		row("Memory", onboard.HumanBytes(rep.MemTotal))
	}
	switch rep.Handoff {
	case onboard.HandoffKexec:
		row("Handoff", "kexec (switch straight into the installer)")
	case onboard.HandoffBootNext:
		why := ""
		if rep.KexecWhy != "" {
			why = "; kexec: " + rep.KexecWhy
		}
		row("Handoff", "UEFI BootNext via "+rep.ESP.Mount+" (one restart into the installer"+why+")")
	}
	for _, w := range rep.Warnings {
		fmt.Fprintln(r.e.stderr, "warning: "+w)
	}
}

func nonEmpty(ss ...string) []string {
	var out []string
	for _, s := range ss {
		if s = strings.TrimSpace(s); s != "" && s != "kernel" && s != "board" {
			out = append(out, s)
		}
	}
	return out
}

func (r *onboardRun) printPlan(dl onboard.BuildDownload) {
	rep, st := r.rep, r.sess.Start
	t := rep.Target
	r.out("")
	r.out("Plan")
	r.out("  ERASES the whole disk %s:", t.Label())
	if len(t.Partitions) == 0 {
		r.out("    (no partitions)")
	}
	for _, p := range t.Partitions {
		s := fmt.Sprintf("    %-12s %10s", p.Name, onboard.HumanBytes(p.Size))
		if p.Label != "" {
			s += "  " + p.Label
		}
		if p.Mount != "" {
			s += "  mounted on " + p.Mount
			if p.FSType != "" {
				s += " (" + p.FSType + ")"
			}
		}
		r.out("%s", s)
	}
	if rep.StageDisk != nil {
		r.out("  OVERWRITES the stage disk %s (the installer is staged on it).", rep.StageDisk.Label())
	}
	r.out("  Installs Admiral from profile %s and joins fleet %s.", quoteName(st.Profile), quoteName(r.joinFleet()))
	if r.capture {
		r.out("  Captures this system first (estimated %s) as the pre-admiral workload, and keeps a restore kit", onboard.HumanBytes(r.captureEst))
		r.out("  (partition table, filesystems, EFI System Partition, boot entries) for 'admrl device exit --restore'.")
		for _, x := range r.f.exclude {
			r.out("    left out: %s", x)
		}
		r.out("  Persistent data, including container images, metadata and volumes, is captured unless explicitly excluded.")
		for _, u := range r.f.captureStop {
			r.out("    stops before the capture (left stopped): %s", u)
		}
	} else {
		r.out("  Nothing of this system is kept (no capture).")
	}
	r.out("  Disk encryption: none (Secure Boot is off, so there is no TPM-sealed encryption).")
	where := rep.StageDir
	if rep.StageDisk != nil {
		where = rep.StageDisk.Path
	}
	r.out("  Downloads the installer (%s) to %s, verifies it, then starts it with %s.", onboard.HumanBytes(dl.Size), where, handoffName(rep.Handoff))
	if rep.Tegra {
		r.out("  Jetson board %s, boot firmware L4T %s (never changed).", rep.Host.BoardID, onboard.L4TString(rep.ESRTVersion))
		switch {
		case r.buildL4T:
			r.out("  The installer build is for L4T %s, which matches the firmware (checked); the media is checked again after the download.", r.buildRelease)
		case r.f.dryRun:
			r.out("  The installer build does not give a usable L4T release: a real run checks it against the firmware after the download (this dry run did not).")
		default:
			r.out("  The installer build does not give a usable L4T release: it is checked against the firmware after the download, before anything else is written.")
		}
		if rep.Handoff == onboard.HandoffKexec {
			r.out("  After kexec the display stays dark until the installer restarts the board: follow the serial console or the dashboard.")
		}
	}
	r.out("  Until the installer starts nothing else is changed; if it cannot find or verify its files,")
	r.out("  the machine restarts into this system.")
	if h := rep.Host.Hostname; h != "" {
		r.out("  Afterwards %s appears in fleet %s, usually within 15 minutes.", h, quoteName(r.joinFleet()))
	}
}

func handoffName(h string) string {
	if h == onboard.HandoffBootNext {
		return "one UEFI BootNext restart"
	}
	return "kexec"
}

func (r *onboardRun) closeLine() {
	if r.tty && r.lineOpen {
		fmt.Fprintln(r.e.stdout)
		r.lineOpen = false
	}
}

// ---- confirmation ----

// promptInput is where the typed confirmation is read: stdin, or the
// terminal when stdin is the piped install script (curl | sh).
func (r *onboardRun) promptInput() (io.Reader, func()) {
	if r.e.stdin == os.Stdin && !isTerminal(os.Stdin) {
		if t, err := os.Open("/dev/tty"); err == nil {
			return t, func() { _ = t.Close() }
		}
	}
	return r.e.stdin, func() {}
}

func (r *onboardRun) confirm(ctx context.Context) (bool, error) {
	name := r.rep.Target.Name
	in, done := r.promptInput()
	defer done()
	fmt.Fprintf(r.e.stderr, "Type the disk name (%s) to erase it: ", name)
	ch := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(in).ReadString('\n')
		ch <- strings.TrimSpace(s)
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(r.e.stderr)
		return false, ctx.Err()
	case s := <-ch:
		return s != "" && (s == name || s == "/dev/"+name), nil
	}
}

// ---- staging ----

func (r *onboardRun) stage(ctx context.Context, dl onboard.BuildDownload, extra []onboard.StageFile) (*onboard.Staged, error) {
	s := r.stager // the Jetson path downloaded the installer already
	if s == nil {
		r.out("Downloading the installer (%s).", onboard.HumanBytes(dl.Size))
		s = r.newStager(ctx, dl, extra)
	}
	s.Extra = extra
	st, err := s.Stage(ctx)
	r.closeLine()
	return st, err
}

// newStager is the stager of this run's download, with progress on the
// terminal and as session events.
func (r *onboardRun) newStager(ctx context.Context, dl onboard.BuildDownload, extra []onboard.StageFile) *onboard.Stager {
	bucket, lastEvent := -1, time.Time{}
	return &onboard.Stager{Host: r.h, Report: r.rep, Session: r.sess.ID, Download: dl, HTTP: &http.Client{}, Extra: extra,
		Progress: func(done, total int64) {
			pct := int(done * 100 / total)
			if r.tty {
				fmt.Fprintf(r.e.stdout, "\r\x1b[K  download %3d%%  %s of %s", pct, onboard.HumanBytes(done), onboard.HumanBytes(total))
				r.lineOpen = true
			} else if b := pct / 10; b > bucket {
				bucket = b
				r.out("  download %3d%%  %s of %s", pct, onboard.HumanBytes(done), onboard.HumanBytes(total))
			}
			if time.Since(lastEvent) >= onboardEventEvery || done == total {
				lastEvent = time.Now()
				r.progress(ctx, onboard.EventBuilding, 10+pct*75/100, fmt.Sprintf("downloading the installer, %d%%", pct))
			}
		}}
}

// ---- handoff ----

func (r *onboardRun) handoff(ctx context.Context, staged *onboard.Staged) error {
	x := onboardNewHandoff(r.h, r.rep, r.e.stdout)
	boot, err := x.Extract(ctx, staged)
	if err != nil {
		return r.fail(err)
	}
	if r.rep.Handoff == onboard.HandoffKexec {
		r.event(ctx, onboard.EventHandoff, 95, "starting the installer with kexec")
		r.out("Switching into the installer (kexec). This session ends now; follow progress on the console or in the dashboard.")
		err := x.Kexec(boot)
		r.handedOff = x.Loaded
		if err == nil {
			return nil // systemd is stopping the system and switches into the installer
		}
		if r.f.handoff == onboard.HandoffKexec || !r.rep.BootNextOK || !errors.Is(err, onboard.ErrKexecLoad) {
			return r.fail(fmt.Errorf("kexec: %w", err))
		}
		fmt.Fprintf(r.e.stderr, "warning: %v; falling back to a UEFI BootNext restart\n", err)
	}
	entry, err := x.InstallBootNext(boot)
	if err != nil {
		return r.fail(err)
	}
	r.handedOff = true
	r.event(ctx, onboard.EventHandoff, 95, fmt.Sprintf("restarting into the installer (BootNext Boot%04X)", entry.Num))
	r.out("Boot entry Boot%04X (%s) set as BootNext. Restarting into the installer; the firmware returns to this", entry.Num, entry.KernelPath)
	r.out("system on the following start if the installer does not run.")
	if err := x.RestartFirmware(ctx); err != nil {
		return r.fail(err)
	}
	return nil
}

// ---- errors and events ----

// event reports progress; failures to report never stop the onboard.
func (r *onboardRun) event(ctx context.Context, status string, pct int, msg string) {
	r.post(ctx, status, pct, msg, false)
}

// progress posts a repeating progress line (Session.Progress).
func (r *onboardRun) progress(ctx context.Context, status string, pct int, msg string) {
	r.post(ctx, status, pct, msg, true)
}

func (r *onboardRun) post(ctx context.Context, status string, pct int, msg string, progress bool) {
	if r.sess == nil {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	send := r.sess.Event
	if progress {
		send = r.sess.Progress
	}
	if err := send(cctx, status, pct, msg); err != nil && debugOn() {
		fmt.Fprintln(r.e.stderr, "debug: event:", err)
	}
}

// fail records the failure on the session and returns err.
func (r *onboardRun) fail(err error) error {
	if errors.Is(err, context.Canceled) {
		return err // interrupted() reports it
	}
	msg := err.Error()
	r.event(context.Background(), onboard.EventFailed, 0, msg)
	var xe *exitErr
	if errors.As(err, &xe) {
		return err
	}
	return &exitErr{code: exitError, err: err}
}

func (r *onboardRun) apiErr(err error, what string) error {
	switch {
	case errors.Is(err, onboard.ErrUnauthorized):
		return &exitErr{code: exitError, err: fmt.Errorf("%s: the onboard token was not accepted: it is unknown, expired, revoked or already used on another machine. Create a new onboard command on the dashboard's Provisioning page", what)}
	case errors.Is(err, context.Canceled):
		return err
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return fmt.Errorf("%s: %w", what, ae)
	}
	if _, _, ok := networkProblem(err); ok {
		return err
	}
	return fmt.Errorf("%s: %w", what, err)
}

func (r *onboardRun) interrupted() error {
	r.event(context.Background(), onboard.EventFailed, 0, "cancelled on the machine")
	w := r.e.stderr
	fmt.Fprintln(w, "Cancelled. The machine keeps running this system.")
	if r.rep != nil && r.rep.StagePart != nil {
		fmt.Fprintf(w, "A partial download may be left in %s: run the command again to resume, or delete it.\n", r.rep.StageDir)
	}
	return errSilent{code: 130}
}

// policyFleetName names the fleet whose policy the server's requires_*
// flags describe: always the fleet start evaluated (JoinFleet). On a
// session created with capture, --no-capture still gets the pre-admiral
// fleet's flags while the device is claimed into the profile fleet, so the
// name says which it is (addendum F3).
func (r *onboardRun) policyFleetName() string {
	st := r.sess.Start
	ref := st.JoinFleet()
	name := "fleet " + quoteName(ref)
	if !r.capture && ref.ID != st.Fleet.ID {
		name += " (the pre-admiral fleet of this capture session, whose policy the server checked even with --no-capture; the profile fleet is " + quoteName(st.Fleet) + ")"
	}
	return name
}

// joinFleet is the fleet the device joins: the shared pre-admiral fleet when
// capturing (addendum E12), else the profile's fleet (a --no-capture device
// is claimed into the profile's fleet).
func (r *onboardRun) joinFleet() onboard.Ref {
	if r.capture {
		return r.sess.Start.JoinFleet()
	}
	return r.sess.Start.Fleet
}
