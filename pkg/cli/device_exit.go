package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	"github.com/spf13/cobra"
)

// Device exit (early access): write a customer image over the whole disk.
// Backend routes (contract: device-exit-contract.md section 5 and A5):
//
//	POST /v1/devices/{id}/exit          {image_url, sha256, size?, yes}   arm
//	POST /v1/devices/{id}/exit/confirm  {}
//	POST /v1/devices/{id}/exit/abort    {}
//	POST /v1/devices/{id}/exit/retry    {}
//	GET  /v1/devices/{id}/exit                                            status
//
// Every answer carries the exit State in snake_case inside the usual
// envelope; errors are {"error": code, "message": ...}.

// Exit phases (api/deviceexit).
const (
	exitIdle         = "idle"
	exitArmed        = "armed"
	exitStaging      = "staging"
	exitVerifyFailed = "verify_failed"
	exitStaged       = "staged"
	exitWriting      = "writing"
	exitWritten      = "written"
	exitWriteFailed  = "write_failed"
	exitAborted      = "aborted"
)

// Exit modes of the command.
const (
	modeArm     = "arm"
	modeConfirm = "confirm"
	modeAbort   = "abort"
	modeRetry   = "retry"
	modeStatus  = "status"
)

// exitRequestTimeout covers the backend's wait for the device (device work
// <= 20 s, NATS request 25 s) with headroom; the client-wide 30 s is too tight.
const exitRequestTimeout = 40 * time.Second

// Tunables, replaced by tests.
var (
	exitPollEvery     = 2 * time.Second
	exitPollMaxErrors = 30               // consecutive failed polls before giving up (about a minute)
	exitAbortWait     = 90 * time.Second // how long --abort follows before reporting "still waiting"
	exitRetryWait     = 90 * time.Second // how long --retry ignores the old verify_failed state before believing it

	// The backend allows one device-exit plan or arm call per 5 s per device
	// and answers 429 rate_limited with Retry-After. --restore plans and then
	// arms, and the plan output tells the operator to run it right away, so
	// the CLI waits the limit out instead of failing.
	exitRateRetries = 3                // retries after a 429, then the error is reported
	exitRateDefault = 5 * time.Second  // wait when the answer has no Retry-After
	exitRateCap     = 30 * time.Second // longest single wait, whatever Retry-After says
	exitRateWait    = sleepCtx         // replaced by tests
)

var sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type exitFlags struct {
	image, sha256, output              string
	size                               int64
	yes, confirm, abort, retry, status bool

	// Restore (contract 6.2).
	restore, fresh, planTemplate bool
	plan, planFile               string // plan: the raw --plan value (planBare when given without =FILE)
	volumes, volumeModes         []string
	volumesAll, secrets          string
}

// planOnly reports a read-only plan request (--plan or --plan-template
// without --restore).
func (f *exitFlags) planOnly() bool {
	return !f.restore && (f.plan != "" || f.planTemplate)
}

// mode validates the flag combination and names the operation.
func (f *exitFlags) mode() (string, error) {
	if f.plan != "" && f.plan != planBare {
		f.planFile = f.plan
	}
	var modes []string
	for _, m := range []struct {
		on   bool
		name string
	}{{f.image != "", modeArm}, {f.restore, modeRestore}, {f.planOnly(), modePlan}, {f.confirm, modeConfirm}, {f.abort, modeAbort}, {f.retry, modeRetry}, {f.status, modeStatus}} {
		if m.on {
			modes = append(modes, m.name)
		}
	}
	flagOf := map[string]string{modeArm: "--image", modeRestore: "--restore", modePlan: "--plan", modeConfirm: "--confirm", modeAbort: "--abort", modeRetry: "--retry", modeStatus: "--status"}
	switch {
	case len(modes) == 0 && f.restoreMappingSet() != "":
		return "", usageErr("%s only applies with --restore or --plan", f.restoreMappingSet())
	case len(modes) == 0:
		return "", usageErr("choose what to do: --image URL --sha256 HEX to arm an exit, --restore to put back the OS the device was onboarded from, --plan to preview that, or one of --confirm, --abort, --retry, --status")
	case len(modes) > 1:
		return "", usageErr("%s and %s cannot be combined", flagOf[modes[0]], flagOf[modes[1]])
	}
	mode := modes[0]
	if mode == modeRestore || mode == modePlan {
		if f.plan == planBare && f.planFile == "" && mode == modeRestore {
			return "", usageErr("--plan needs a FILE with --restore (--plan plan.yaml); to preview only, drop --restore")
		}
		if x := f.restoreMappingSet(); x != "" && f.planFile != "" {
			return "", usageErr("--plan FILE carries the whole mapping; %s cannot be combined with it", x)
		}
		if f.planTemplate && f.planFile != "" {
			return "", usageErr("--plan-template prints a plan file; it cannot be combined with --plan FILE")
		}
		if mode == modePlan && f.yes {
			return "", usageErr("--yes has no effect with --plan")
		}
	} else if x := f.restoreMappingSet(); x != "" {
		return "", usageErr("%s only applies with --restore or --plan", x)
	} else if f.planTemplate || f.plan != "" {
		return "", usageErr("--plan and --plan-template only apply to a restore")
	}
	if mode != modeArm {
		for _, x := range []struct {
			set  bool
			name string
		}{{f.sha256 != "", "--sha256"}, {f.size != 0, "--size"}} {
			if x.set {
				return "", usageErr("%s only applies with --image", x.name)
			}
		}
	}
	if mode != modeStatus && f.output != "" {
		return "", usageErr("-o only applies with --status")
	}
	switch f.output {
	case "", "yaml", "json":
	default:
		return "", usageErr("unknown output format %q (want yaml or json)", f.output)
	}
	if mode == modeStatus && f.yes {
		return "", usageErr("--yes has no effect with --status")
	}
	if mode == modeArm && imageFile(f.image) {
		// A file a local device fetches from this machine: hashed here.
		switch {
		case f.sha256 != "" && !sha256Re.MatchString(f.sha256):
			return "", usageErr("--sha256 must be 64 hexadecimal characters")
		case f.size < 0:
			return "", usageErr("--size must not be negative")
		}
		f.sha256 = strings.ToLower(f.sha256)
	} else if mode == modeArm {
		// The URL is never echoed: it may carry a signed token.
		u, err := url.Parse(f.image)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.ContainsAny(f.image, " \t\r\n") {
			return "", usageErr("--image must be an https URL, or a file for a local device")
		}
		switch {
		case f.sha256 == "":
			return "", usageErr("--sha256 is required with --image: the SHA-256 of the image as served (compressed if it is compressed)")
		case !sha256Re.MatchString(f.sha256):
			return "", usageErr("--sha256 must be 64 hexadecimal characters")
		case f.size < 0:
			return "", usageErr("--size must not be negative")
		}
		f.sha256 = strings.ToLower(f.sha256)
	}
	return mode, nil
}

// exitState is the backend's State (A5). Unknown fields are ignored here;
// --status -o prints the raw document so new fields round-trip.
type exitState struct {
	Phase             string         `json:"phase"`
	RequestID         string         `json:"request_id"`
	URLRedacted       string         `json:"url_redacted"`
	SHA256            string         `json:"sha256"`
	AutoConfirm       bool           `json:"auto_confirm"`
	Attempts          int            `json:"attempts"`
	Compression       string         `json:"compression"`
	TargetDisk        string         `json:"target_disk"`
	DiskBytes         int64          `json:"disk_bytes"`
	StageOffset       int64          `json:"stage_offset"`
	CompressedBytes   int64          `json:"compressed_bytes"`
	StagedBytes       int64          `json:"staged_bytes"`
	DecompressedBytes int64          `json:"decompressed_bytes"`
	WrittenBytes      int64          `json:"written_bytes"`
	Percent           float64        `json:"percent"`
	Error             string         `json:"error"`
	ErrorOffset       int64          `json:"error_offset"`
	RequestedBy       string         `json:"requested_by"`
	RequestedAt       string         `json:"requested_at"`
	UpdatedAt         string         `json:"updated_at"`
	Preflight         *exitPreflight `json:"preflight"`
}

type exitPreflight struct {
	MemTotalBytes     int64  `json:"mem_total_bytes"`
	RequiredBytes     int64  `json:"required_bytes"`
	SlotBytes         int64  `json:"slot_bytes"`
	DataUsedBytes     int64  `json:"data_used_bytes"`
	DiskBytes         int64  `json:"disk_bytes"`
	TargetDisk        string `json:"target_disk"`
	ImageBytes        int64  `json:"image_bytes"`
	ImageAcceptRanges bool   `json:"image_accept_ranges"`
	// AbortRequiresReformat: staging overwrites (or may overwrite) allocated
	// space of the workload volume, so aborting after staging reformats it
	// on the next normal boot and the workload redeploys. Absent from older
	// devices (false).
	AbortRequiresReformat bool `json:"abort_requires_reformat"`
	// Restore is the restore plan (exit/plan; contract 6.3).
	Restore *restorePlan `json:"restore"`
}

// reformatWarning is the one-line warning for AbortRequiresReformat.
func reformatWarning(dev string) string {
	return "warning: aborting this exit after the image is staged will reformat the workload volume of " + dev + " (the workload redeploys with empty data)"
}

// abortCanReformat reports whether st is a phase in which an abort would
// reformat the workload volume: the image is being or has been staged.
func abortCanReformat(st *exitState) bool {
	if st == nil || st.Preflight == nil || !st.Preflight.AbortRequiresReformat {
		return false
	}
	switch st.Phase {
	case exitArmed, exitStaging, exitVerifyFailed, exitStaged:
		return true
	}
	return false
}

const exitMaxAttempts = 3 // deviceexit.MaxAttempts

func (e *Env) deviceCmd() *cobra.Command {
	return group("device", "act on one device",
		"Commands that act on a single device.",
		"  admrl device exit edge-1 --status",
		e.deviceExitCmd(), e.deviceAttestationGroup())
}

const deviceExitLong = `Leave Admiral: write your own disk image over the whole disk of a device. Early access.

  admrl device exit <device> --image URL --sha256 HEX [--size BYTES] [--yes]
  admrl device exit <device> --confirm | --abort | --retry | --status

THIS ERASES THE WHOLE DISK. When you arm an exit the device restarts into a RAM-only exit mode. The
workload stops at that exit reboot and the data on the workload volume is lost, so copy anything you
need first. The image is downloaded to the end of the disk, checked against --sha256, and written
from sector 0 only after you confirm.

Until the write starts you can abort: the device goes back into AdmiralOS and stays in your fleet
(it restarts only if it was already in exit mode). When the device reports that staging overwrites
space of the workload volume (abort_requires_reformat), aborting after staging reformats that
volume on the next normal boot and the workload redeploys with empty data: arm, --status and
--abort print a warning when that applies. Once the write has started it cannot be stopped, and a write failure leaves a device that
cannot boot: it needs a USB reflash. When the write finishes the device restarts into your image
and leaves Admiral (its identity and escrowed recovery key are deleted).

Arm with --image and --sha256 (the SHA-256 of the file as served, so of the compressed file if it
is compressed; raw, gzip, zstd and xz images are accepted). --size is the image's decompressed
size in bytes, if you know it. The command prints the device's preflight (memory, disk, image
size, target disk) and follows the exit: staging, then it asks you to type the device name to
erase it, then the write. --yes skips that prompt and every other confirmation. The image URL is
sent to the device in full but only a redacted form (no query string) is ever shown.

A local device (saved with 'admrl local trust') exits over the local network the same way, with no
account. There --image may also be a file on this machine: the command hashes it (--sha256 is then
optional) and serves it to that device only, over plain HTTP on this machine's private address, so
keep the command running until the image is staged.

Ctrl-C stops following and never aborts: the device carries on. Check with --status; --confirm,
--abort and --retry (after a failed verification) act on an exit already armed. --status exits 0
(also for a device Admiral no longer has: a finished exit or restore removes it); the other modes
exit 0 on success and 1 on failure (3 when the device is in the wrong state for the request), 130
when you detach. The backend allows one plan or arm call per device every 5 seconds; the command
waits that out and retries (up to 3 times) instead of failing.

Restore (devices onboarded from a running Linux machine with capture):

  admrl device exit <device> --plan [mapping flags]
  admrl device exit <device> --restore [--fresh] [--volume set/name=DEST|skip]... [--volume-mode set/name=replace|merge]...
                             [--volumes all|none] [--secrets DEST] [--yes]
  admrl device exit <device> --restore --plan-template > plan.yaml;  admrl device exit <device> --restore --plan plan.yaml

--restore puts back the OS the device was onboarded from, with every change made inside its
pre-admiral workload since (--fresh: as captured at onboard), its original partitions, filesystem
identities, boot loader and firmware boot entries. Workload volumes are carried into the restored
OS, by default every volume to /var/lib/admiral-volumes/<set>/<name>; --volume places or skips one,
--volumes none skips those not named, and a destination that already exists in the restored OS
needs --volume-mode replace (the existing directory is moved aside as <dest>.pre-restore) or merge.
Secret files are carried only with --secrets DEST. The command first asks the device for its plan
(it walks every volume, up to a minute) and prints it; a plan with problems is refused (exit 1).
--plan prints the plan and stops. --plan-template prints the mapping as a YAML file to edit and pass
back with --plan FILE. After the plan the restore is armed and followed like an image exit: staging,
the typed confirmation (unless --yes), the write.`

func (e *Env) deviceExitCmd() *cobra.Command {
	var df docFlags
	var f exitFlags
	var hf *heldFlags
	c := &cobra.Command{
		Use:   "exit <id|name> --image URL --sha256 HEX | --restore | --plan | --confirm | --abort | --retry | --status",
		Short: "write your own disk image over the whole disk, or restore the OS it was onboarded from, and leave Admiral",
		Long:  deviceExitLong,
		Example: lines(
			"  admrl device exit edge-1 --image https://images.example.com/ubuntu.img.xz --sha256 9f86d0...0a08",
			"  admrl device exit lab-pi --image ./ubuntu.img.xz          (a local device: served from this machine)",
			"  admrl device exit edge-1 --plan",
			"  admrl device exit edge-1 --restore --volume shop/db-data=/var/lib/postgresql --volume-mode shop/db-data=replace",
			"  admrl device exit edge-1 --restore --plan-template > plan.yaml",
			"  admrl device exit edge-1 --restore --plan plan.yaml",
			"  admrl device exit edge-1 --status",
			"  admrl device exit edge-1 --confirm",
			"  admrl device exit edge-1 --abort",
			"  admrl device exit edge-1 --retry"),
		Args: func(cmd *cobra.Command, a []string) error {
			if len(a) == 2 && f.plan == planBare {
				return nil // --plan FILE: the file follows the bare flag
			}
			return posArgs(1, 1, "id|name")(cmd, a)
		},
		RunE: func(cmd *cobra.Command, a []string) error {
			if len(a) == 2 {
				f.plan = a[1]
			}
			return e.deviceExit(cmd.Context(), &df, &f, hf, a[0])
		},
		ValidArgsFunction: e.completeArgs("devices"),
	}
	df.bind(c.Flags(), flagsDoc)
	c.Flags().StringVar(&f.image, "image", "", "arm an exit: `URL` of the disk image (https; raw, gzip, zstd or xz), or a file for a local device")
	c.Flags().StringVar(&f.sha256, "sha256", "", "SHA-256 `hex` of the image as served (required with an --image URL)")
	c.Flags().Int64Var(&f.size, "size", 0, "decompressed image size in `bytes`, if known (with --image)")
	c.Flags().BoolVar(&f.yes, "yes", false, "do not ask: with --image also erase without the typed-name prompt")
	c.Flags().BoolVar(&f.confirm, "confirm", false, "start the write of a staged image (asks you to type the device name)")
	c.Flags().BoolVar(&f.abort, "abort", false, "cancel the exit before the write starts; the device returns to AdmiralOS")
	c.Flags().BoolVar(&f.retry, "retry", false, "download and verify the image again after a failed verification")
	c.Flags().BoolVar(&f.status, "status", false, "show the exit's state and exit 0")
	c.Flags().StringVarP(&f.output, "output", "o", "", "with --status: print the state as yaml|json")
	c.Flags().BoolVar(&f.restore, "restore", false, "restore the OS the device was onboarded from (prints the plan first)")
	c.Flags().StringVar(&f.plan, "plan", "", "alone: print the restore plan and exit; with --restore: read the mapping from a plan `FILE`")
	c.Flags().Lookup("plan").NoOptDefVal = planBare
	c.Flags().BoolVar(&f.planTemplate, "plan-template", false, "print a plan file (YAML) filled from the device's plan, to edit and pass to --plan")
	c.Flags().BoolVar(&f.fresh, "fresh", false, "restore the OS as captured at onboard, without the changes made on Admiral")
	c.Flags().StringArrayVar(&f.volumes, "volume", nil, "place a volume: `set/name=DEST` (absolute path in the restored OS) or set/name=skip (repeatable)")
	c.Flags().StringArrayVar(&f.volumeModes, "volume-mode", nil, "when DEST exists in the restored OS: `set/name=replace|merge` (repeatable)")
	c.Flags().StringVar(&f.volumesAll, "volumes", "", "volumes not named by --volume: all (default, under "+restoreVolumeRoot+"/<set>/<name>) or none")
	c.Flags().StringVar(&f.secrets, "secrets", "", "also carry the device's secret files to this `DEST` in the restored OS")
	enum(c, "volumes", "all", "none")
	enum(c, "output", "yaml", "json")
	hf = e.bindHeld(c)
	return c
}

// exitRun is one invocation against one device.
type exitRun struct {
	e    *Env
	c    *api.Client
	arg  string // the device as typed
	id   string
	name string // what the operator must type to confirm
	tty  bool
	in   *bufio.Reader

	mode        string
	yesErase    bool // erase without the typed-name prompt (arm --yes)
	last        string
	lineOpen    bool
	bucket      int
	sawWriting  bool
	confirmSent bool
	deadline    time.Time

	// --abort: the phase the device was in when the abort was sent. Only a
	// device already in exit mode (RAM-only) restarts back into AdmiralOS; an
	// armed device that has not restarted yet just drops the marker.
	abortKnown    bool
	abortExitMode bool

	// --retry: the verify_failed state the retry was sent against. The
	// backend can keep answering it for a moment after the device is back in
	// staging; it is not a new failure until the request moves on.
	retryBase  *exitState
	retryFresh bool
	retryUntil time.Time

	verifyHinted bool

	// restore: a restore exit (wording of the phases).
	restore bool

	// hf and the last request sent: a held answer is compared with it.
	hf         *heldFlags
	lastSuffix string
	lastBody   any

	// A saved local device: requests go over the LAN (device_exit_local.go).
	lt  *localTarget
	ls  *local.Session
	lap netip.AddrPort
	img *imageServer // --image FILE, served by this command
}

func (e *Env) deviceExit(ctx context.Context, df *docFlags, f *exitFlags, hf *heldFlags, dev string) error {
	mode, err := f.mode()
	if err != nil {
		return err
	}
	var restore *restoreBody
	if mode == modeRestore || mode == modePlan {
		if restore, err = f.restoreRequest(); err != nil { // before any request
			return err
		}
	}
	r := &exitRun{e: e, arg: dev, name: dev, tty: e.isTTY(), mode: mode, bucket: -1,
		in: bufio.NewReader(e.stdin), yesErase: (mode == modeArm || mode == modeRestore) && f.yes, restore: mode == modeRestore}
	if t := e.localFor(dev); t != nil { // a saved local device: over the LAN, no account
		r.lt, r.id = t, t.dev.ID
		defer r.closeLocal()
	} else {
		if mode == modeArm && imageFile(f.image) {
			return usageErr("--image FILE is for a local device (saved with '%s local trust'); for %s host the image and pass its https URL", e.name(), dev)
		}
		c, err := e.docClient(df)
		if err != nil {
			return err
		}
		id, err := resolve(ctx, c, "devices", dev)
		if err != nil {
			var nf *notFoundError
			if mode == modeStatus && errors.As(err, &nf) { // a name no longer registered
				return (&exitRun{e: e, arg: dev}).notRegistered(f.output)
			}
			return err
		}
		r.c, r.id, r.hf = c, id, hf
	}

	switch mode {
	case modeRestore, modePlan:
		return r.restoreCmd(ctx, f, restore)
	case modeStatus:
		return r.status(ctx, f.output)
	case modeArm:
		image, sum := f.image, f.sha256
		if imageFile(f.image) {
			srv, err := r.serveImage(ctx, f.image, f.sha256)
			if err != nil {
				return err
			}
			defer srv.Close()
			r.img = srv
			image, sum = srv.url, srv.sha
		}
		body := map[string]any{"image_url": image, "sha256": sum, "yes": f.yes}
		if f.size > 0 {
			body["size"] = f.size
		}
		st, _, err := r.post(ctx, "", body)
		if err != nil {
			return r.fail(ctx, err, "arm exit of device "+dev, true)
		}
		r.printArmed(st)
		return r.follow(ctx, st)
	case modeConfirm:
		return r.confirmCmd(ctx, f.yes)
	case modeAbort:
		// Best effort: the phase before the abort says whether the device is
		// in exit mode (and so restarts) or not, and whether the abort would
		// reformat the workload volume.
		before, _, berr := r.get(ctx)
		if berr == nil {
			r.abortKnown, r.abortExitMode = true, inExitMode(before.Phase)
			if abortCanReformat(before) {
				fmt.Fprintln(e.stderr, reformatWarning(dev))
			}
		}
		if !f.yes && !confirm(e, "Abort the exit of device "+dev+"? It goes back to AdmiralOS and stays in the fleet. [y/N] ") {
			fmt.Fprintln(e.stderr, "Not changed.")
			return nil
		}
		st, _, err := r.post(ctx, "/abort", map[string]any{})
		if err != nil {
			return r.fail(ctx, err, "abort exit of device "+dev, true)
		}
		if !r.abortKnown && inExitMode(st.Phase) {
			r.abortKnown, r.abortExitMode = true, true
		}
		fmt.Fprintln(e.stdout, "Abort accepted for "+dev+".")
		r.deadline = time.Now().Add(exitAbortWait)
		return r.follow(ctx, st)
	default: // modeRetry
		if !f.yes && !confirm(e, "Download and verify the image of device "+dev+" again? [y/N] ") {
			fmt.Fprintln(e.stderr, "Not changed.")
			return nil
		}
		if before, _, err := r.get(ctx); err == nil && before.Phase == exitVerifyFailed {
			r.retryBase = before
		}
		st, _, err := r.post(ctx, "/retry", map[string]any{})
		if err != nil {
			return r.fail(ctx, err, "retry exit of device "+dev, true)
		}
		if r.retryBase == nil && st.Phase == exitVerifyFailed {
			r.retryBase = st // the answer is still the old failure
		}
		r.retryUntil = time.Now().Add(exitRetryWait)
		fmt.Fprintln(e.stdout, "Retry accepted for "+dev+": downloading and verifying the image again.")
		return r.follow(ctx, st)
	}
}

// inExitMode reports whether the device is running the RAM-only exit mode.
func inExitMode(phase string) bool {
	return phase == exitStaging || phase == exitVerifyFailed || phase == exitStaged
}

// staleRetry reports whether st is just the failure the retry was sent
// against: same request, still verify_failed, nothing newer reported yet.
// The first state that differs ends the grace for good, and so does the
// time limit (a device that really stays failed is reported then).
func (r *exitRun) staleRetry(st *exitState) bool {
	b := r.retryBase
	if b == nil || r.retryFresh {
		return false
	}
	if st.Phase == exitVerifyFailed && st.RequestID == b.RequestID && st.UpdatedAt == b.UpdatedAt &&
		st.Attempts <= b.Attempts && time.Now().Before(r.retryUntil) {
		return true
	}
	r.retryFresh = true
	return false
}

// cancelled is the closing line of --abort.
func (r *exitRun) cancelled() string {
	if r.lt != nil {
		if r.abortKnown && r.abortExitMode {
			return fmt.Sprintf("Exit cancelled: %s is restarting into AdmiralOS.", r.arg)
		}
		return fmt.Sprintf("Exit cancelled: %s keeps running AdmiralOS.", r.arg)
	}
	switch {
	case !r.abortKnown:
		return fmt.Sprintf("Exit cancelled: %s stays in the fleet.", r.arg)
	case r.abortExitMode:
		return fmt.Sprintf("Exit cancelled: %s is restarting into AdmiralOS and stays in the fleet.", r.arg)
	}
	return fmt.Sprintf("Exit cancelled: %s was not in exit mode yet, so it keeps running AdmiralOS (no restart) and stays in the fleet.", r.arg)
}

// ---- requests ----

func (r *exitRun) path(suffix string) string {
	return "/v1/devices/" + url.PathEscape(r.id) + "/exit" + suffix
}

func decodeExitState(body []byte) (*exitState, map[string]any, error) {
	data := api.Unwrap(body)
	var st exitState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, nil, fmt.Errorf("decode exit state: %w", err)
	}
	var raw map[string]any
	_ = json.Unmarshal(data, &raw)
	return &st, raw, nil
}

// raw is Client.Raw for the exit routes: a 429 rate_limited is waited out
// (Retry-After, default 5 s, at most 30 s) and retried up to exitRateRetries
// times. Any other error, and the last 429, is returned as is. A cancelled
// ctx ends the wait and returns the 429 (fail then reports the detach).
func (r *exitRun) raw(ctx context.Context, req *api.Request) (*api.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := r.c.Raw(ctx, req)
		var ae *api.Error
		if err == nil || attempt >= exitRateRetries || !errors.As(err, &ae) ||
			ae.Status != http.StatusTooManyRequests || (ae.Code != "" && ae.Code != "rate_limited") {
			return resp, err
		}
		d := ae.RetryAfter
		if d <= 0 {
			d = exitRateDefault
		}
		d = min(d, exitRateCap)
		fmt.Fprintf(r.e.stderr, r.e.name()+": waiting %d s (device rate limit)\n", int((d+time.Second-1)/time.Second))
		if !exitRateWait(ctx, d) {
			return nil, err
		}
	}
}

func (r *exitRun) post(ctx context.Context, suffix string, body any) (*exitState, map[string]any, error) {
	r.lastSuffix, r.lastBody = suffix, body
	if r.lt != nil {
		return r.localCall(ctx, suffix, body, exitRequestTimeout)
	}
	b, _ := json.Marshal(body)
	resp, err := r.raw(ctx, &api.Request{Method: http.MethodPost, Path: r.path(suffix), Body: b, Timeout: exitRequestTimeout})
	if err != nil {
		return nil, nil, err
	}
	return decodeExitState(resp.Body)
}

func (r *exitRun) get(ctx context.Context) (*exitState, map[string]any, error) {
	if r.lt != nil {
		return r.localCall(ctx, "/status", nil, exitRequestTimeout)
	}
	resp, err := r.raw(ctx, &api.Request{Method: http.MethodGet, Path: r.path("")})
	if err != nil {
		return nil, nil, err
	}
	return decodeExitState(resp.Body)
}

// apiErrorCode normalises the backend's codes: the device's own code and
// the exit-prefixed one the backend uses for unsupported.
func apiErrorCode(ae *api.Error) string {
	return strings.TrimPrefix(ae.Code, "exit_")
}

// fail maps a failed call to a one-line explanation. A cancelled context
// means the operator detached, which is not an error.
func (r *exitRun) fail(ctx context.Context, err error, what string, mutating bool) error {
	if ctx.Err() != nil {
		return r.detach(mutating)
	}
	if r.hf != nil && r.c != nil {
		if ok, herr := r.e.held(ctx, r.c, r.hf, r.heldReq(what), err); ok {
			return herr
		}
	}
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	msg := ae.Message
	if msg == "" || msg == ae.Code {
		msg = ""
	}
	with := func(base string) string {
		if msg == "" {
			return base
		}
		return base + " (" + msg + ")"
	}
	status := "check it with: admrl device exit " + shq(r.arg) + " --status"
	switch apiErrorCode(ae) {
	case "unsupported":
		return &exitErr{code: exitError, err: fmt.Errorf("%s: this device cannot exit yet: its system software has no exit support; update the device and try again%s", what, tail(msg))}
	case "no_kit":
		return &exitErr{code: exitConflict, err: fmt.Errorf("%s: the device has no restore kit: it was not onboarded from a running Linux machine with capture, so there is no previous OS to restore; use --image instead", what)}
	case "device_offline":
		return &exitErr{code: exitError, err: fmt.Errorf("%s: the device is offline; exit needs a connected device", what)}
	case "insufficient_memory":
		return &exitErr{code: exitError, err: fmt.Errorf("%s: %s", what, with("the device does not have enough memory to run the exit from RAM"))}
	case "image_unreachable":
		return &exitErr{code: exitError, err: fmt.Errorf("%s: %s", what, with("the device could not fetch the image; check the URL and that the device can reach it"))}
	case "image_too_large":
		return &exitErr{code: exitError, err: fmt.Errorf("%s: %s", what, with("the image does not fit the device's disk"))}
	case "invalid":
		return &exitErr{code: exitUsage, err: fmt.Errorf("%s: %s", what, with("the request was rejected"))}
	case "busy", "wrong_phase", "not_armed":
		return &exitErr{code: exitConflict, err: fmt.Errorf("%s: %s; %s", what, with("the exit is not in a state that allows this"), status)}
	}
	return docAPIError(err, what)
}

// heldReq is the last exit request, to compare a held message with.
func (r *exitRun) heldReq(what string) *heldReq {
	op := strings.TrimPrefix(r.lastSuffix, "/")
	if op == "" {
		op = deviceexit.OpArm
	}
	var img *deviceexit.Image
	var restore *restoreBody
	auto := false
	if m, ok := r.lastBody.(map[string]any); ok {
		if u, _ := m["image_url"].(string); u != "" {
			img = &deviceexit.Image{URL: u}
			img.SHA256, _ = m["sha256"].(string)
			img.Size, _ = m["size"].(int64)
		}
		restore, _ = m["restore"].(*restoreBody)
		auto, _ = m["yes"].(bool)
	}
	return &heldReq{what: what + " (" + op + ")", device: r.id, match: matchExit(op, img, restore, auto)}
}

func tail(msg string) string {
	if msg == "" {
		return ""
	}
	return " (" + msg + ")"
}

// shq quotes a device argument for the hints we print.
func shq(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'$&;|<>()*?\\`!") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// transientPoll reports whether a failed poll is worth retrying: the API
// is briefly away, or the device is mid-restart.
func transientPoll(err error) bool {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return true // transport failure
	}
	switch ae.Code {
	case "device_offline", "device_timeout", "device_error", "device_busy":
		return true
	}
	return ae.Status >= 500 || ae.Status == http.StatusTooManyRequests
}

// ---- status ----

func (r *exitRun) status(ctx context.Context, output string) error {
	st, raw, err := r.get(ctx)
	if err != nil {
		if ctx.Err() == nil && api.IsStatus(err, http.StatusNotFound) {
			return r.notRegistered(output)
		}
		return r.fail(ctx, err, "exit status of device "+r.arg, false)
	}
	if output != "" {
		return r.e.printValue(raw, output)
	}
	w := r.e.stdout
	if st.Phase == "" || st.Phase == exitIdle {
		fmt.Fprintf(w, "No exit in progress on %s.\n", r.arg)
		return nil
	}
	phase := st.Phase
	if st.Phase == exitStaging || st.Phase == exitWriting {
		phase += fmt.Sprintf(" (%.1f%%)", st.Percent)
	}
	fmt.Fprintf(w, "Device exit: %s\n", r.arg)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-14s%s\n", k+":", v)
		}
	}
	row("Phase", phase)
	if st.URLRedacted != "" {
		row("Image", st.URLRedacted)
	}
	row("SHA-256", st.SHA256)
	row("Target disk", diskLabel(st.TargetDisk, st.DiskBytes))
	if st.CompressedBytes > 0 {
		row("Staged", bytesOf(st.StagedBytes, st.CompressedBytes))
	}
	if st.WrittenBytes > 0 || st.Phase == exitWriting || st.Phase == exitWritten || st.Phase == exitWriteFailed {
		row("Written", bytesOf(st.WrittenBytes, st.DecompressedBytes))
	}
	if st.Attempts > 0 {
		row("Attempts", fmt.Sprintf("%d of %d", st.Attempts, exitMaxAttempts))
	}
	row("Error", st.Error)
	if st.Phase == exitWriteFailed && st.ErrorOffset > 0 {
		row("Error offset", fmt.Sprintf("%d", st.ErrorOffset))
	}
	row("Requested", strings.TrimSpace(st.RequestedBy+" "+st.RequestedAt))
	row("Updated", st.UpdatedAt)
	for _, l := range r.nextSteps(st) {
		fmt.Fprintln(w, l)
	}
	if abortCanReformat(st) {
		fmt.Fprintln(r.e.stderr, reformatWarning(r.arg))
	}
	return nil
}

// notRegistered answers --status for a device Admiral no longer has: a
// finished exit or restore removes it, so this is the normal end of one, not
// an error (--status exits 0). With -o the message goes to stderr so stdout
// stays machine-readable.
func (r *exitRun) notRegistered(output string) error {
	w := r.e.stdout
	if output != "" {
		w = r.e.stderr
	}
	fmt.Fprintf(w, "%s is not registered: a finished exit (or restore) removes the device from Admiral; if you just ran one, it completed.\n", r.arg)
	return nil
}

// nextSteps are the commands that apply in the phase.
func (r *exitRun) nextSteps(st *exitState) []string {
	d := shq(r.arg)
	switch st.Phase {
	case exitStaged:
		return []string{"Waiting for confirmation:  admrl device exit " + d + " --confirm", "To cancel:                 admrl device exit " + d + " --abort"}
	case exitVerifyFailed:
		return []string{"Try again:  admrl device exit " + d + " --retry", "Cancel:     admrl device exit " + d + " --abort"}
	case exitArmed, exitStaging:
		return []string{"To cancel:  admrl device exit " + d + " --abort"}
	case exitWriteFailed:
		return []string{"The write failed; the device cannot boot and needs a USB reflash."}
	}
	return nil
}

func diskLabel(disk string, bytes int64) string {
	switch {
	case disk != "" && bytes > 0:
		return disk + ", " + documents.HumanBytes(bytes)
	case disk != "":
		return disk
	case bytes > 0:
		return documents.HumanBytes(bytes)
	}
	return ""
}

func bytesOf(done, total int64) string {
	if total > 0 {
		return documents.HumanBytes(done) + " of " + documents.HumanBytes(total)
	}
	return documents.HumanBytes(done)
}

// ---- arm summary ----

func (r *exitRun) printArmed(st *exitState) {
	w := r.e.stdout
	fmt.Fprintf(w, "Exit armed for %s", r.arg)
	if st.RequestID != "" {
		fmt.Fprintf(w, " (request %s)", st.RequestID)
	}
	fmt.Fprintln(w)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-12s %s\n", k+":", v)
		}
	}
	// Only the redacted URL the backend returns is ever printed.
	row("Image", st.URLRedacted)
	row("SHA-256", st.SHA256)
	p := st.Preflight
	if p == nil {
		return
	}
	defer func() {
		if p.AbortRequiresReformat {
			fmt.Fprintln(r.e.stderr, reformatWarning(r.arg))
		}
	}()
	if p.ImageBytes > 0 {
		s := documents.HumanBytes(p.ImageBytes) + " download"
		if p.ImageAcceptRanges {
			s += ", resumable"
		}
		row("Image size", s)
	}
	disk, dbytes := p.TargetDisk, p.DiskBytes
	if disk == "" {
		disk, dbytes = st.TargetDisk, st.DiskBytes
	}
	if dbytes == 0 {
		dbytes = st.DiskBytes
	}
	row("Target disk", diskLabel(disk, dbytes))
	if p.RequiredBytes > 0 || p.MemTotalBytes > 0 {
		row("Memory", documents.HumanBytes(p.RequiredBytes)+" needed, "+documents.HumanBytes(p.MemTotalBytes)+" available")
	}
	if p.SlotBytes > 0 || p.DataUsedBytes > 0 {
		row("Held in RAM", "system slot "+documents.HumanBytes(p.SlotBytes)+", data in use "+documents.HumanBytes(p.DataUsedBytes))
	}
}

// ---- following ----

// follow prints st, then polls until the exit reaches a state that ends
// the command. Ctrl-C (context cancel) detaches and never aborts.
func (r *exitRun) follow(ctx context.Context, st *exitState) error {
	failures, maxFailures := 0, exitPollMaxErrors
	if r.lt != nil {
		maxFailures = exitLocalPollMaxErrors
	}
	for {
		if st != nil {
			done, err := r.step(ctx, st)
			if done || err != nil {
				r.closeLine()
				return err
			}
			if !r.deadline.IsZero() && time.Now().After(r.deadline) {
				r.closeLine()
				fmt.Fprintln(r.e.stdout, "The device has not reported the abort yet; check with: admrl device exit "+shq(r.arg)+" --status")
				return nil
			}
		}
		if !sleepCtx(ctx, exitPollEvery) {
			return r.detach(false)
		}
		next, _, err := r.get(ctx)
		switch {
		case err == nil:
			failures = 0
			st = next
		case ctx.Err() != nil:
			return r.detach(false)
		case r.sawWriting && api.IsStatus(err, http.StatusNotFound):
			// Admiral removes the device once the write has finished, so
			// its exit state disappears with it.
			r.closeLine()
			fmt.Fprintf(r.e.stdout, "%s is no longer registered: Admiral removes a device when its image has been written.\n", r.arg)
			fmt.Fprintln(r.e.stdout, "The device is restarting into your image.")
			return nil
		case r.sawWriting && r.lt != nil && transientPoll(err):
			// A local device leaves the network when the write ends.
			r.closeLine()
			fmt.Fprintf(r.e.stdout, "%s stopped answering after the write: it is restarting into your image.\n", r.arg)
			return nil
		case transientPoll(err):
			failures++
			if failures > maxFailures {
				r.closeLine()
				return r.fail(ctx, err, "exit status of device "+r.arg, false)
			}
			if failures == 1 {
				r.closeLine()
				fmt.Fprintln(r.e.stderr, r.e.name()+": lost contact while checking the exit; retrying (the device carries on)")
			}
			st = nil
		default:
			r.closeLine()
			return r.fail(ctx, err, "exit status of device "+r.arg, false)
		}
	}
}

// step reacts to one state; done means the command is finished.
func (r *exitRun) step(ctx context.Context, st *exitState) (done bool, err error) {
	d := shq(r.arg)
	if r.staleRetry(st) {
		return false, nil
	}
	if st.Phase == exitWriting {
		r.sawWriting = true
	}
	switch st.Phase {
	case "", exitIdle:
		if r.mode == modeAbort {
			fmt.Fprintln(r.e.stdout, r.cancelled())
			return true, nil
		}
		r.closeLine()
		return true, fmt.Errorf("no exit is in progress on device %s", r.arg)
	case exitVerifyFailed:
		if r.mode == modeAbort {
			r.note(st) // the abort is on its way; keep following until the device says aborted
			return false, nil
		}
		r.note(st)
		fmt.Fprintf(r.e.stderr, r.e.name()+": the image failed verification on %s", r.arg)
		if st.Error != "" {
			fmt.Fprintf(r.e.stderr, ": %s", st.Error)
		}
		fmt.Fprintln(r.e.stderr)
		fmt.Fprintln(r.e.stderr, "Nothing has been written. The exit is waiting for you:")
		if r.img != nil {
			fmt.Fprintln(r.e.stderr, "  (this command served the image and stops now, so a retry cannot fetch it)")
			fmt.Fprintln(r.e.stderr, "  abort, then run the exit again:  admrl device exit "+d+" --abort")
			return true, errSilent{code: exitError}
		}
		fmt.Fprintln(r.e.stderr, "  retry:  admrl device exit "+d+" --retry")
		fmt.Fprintln(r.e.stderr, "  abort:  admrl device exit "+d+" --abort")
		return true, errSilent{code: exitError}
	case exitWriteFailed:
		r.note(st)
		fmt.Fprintf(r.e.stderr, r.e.name()+": the write failed on %s", r.arg)
		if st.Error != "" {
			fmt.Fprintf(r.e.stderr, ": %s", st.Error)
		}
		fmt.Fprintln(r.e.stderr)
		if st.ErrorOffset > 0 {
			fmt.Fprintf(r.e.stderr, "  failed at byte offset %d\n", st.ErrorOffset)
		}
		fmt.Fprintln(r.e.stderr, "The disk is partly written and the device cannot boot AdmiralOS again. It stays up in RAM")
		fmt.Fprintln(r.e.stderr, "for diagnosis; recovery needs a USB reflash (see the Leaving Admiral guide in the docs).")
		return true, errSilent{code: exitError}
	case exitAborted:
		r.note(st)
		if r.mode == modeAbort {
			fmt.Fprintln(r.e.stdout, r.cancelled())
			return true, nil
		}
		fmt.Fprintf(r.e.stderr, r.e.name()+": the exit of %s was aborted; the device is back on AdmiralOS\n", r.arg)
		return true, errSilent{code: exitError}
	case exitWritten:
		r.note(st)
		if r.restore {
			fmt.Fprintf(r.e.stdout, "Written. %s has its previous OS back", r.arg)
		} else {
			fmt.Fprintf(r.e.stdout, "Written. %s has your image", r.arg)
		}
		if st.TargetDisk != "" {
			fmt.Fprintf(r.e.stdout, " on %s", st.TargetDisk)
		}
		if r.lt != nil {
			fmt.Fprintln(r.e.stdout, " and is restarting into it.")
		} else {
			fmt.Fprintln(r.e.stdout, " and is restarting into it. Admiral removes the device from your organisation.")
		}
		return true, nil
	case exitStaged:
		r.note(st)
		return r.staged(ctx, st)
	}
	r.note(st) // armed, staging, writing and phases a newer backend adds
	return false, nil
}

// staged decides who confirms the erase.
func (r *exitRun) staged(ctx context.Context, st *exitState) (bool, error) {
	switch {
	case r.mode == modeAbort, r.confirmSent:
		return false, nil
	case st.AutoConfirm:
		return false, nil // the device confirms from its marker
	case r.yesErase:
		if _, _, err := r.post(ctx, "/confirm", map[string]any{}); err != nil {
			return true, r.fail(ctx, err, "confirm exit of device "+r.arg, true)
		}
		r.confirmSent = true
		return false, nil
	}
	ok, err := r.askName(ctx, st)
	if err != nil {
		return true, err
	}
	if !ok {
		d := shq(r.arg)
		fmt.Fprintln(r.e.stderr, "Not confirmed. The image stays staged and the device waits; nothing has been erased.")
		fmt.Fprintln(r.e.stderr, "  erase:  admrl device exit "+d+" --confirm")
		fmt.Fprintln(r.e.stderr, "  abort:  admrl device exit "+d+" --abort")
		return true, errSilent{code: exitError}
	}
	if _, _, err := r.post(ctx, "/confirm", map[string]any{}); err != nil {
		return true, r.fail(ctx, err, "confirm exit of device "+r.arg, true)
	}
	r.confirmSent = true
	return false, nil
}

// askName shows what will be erased and waits for the operator to type the
// device name. It returns false for a wrong name or no answer (no terminal).
func (r *exitRun) askName(ctx context.Context, st *exitState) (bool, error) {
	r.closeLine()
	w := r.e.stdout
	if r.restore {
		fmt.Fprintf(w, "The restore is staged and verified. Writing it erases the whole disk of %s and recreates its original partitions.\n", r.arg)
	} else {
		fmt.Fprintf(w, "The image is staged and verified. Writing it erases the whole disk of %s.\n", r.arg)
	}
	if l := diskLabel(st.TargetDisk, st.DiskBytes); l != "" {
		fmt.Fprintf(w, "  Target disk:  %s\n", l)
	}
	if st.DecompressedBytes > 0 {
		s := documents.HumanBytes(st.DecompressedBytes)
		if st.Compression != "" && st.Compression != "raw" {
			s += " (downloaded as " + st.Compression + ")"
		}
		fmt.Fprintf(w, "  Image:        %s\n", s)
	}
	fmt.Fprintln(w, "  The workload volume is lost and the device leaves Admiral when the write finishes.")
	r.name = r.deviceName(ctx)
	line, err := r.readLine(ctx, "Type the device name to erase it: ")
	if err != nil {
		return false, err
	}
	return line != "" && line == r.name, nil
}

// deviceName is the name to type: what the operator gave, or the device's
// name when they gave an id.
func (r *exitRun) deviceName(ctx context.Context) string {
	if !uuidRe.MatchString(r.arg) {
		return r.arg
	}
	if r.lt != nil {
		return r.lt.dev.Name
	}
	if doc, _, err := fetchDoc(ctx, r.c, "devices", r.id); err == nil && doc.Meta().Name != "" {
		return doc.Meta().Name
	}
	return r.arg
}

// readLine prompts on stderr and reads one line, returning when ctx ends.
func (r *exitRun) readLine(ctx context.Context, prompt string) (string, error) {
	fmt.Fprint(r.e.stderr, prompt)
	type res struct {
		s   string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := r.in.ReadString('\n')
		ch <- res{strings.TrimSpace(s), err}
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(r.e.stderr)
		return "", r.detach(false)
	case x := <-ch:
		if x.err != nil && x.s == "" {
			fmt.Fprintln(r.e.stderr)
		}
		return x.s, nil
	}
}

// confirmCmd is --confirm: show what is staged, ask, confirm, follow the write.
func (r *exitRun) confirmCmd(ctx context.Context, yes bool) error {
	st, _, err := r.get(ctx)
	if err != nil {
		return r.fail(ctx, err, "exit status of device "+r.arg, false)
	}
	if st.Phase != exitStaged {
		return &exitErr{code: exitConflict, err: fmt.Errorf(
			"device %s is not waiting for confirmation (phase: %s); check it with: admrl device exit %s --status", r.arg, orDash(st.Phase), shq(r.arg))}
	}
	if !yes {
		ok, err := r.askName(ctx, st)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(r.e.stderr, "Not confirmed. Nothing has been erased.")
			return errSilent{code: exitError}
		}
	}
	st, _, err = r.post(ctx, "/confirm", map[string]any{})
	if err != nil {
		return r.fail(ctx, err, "confirm exit of device "+r.arg, true)
	}
	r.confirmSent = true
	return r.follow(ctx, st)
}

// ---- output ----

// note prints a phase change and the progress of the phase.
func (r *exitRun) note(st *exitState) {
	if st.Phase != r.last {
		r.closeLine()
		r.last, r.bucket, r.verifyHinted = st.Phase, -1, false
		if msg := r.phaseNote(st.Phase); msg != "" && !(r.mode == modeAbort && st.Phase == exitArmed) {
			fmt.Fprintln(r.e.stdout, msg)
		}
	}
	var done, total int64
	switch st.Phase {
	case exitStaging:
		done, total = st.StagedBytes, st.CompressedBytes
	case exitWriting:
		done, total = st.WrittenBytes, st.DecompressedBytes
	default:
		return
	}
	pct := st.Percent
	if pct <= 0 && total > 0 {
		pct = float64(done) / float64(total) * 100
	}
	pct = max(0, min(pct, 100))
	text := fmt.Sprintf("  %-8s %5.1f%%  %s", st.Phase, pct, bytesOf(done, total))
	if r.tty {
		fmt.Fprint(r.e.stdout, "\r\x1b[K"+text)
		r.lineOpen = true
		r.verifyHint(st)
		return
	}
	if b := int(pct / 10); b > r.bucket {
		r.bucket = b
		fmt.Fprintln(r.e.stdout, text)
	}
	r.verifyHint(st)
}

// verifyHint: once every byte is downloaded the device checks the SHA-256
// (and, for xz and zstd, reads the whole stream), which keeps the phase at
// staging 100% for minutes.
func (r *exitRun) verifyHint(st *exitState) {
	if st.Phase != exitStaging || r.verifyHinted || st.CompressedBytes <= 0 || st.StagedBytes != st.CompressedBytes {
		return
	}
	r.verifyHinted = true
	r.closeLine()
	fmt.Fprintln(r.e.stdout, "  verifying (this can take several minutes for xz images)")
}

// closeLine ends the updating progress line (terminal only).
func (r *exitRun) closeLine() {
	if r.tty && r.lineOpen {
		fmt.Fprintln(r.e.stdout)
		r.lineOpen = false
	}
}

// phaseNote is phaseNote with the restore wording.
func (r *exitRun) phaseNote(phase string) string {
	if r.restore {
		switch phase {
		case exitStaging:
			return "Staging: shrinking the workload volume and building the restore stream (the OS with its changes, then the volumes) at the end of the disk."
		case exitStaged:
			return "Staged: the restore stream is built and verified."
		case exitWriting:
			return "Writing: the original partitions are being recreated and filled. Do not power the device off."
		}
	}
	return phaseNote(phase)
}

func phaseNote(phase string) string {
	switch phase {
	case exitArmed:
		return "Armed: the device is restarting into exit mode. Its workload stops now."
	case exitStaging:
		return "Staging: downloading the image to the end of the disk and checking its SHA-256."
	case exitStaged:
		return "Staged: the image is downloaded and verified."
	case exitWriting:
		return "Writing: the disk is being overwritten. Do not power the device off."
	case exitVerifyFailed, exitWriteFailed, exitAborted:
		return strings.ToUpper(phase[:1]) + strings.ReplaceAll(phase[1:], "_", " ") + "."
	}
	return ""
}

// detach is Ctrl-C: stop following, leave the device alone.
func (r *exitRun) detach(mutating bool) error {
	r.closeLine()
	w := r.e.stderr
	fmt.Fprintln(w, "Detached. The device continues; Ctrl-C never aborts an exit.")
	if mutating {
		fmt.Fprintln(w, "The request may already have reached the device.")
	}
	if r.img != nil {
		switch r.last {
		case exitStaged, exitWriting, exitWritten:
		default:
			fmt.Fprintln(w, "This command was serving the image, so the device cannot finish downloading it: abort, then run the exit again.")
		}
	}
	d := shq(r.arg)
	fmt.Fprintln(w, "  check progress:  admrl device exit "+d+" --status")
	fmt.Fprintln(w, "  before the write starts, to cancel:  admrl device exit "+d+" --abort")
	return errSilent{code: 130}
}
