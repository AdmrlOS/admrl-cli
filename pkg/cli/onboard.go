package cli

import (
	"os"
	"path"
	"strings"
	"unicode"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/spf13/cobra"
)

// `admrl onboard` (contract 6.1): replace the OS of the machine it runs on
// with Admiral. Runs on the target machine as root, without `admrl login`:
// the one-time onboard token authorises it. The Linux implementation is in
// onboard_linux.go; other systems get onboard_other.go's refusal.

type onboardFlags struct {
	token, apiURL, disk, stage, handoff string
	board                               string
	noCapture, yes, dryRun, tty         bool
	includeSparse                       bool
	include, exclude, captureStop       []string
	devices                             []string
}

const onboardLong = `Onboard this machine: replace its operating system with Admiral. Run it on the machine itself, as
root, from a shell (the dashboard's Provisioning page gives the one-line command with a one-time
onboard token).

  export ADMRL_ONBOARD_TOKEN='aot_...'; curl -fsSL '<api>/v1/onboard/install.sh' | sudo --preserve-env=ADMRL_ONBOARD_TOKEN sh
  sudo admrl onboard --token aot_... [--disk /dev/nvme0n1] [--stage /dev/sdb] [--yes] [--dry-run]

THIS ERASES THE WHOLE TARGET DISK, after you confirm. The target is the disk holding / unless you
pass --disk. First the command checks the machine (UEFI with Secure Boot off, root, memory, a fixed
whole disk, free space, how to start the installer) and changes nothing if a check fails. Then it
asks Admiral for an installer for this machine's provisioning profile, shows what will be erased
and asks you to type the disk name (--yes skips that). The installer is downloaded to
/var/lib/admrl-onboard on this machine's own disk and checked; no other file is touched. The
machine then switches straight into the installer (kexec) or restarts into it once (UEFI
BootNext). The installer reads its files from the disk into RAM, verifies them, and only then
erases the disk, installs Admiral and joins the profile's fleet. If anything fails before that,
the machine restarts into its current system.

In-place staging needs ext4 or xfs directly on a partition of the target disk. For LVM, LUKS,
RAID, btrfs or zfs roots, stage on a spare disk instead with --stage <disk>: that disk is
overwritten (only the target disk is installed to).

By default the running system is captured first: its root filesystem (and every local filesystem
mounted under it) becomes the image of a workload named pre-admiral, so the machine comes up on
Admiral still running its software, and a restore kit (partition table, filesystem identities, the
EFI System Partition and the firmware boot entries) is kept so that 'admrl device exit --restore'
can put the original system back later. Stop your application services first, or name them with
--capture-stop <unit> (they stay stopped). --exclude <path> leaves a path out (a partition left out
comes back empty after a restore), --include <path> captures a path that is left out by default
(virtual/transient paths). Container images, volumes, runtime metadata, caches, /mnt and /media
are included by default. Stop socket-activated runtimes with their sockets before their services;
for Docker use --capture-stop docker.socket --capture-stop docker.service
--capture-stop containerd.service. Existing runtime unit enablement is preserved, not masked.
Unmount runtime-generated overlays/binds before preflight; --capture-stop runs after those
checks. Unsupported mounts refuse capture, never silently skip data. Nested runtime operation
still needs validation on the target host. --devices /dev/ttyUSB0,... passes host devices to the
workload and --tty gives it the screen and keyboard. A filesystem on the target disk that the
restore cannot recreate (btrfs, LUKS, LVM, RAID, zfs) must be left out with --exclude <mount>.
Large sparse files are refused: leave them out, or store them in full with --include-sparse. In
place, the capture needs free space for about 0.6 x the used space and room at the end of the disk
for Admiral's own partitions; when it does not fit, use --stage <disk>. --no-capture installs
Admiral without keeping anything.

--handoff kexec|bootnext forces how the installer is started (default: kexec when the kernel allows
it, else BootNext). --dry-run does every check, starts the onboard session and waits for the
installer build, prints the plan and stops before anything is written to disk.

On a Jetson Orin (Tegra234) --board <id> is required: the Admiral board id of this board (a board
cannot identify itself; 1 to 64 letters, digits, '.', '_' or '-'). The boot firmware's L4T version (from the ESRT) must match the
installer's in major and minor; the firmware itself is never changed.

Exit codes: 0 dry run finished (otherwise the machine restarts into the installer), 1 a check or
step failed, 2 usage, 130 interrupted (Ctrl-C before the switch leaves this system as it was; run
the command again to resume the download).`

func (e *Env) onboardCmd() *cobra.Command {
	var f onboardFlags
	c := &cobra.Command{
		Use:   "onboard [--token aot_...] [--disk DEV] [--stage DEV] [--yes] [--dry-run]",
		Short: "replace this machine's operating system with Admiral (run on the machine)",
		Long:  onboardLong,
		Example: lines(
			"  export ADMRL_ONBOARD_TOKEN='aot_...'; curl -fsSL 'https://api.admrl.co/v1/onboard/install.sh' | sudo --preserve-env=ADMRL_ONBOARD_TOKEN sh",
			"  export ADMRL_ONBOARD_TOKEN='aot_...'; sudo --preserve-env=ADMRL_ONBOARD_TOKEN admrl onboard --dry-run",
			"  sudo admrl onboard --token aot_... --disk /dev/sda --yes",
			"  sudo admrl onboard --token aot_... --stage /dev/sdb"),
		Args:        posArgs(0, 0),
		Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return e.onboard(cmd.Context(), &f) // validates f on Linux; elsewhere it refuses
		},
	}
	fs := c.Flags()
	fs.StringVar(&f.token, "token", "", "one-time onboard `token` (aot_...; default $ADMRL_ONBOARD_TOKEN)")
	fs.StringVar(&f.apiURL, "api", "", "API `URL` (default $ADMRL_API_URL, $ADMRL_API, then "+api.DefaultBaseURL+")")
	fs.StringVar(&f.disk, "disk", "", "whole `disk` to install Admiral on (default: the disk holding /)")
	fs.StringVar(&f.stage, "stage", "", "spare whole `disk` to stage the installer on (overwritten) instead of a file on the target")
	fs.StringVar(&f.handoff, "handoff", "", "how to start the installer: kexec or bootnext (default: kexec when possible)")
	fs.StringVar(&f.board, "board", "", "Admiral board `id` of this Jetson board (required on a Jetson Orin)")
	fs.BoolVar(&f.noCapture, "no-capture", false, "do not capture the running system as the pre-admiral workload")
	fs.StringArrayVar(&f.include, "include", nil, "capture this `path` although it is left out by default (repeatable)")
	fs.StringArrayVar(&f.exclude, "exclude", nil, "leave this `path` out of the capture (repeatable; a partition left out comes back empty after a restore)")
	fs.BoolVar(&f.includeSparse, "include-sparse", false, "store large sparse files in full instead of refusing them")
	fs.StringArrayVar(&f.captureStop, "capture-stop", nil, "stop this systemd `unit` before the capture and leave it stopped (repeatable)")
	fs.StringSliceVar(&f.devices, "devices", nil, "host `devices` the pre-admiral workload gets (comma-separated, e.g. /dev/ttyUSB0,/dev/ttyS1)")
	fs.BoolVar(&f.tty, "tty", false, "give the pre-admiral workload the screen and keyboard (its login consoles stay enabled)")
	fs.BoolVar(&f.yes, "yes", false, "erase without asking you to type the disk name")
	fs.BoolVar(&f.dryRun, "dry-run", false, "check, start the session, wait for the build and print the plan; write nothing")
	enum(c, "handoff", onboard.HandoffKexec, onboard.HandoffBootNext)
	return c
}

// validate checks the flags before anything is read from the machine.
func (f *onboardFlags) validate() error {
	if f.token == "" {
		f.token = strings.TrimSpace(os.Getenv("ADMRL_ONBOARD_TOKEN"))
	}
	switch {
	case f.token == "":
		return usageErr("an onboard token is required: --token aot_... or ADMRL_ONBOARD_TOKEN (the dashboard's Provisioning page creates one)")
	case !onboard.ValidToken(f.token):
		return usageErr("the onboard token is malformed: it starts with aot_ (copy the whole command from the dashboard again)")
	}
	switch f.handoff {
	case "", onboard.HandoffKexec, onboard.HandoffBootNext:
	default:
		return usageErr("--handoff must be kexec or bootnext")
	}
	if f.stage != "" && f.disk != "" && strings.TrimPrefix(f.stage, "/dev/") == strings.TrimPrefix(f.disk, "/dev/") {
		return usageErr("--stage and --disk name the same disk")
	}
	if f.board != "" && !onboard.ValidBoardID(f.board) {
		return usageErr("--board %q is not an Admiral board id (%s)", f.board, onboard.BoardIDRule)
	}
	if f.noCapture {
		for _, x := range []struct {
			set  bool
			name string
		}{{len(f.include) > 0, "--include"}, {len(f.exclude) > 0, "--exclude"}, {len(f.captureStop) > 0, "--capture-stop"}, {len(f.devices) > 0, "--devices"}, {f.tty, "--tty"}, {f.includeSparse, "--include-sparse"}} {
			if x.set {
				return usageErr("%s only applies to the capture; drop it or --no-capture", x.name)
			}
		}
	}
	for _, list := range []struct {
		name  string
		paths []string
	}{{"--include", f.include}, {"--exclude", f.exclude}} {
		for _, p := range list.paths {
			if !strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "/" {
				return usageErr("%s %q: give a clean absolute path other than /", list.name, p)
			}
		}
	}
	for _, u := range f.captureStop {
		if u == "" || strings.HasPrefix(u, "-") || strings.ContainsFunc(u, func(r rune) bool { return r == '/' || unicode.IsSpace(r) }) {
			return usageErr("--capture-stop %q is not a systemd unit name", u)
		}
	}
	for _, d := range f.devices {
		if err := onboard.ValidDevicePath(d); err != nil {
			return usageErr("%v", err)
		}
	}
	return nil
}

// onboardAPI is the API base: --api, ADMRL_API_URL (the install script
// sets it), ADMRL_API, Config.APIURL, then production.
func (e *Env) onboardAPI(f *onboardFlags) string {
	for _, v := range []string{f.apiURL, os.Getenv("ADMRL_API_URL"), os.Getenv("ADMRL_API"), e.cfg.APIURL} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return api.DefaultBaseURL
}
