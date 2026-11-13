//go:build linux

package onboard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Files the handoff takes from the installer ISO.
const (
	isoKernel = "bzImage"
	isoInitrd = "rootfs.cpio"
	// WorkDir holds the mount point and the extracted kernel and initramfs
	// (tmpfs on systemd distributions).
	WorkDir = "/run/admrl-onboard"
	// ESPDir is the directory on the ESP for the BootNext handoff.
	ESPDir = "EFI/admrl-onboard"
	// BootDescription is the description of the one-shot boot entry.
	BootDescription = "Admiral onboard"
)

const fsImmutableFL = 0x00000010 // FS_IMMUTABLE_FL

// Handoff starts the installer. Every system call is a field so tests can
// run the whole sequence without loading a kernel or restarting.
type Handoff struct {
	Host   *Host
	Report *Report
	Out    io.Writer
	// Run executes a helper program (mount, umount, systemctl).
	Run func(ctx context.Context, name string, args ...string) error
	// KexecLoad is unix.KexecFileLoad.
	KexecLoad func(kernelFd, initrdFd int, cmdline string, flags int) error
	// Restart is unix.Reboot with LINUX_REBOOT_CMD_KEXEC or _RESTART.
	Restart func(cmd int) error
	Sync    func()
	// LookPath finds systemctl.
	LookPath func(string) (string, error)
	// Loaded is set once Kexec loaded the installer kernel: from then on a
	// restart may start it, so its staged files must stay.
	Loaded bool
}

// NewHandoff returns a Handoff wired to the real system.
func NewHandoff(h *Host, r *Report, out io.Writer) *Handoff {
	return &Handoff{
		Host: h, Report: r, Out: out,
		Run: func(ctx context.Context, name string, args ...string) error {
			c := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed helper names, arguments built by this package
			b, err := c.CombinedOutput()
			if err != nil {
				return runError(name, args, err, b)
			}
			return nil
		},
		KexecLoad: unix.KexecFileLoad,
		Restart:   unix.Reboot,
		Sync:      unix.Sync,
		LookPath:  exec.LookPath,
	}
}

// runError is a helper program's failure; the output tail follows only
// when there is any (a cancelled mount has none).
func runError(name string, args []string, err error, out []byte) error {
	if tail := strings.TrimSpace(string(out)); tail != "" {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, tail)
	}
	return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
}

// Boot is what the handoff boots.
type Boot struct {
	Kernel  string // extracted bzImage
	Initrd  string // extracted rootfs.cpio
	Cmdline string
}

// A loop device mounted for a squashfs clears itself asynchronously after
// its umount, so the umount of the ISO under it can fail with EBUSY for a
// moment; unmount waits that out.
var (
	unmountTries = 20
	unmountDelay = 100 * time.Millisecond
)

// mounted reports whether dir is a mount point.
func (x *Handoff) mounted(dir string) bool {
	dir = filepath.Clean(dir)
	for _, m := range x.Host.Mounts() {
		if m.Point == dir {
			return true
		}
	}
	return false
}

// unmount unmounts dir, retrying a busy mount for a few seconds. It returns
// nil once dir is no longer a mount point and the last umount error when it
// still is.
func (x *Handoff) unmount(ctx context.Context, dir string) error {
	ctx = context.WithoutCancel(ctx) // a cancelled run must still release the mount
	var err error
	for i := 0; i < unmountTries; i++ {
		if i > 0 {
			time.Sleep(unmountDelay)
		}
		if err = x.Run(ctx, "umount", dir); err == nil || !x.mounted(dir) {
			return nil
		}
	}
	return fmt.Errorf("unmount %s: %w", dir, err)
}

// mountClean unmounts whatever an earlier crashed run, or a mount that was
// still going away, left at dir (every layer of it) so a new mount does not
// fail with "already mounted".
func (x *Handoff) mountClean(ctx context.Context, dir string) error {
	for i := 0; x.mounted(dir); i++ {
		if i == 8 {
			return fmt.Errorf("%s is still mounted", dir)
		}
		if err := x.unmount(ctx, dir); err != nil {
			return fmt.Errorf("clear a stale mount: %w", err)
		}
	}
	return nil
}

// mountISO mounts the staged installer ISO read-only at mnt.
func (x *Handoff) mountISO(ctx context.Context, st *Staged, mnt string) error {
	if err := x.mountClean(ctx, mnt); err != nil {
		return fmt.Errorf("mount the installer ISO: %w", err)
	}
	opts := "ro,loop"
	if st.InstallerOffset > 0 {
		opts += ",offset=" + strconv.FormatInt(st.InstallerOffset, 10) + ",sizelimit=" + strconv.FormatInt(st.InstallerSize, 10)
	}
	if err := x.Run(ctx, "mount", "-t", "iso9660", "-o", opts, x.Host.P(st.InstallerPath), mnt); err != nil {
		return fmt.Errorf("mount the installer ISO: %w", err)
	}
	return nil
}

// Extract mounts the staged ISO read-only (loop, at offset for a raw stage
// device) and copies bzImage and rootfs.cpio into WorkDir.
func (x *Handoff) Extract(ctx context.Context, st *Staged) (b *Boot, err error) {
	work := x.Host.P(WorkDir)
	mnt := filepath.Join(work, "iso")
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		return nil, err
	}
	if err := x.mountISO(ctx, st, mnt); err != nil {
		return nil, err
	}
	defer func() {
		if uerr := x.unmount(ctx, mnt); uerr != nil {
			b, err = nil, errors.Join(err, uerr)
		}
	}()
	b = &Boot{Kernel: filepath.Join(work, isoKernel), Initrd: filepath.Join(work, isoInitrd), Cmdline: st.Cmdline}
	for _, n := range []string{isoKernel, isoInitrd} {
		if err := copyFile(filepath.Join(mnt, n), filepath.Join(work, n)); err != nil {
			return nil, fmt.Errorf("take %s from the installer ISO: %w", n, err)
		}
	}
	return b, nil
}

// Where the installer's root filesystem sits in the ISO (admiral-bsp
// build-iso.sh copies boot.vfat into /assets; iso-init mounts
// rootfs.verity.squashfs, else rootfs.squashfs, as the installer's root).
const (
	isoAssets         = "assets"
	isoRootfsVerity   = "rootfs.verity.squashfs"
	isoRootfsPlain    = "rootfs.squashfs"
	isoVerityManifest = "verity-manifest.txt"
)

// BootBytes reads the boot slot size the staged installer will lay out:
// boot_bytes of /etc/admrl/partition-layout.json in the ISO's root
// filesystem (loop-mounted read-only). 0 with a nil error means the image
// has no manifest (the installer then picks its legacy size).
func (x *Handoff) BootBytes(ctx context.Context, st *Staged) (n int64, err error) {
	work := x.Host.P(WorkDir)
	mnt, rootMnt := filepath.Join(work, "iso"), filepath.Join(work, "rootfs")
	for _, d := range []string{mnt, rootMnt} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return 0, err
		}
	}
	// A stale root filesystem mount pins a stale ISO mount under it: clear
	// it first.
	if err := x.mountClean(ctx, rootMnt); err != nil {
		return 0, fmt.Errorf("mount the installer root filesystem: %w", err)
	}
	if err := x.mountISO(ctx, st, mnt); err != nil {
		return 0, err
	}
	// A mount that cannot be released is reported even after a good read:
	// the layout stays in the result, the error says what is left behind.
	defer func() {
		if uerr := x.unmount(ctx, mnt); uerr != nil {
			err = errors.Join(err, uerr)
		}
	}()
	assets := filepath.Join(mnt, isoAssets)
	img, sqOpts := filepath.Join(assets, isoRootfsVerity), "ro,loop"
	if _, err := os.Stat(img); err == nil {
		// The hash tree follows the squashfs data; the data size is in the
		// verity manifest ("rootfs|<root hash>|<data bytes>").
		if n := verityDataSize(filepath.Join(assets, isoVerityManifest), "rootfs"); n > 0 {
			sqOpts += ",sizelimit=" + strconv.FormatInt(n, 10)
		}
	} else {
		img = filepath.Join(assets, isoRootfsPlain)
		if _, err := os.Stat(img); err != nil {
			return 0, errors.New("the installer ISO has no root filesystem image")
		}
	}
	if err := x.Run(ctx, "mount", "-t", "squashfs", "-o", sqOpts, img, rootMnt); err != nil {
		return 0, fmt.Errorf("mount the installer root filesystem: %w", err)
	}
	defer func() {
		if uerr := x.unmount(ctx, rootMnt); uerr != nil {
			err = errors.Join(err, uerr)
		}
	}()
	b, err := readNoFollow(filepath.Join(rootMnt, filepath.FromSlash(PartitionLayoutPath)), 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read the installer's partition layout: %w", err)
	}
	return ParsePartitionLayout(b)
}

// verityDataSize is the data size of image name in a verity manifest, 0
// when it is not there.
func verityDataSize(manifest, name string) int64 {
	b, err := readNoFollow(manifest, 64<<10)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(l), "|")
		if len(f) >= 3 && f[0] == name {
			if n, err := strconv.ParseInt(f[2], 10, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- inside the mounted ISO
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- under WorkDir or the ESP
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// ErrKexecLoad means the kernel refused to load the installer; the caller
// may fall back to BootNext.
var ErrKexecLoad = errors.New("kexec load refused")

// Kexec loads the installer kernel and switches to it. It only returns on
// failure.
func (x *Handoff) Kexec(b *Boot) error {
	kf, err := os.Open(b.Kernel) // #nosec G304 -- extracted by Extract
	if err != nil {
		return err
	}
	defer kf.Close()
	inf, err := os.Open(b.Initrd) // #nosec G304 -- extracted by Extract
	if err != nil {
		return err
	}
	defer inf.Close()
	if err := x.KexecLoad(int(kf.Fd()), int(inf.Fd()), b.Cmdline, 0); err != nil { // #nosec G115 -- fds fit int
		return fmt.Errorf("%w: %v", ErrKexecLoad, err)
	}
	x.Loaded = true
	x.Sync()
	if err := x.Restart(unix.LINUX_REBOOT_CMD_KEXEC); err != nil {
		return fmt.Errorf("switch to the installer kernel: %w", err)
	}
	return errors.New("the kexec call returned")
}

var bootVarRe = regexp.MustCompile(`^Boot([0-9A-Fa-f]{4})-` + EFIGlobalGUID + `$`)

// FreeBootNum is the lowest Boot#### number not in use.
func FreeBootNum(efivars string) (uint16, error) {
	ents, err := os.ReadDir(efivars)
	if err != nil {
		return 0, err
	}
	used := map[uint16]bool{}
	for _, e := range ents {
		if m := bootVarRe.FindStringSubmatch(e.Name()); m != nil {
			n, _ := strconv.ParseUint(m[1], 16, 16)
			used[uint16(n)] = true
		}
	}
	for n := 0; n <= 0xffff; n++ {
		if !used[uint16(n)] { // #nosec G115 -- bounded by the loop
			return uint16(n), nil // #nosec G115 -- bounded by the loop
		}
	}
	return 0, errors.New("no free Boot#### entry")
}

// writeEFIVar writes one efivarfs variable in a single write, clearing the
// immutable flag of an existing file first.
func writeEFIVar(path string, payload []byte) error {
	if f, err := os.Open(path); err == nil { // #nosec G304 -- an efivarfs variable
		if fl, err := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS); err == nil && fl&fsImmutableFL != 0 { // #nosec G115 -- fd fits int
			_ = unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, int(fl&^fsImmutableFL)) // #nosec G115 -- fd fits int; flags fit int
		}
		_ = f.Close()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644) // #nosec G302 G304 -- efivarfs variable; the mode is the efivarfs default
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// BootNextEntry is what BootNext wrote, for the summary.
type BootNextEntry struct {
	Num        uint16
	KernelPath string // on the ESP, backslashes
}

// InstallBootNext copies the kernel and initramfs to the ESP, writes a
// Boot#### entry that starts the kernel's EFI stub with initrd= and the
// onboard cmdline, and sets BootNext to it.
func (x *Handoff) InstallBootNext(b *Boot) (*BootNextEntry, error) {
	r := x.Report
	if r.ESP == nil || r.EFIVars == "" {
		return nil, errors.New("no EFI System Partition or efivarfs: " + r.BootNextWhy)
	}
	var need int64
	for _, p := range []string{b.Kernel, b.Initrd} {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		need += st.Size()
	}
	dir := filepath.Join(x.Host.P(r.ESP.Mount), filepath.FromSlash(ESPDir))
	var have int64
	for _, n := range []string{isoKernel, isoInitrd} {
		if st, err := os.Stat(filepath.Join(dir, n)); err == nil {
			have += st.Size()
		}
	}
	if x.Host.Statfs != nil {
		if _, avail, _, err := x.Host.Statfs(x.Host.P(r.ESP.Mount)); err == nil && avail+have < need+MiB {
			return nil, fmt.Errorf("the EFI System Partition (%s) has %s free; the installer kernel and initramfs need %s",
				r.ESP.Mount, HumanBytes(avail), HumanBytes(need+MiB))
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, p := range []string{b.Kernel, b.Initrd} {
		if err := copyFile(p, filepath.Join(dir, filepath.Base(p))); err != nil {
			return nil, fmt.Errorf("copy %s to the ESP: %w", filepath.Base(p), err)
		}
	}
	kernel := `\` + strings.ReplaceAll(ESPDir, "/", `\`) + `\` + isoKernel
	initrd := `\` + strings.ReplaceAll(ESPDir, "/", `\`) + `\` + isoInitrd
	opt, err := KernelLoadOption(BootDescription, r.ESP.PartNum, r.ESP.StartLBA, r.ESP.SizeLBA, r.ESP.GUID, kernel,
		"initrd="+initrd+" "+b.Cmdline)
	if err != nil {
		return nil, err
	}
	vars := x.Host.P(r.EFIVars)
	num, err := FreeBootNum(vars)
	if err != nil {
		return nil, fmt.Errorf("read the firmware boot entries: %w", err)
	}
	if err := writeEFIVar(filepath.Join(vars, BootVarName(num)), EFIVarPayload(EFIVarAttrs, opt)); err != nil {
		return nil, fmt.Errorf("write firmware boot entry Boot%04X: %w", num, err)
	}
	next := make([]byte, 2)
	binary.LittleEndian.PutUint16(next, num)
	if err := writeEFIVar(filepath.Join(vars, "BootNext-"+EFIGlobalGUID), EFIVarPayload(EFIVarAttrs, next)); err != nil {
		return nil, fmt.Errorf("set BootNext: %w", err)
	}
	return &BootNextEntry{Num: num, KernelPath: kernel}, nil
}

// RestartFirmware restarts through the firmware (for BootNext): systemctl
// when present, else the restart system call after a sync. It only
// returns on failure.
func (x *Handoff) RestartFirmware(ctx context.Context) error {
	x.Sync()
	if p, err := x.LookPath("systemctl"); err == nil && p != "" {
		if err := x.Run(ctx, "systemctl", "reboot"); err == nil {
			return nil
		}
	}
	if err := x.Restart(unix.LINUX_REBOOT_CMD_RESTART); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	return nil
}
