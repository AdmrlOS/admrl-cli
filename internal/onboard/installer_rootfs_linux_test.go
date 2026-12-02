//go:build linux

package onboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/diskfs/go-diskfs/filesystem/squashfs"

	"github.com/qdynamicsco/admrl-cli/internal/onboard/sqfstest"
)

// The installer's root filesystem is read in Go, never mounted: stock
// JetPack's kernel has no squashfs zstd, Admiral's installer rootfs is
// zstd (found on the lab Orin Nano, R39.2.1).

var tegraRootfs = map[string]string{
	"etc/admiral-release":                         "NAME=Admiral\nL4T_VERSION=\"39.2.1\"\n",
	"usr/lib/admrl/nvidia/tegra234/manifest.json": `{"libraries":{"libnvrm_gpu.so":"ab","libcuda.so.1.1":"cd"}}`,
	"etc/admrl/partition-layout.json":             `{"boot_bytes":1073741824}`,
}

// mediaHandoff is a handoff (arm64 or x86) whose ISO mount gets assets
// with img as the root filesystem squashfs. Every squashfs mount fails
// like a kernel without the image's compressor; calls records each
// helper program run.
func mediaHandoff(t *testing.T, arch string, assets map[string]string, img []byte) (*Handoff, *[]string) {
	t.Helper()
	x, _ := newFakeHandoff(t, t.TempDir(), &Report{Tegra: arch == "arm64"})
	x.Host.GOARCH = arch
	var calls []string
	x.Run = func(_ context.Context, name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name != "mount" {
			return nil
		}
		if args[1] != "iso9660" {
			return errors.New("mount: /run/admrl-onboard/rootfs: wrong fs type, bad option, bad superblock on /dev/loop1, missing codepage or helper program, or other error")
		}
		return writeISOAssets(args[len(args)-1], assets, img)
	}
	return x, &calls
}

var (
	plainAssets  = map[string]string{"assets/rootfs.squashfs": sqfsMarker}
	verityAssets = map[string]string{"assets/rootfs.verity.squashfs": sqfsMarker, "assets/verity-manifest.txt": "modules|ab|100\nrootfs|cd|%d\n"}
	isoStaged    = &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}
)

// (d) A kernel that cannot mount the squashfs (stock JetPack, zstd) no
// longer breaks Media: the files come from the image in Go, on arm64 and
// x86, and no squashfs mount is attempted.
func TestMediaWithoutKernelSquashfs(t *testing.T) {
	img := sqfstest.Image(t, sqfstest.Zstd(), tegraRootfs, nil)
	for _, arch := range []string{"arm64", "amd64"} {
		for name, assets := range map[string]map[string]string{"verity": verityAssets, "plain": plainAssets} {
			x, calls := mediaHandoff(t, arch, assets, img)
			m, err := x.Media(context.Background(), isoStaged)
			if err != nil || m == nil || m.BootBytes != GiB {
				t.Fatalf("%s %s: %+v %v", arch, name, m, err)
			}
			if arch == "arm64" && (m.L4TRelease != "39.2.1" || strings.Join(m.DriverLibraries, ",") != "libcuda.so.1.1,libnvrm_gpu.so") {
				t.Fatalf("%s %s: %+v", arch, name, m)
			}
			if arch == "amd64" && (m.L4TRelease != "" || m.DriverLibraries != nil) {
				t.Fatalf("x86 reads only the layout: %+v", m)
			}
			for _, c := range *calls {
				if strings.Contains(c, "squashfs") {
					t.Fatalf("%s %s: squashfs mounted: %q", arch, name, *calls)
				}
			}
		}
	}
}

// (a) zstd, and the compressors stock JetPack can mount (zlib, xz), read
// back exactly.
func TestInstallerRootCompressors(t *testing.T) {
	for name, c := range map[string]squashfs.Compressor{"zstd": sqfstest.Zstd(), "gzip": sqfstest.Gzip(), "xz": sqfstest.Xz()} {
		img := sqfstest.Image(t, c, tegraRootfs, nil)
		x, _ := mediaHandoff(t, "arm64", plainAssets, img)
		m, err := x.Media(context.Background(), isoStaged)
		if err != nil || m.BootBytes != GiB || m.L4TRelease != "39.2.1" || len(m.DriverLibraries) != 2 {
			t.Fatalf("%s: %+v %v", name, m, err)
		}
		r := openTestRoot(t, img, 0)
		for p, want := range tegraRootfs {
			if b, err := r.readFile("/"+p, 1<<20); err != nil || string(b) != want {
				t.Fatalf("%s %s: %q %v", name, p, b, err)
			}
		}
	}
}

// (b) A verity image: the squashfs data is followed by the hash tree; the
// read stays inside the data size of the verity manifest.
func TestInstallerRootVerityDataSize(t *testing.T) {
	img := sqfstest.Image(t, sqfstest.Zstd(), tegraRootfs, nil)
	x, _ := mediaHandoff(t, "arm64", verityAssets, img)
	if m, err := x.Media(context.Background(), isoStaged); err != nil || m.BootBytes != GiB || m.L4TRelease != "39.2.1" {
		t.Fatalf("%+v %v", m, err)
	}
	withTree := append(append([]byte{}, img...), verityJunk...)
	if r := openTestRoot(t, withTree, int64(len(img))); r == nil {
		t.Fatal("open")
	}
	// A data size that cuts the squashfs short is refused, not read past.
	p := filepath.Join(t.TempDir(), "rootfs.verity.squashfs")
	if err := os.WriteFile(p, withTree, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openInstallerRoot(p, int64(len(img))-4096); err == nil || !strings.Contains(err.Error(), "only") {
		t.Fatalf("short data size: %v", err)
	}
	// Through Media: the error names the image and nothing else happens.
	short := map[string]string{"assets/rootfs.verity.squashfs": sqfsMarker, "assets/verity-manifest.txt": "rootfs|cd|200\n"}
	x, _ = mediaHandoff(t, "arm64", short, img)
	if _, err := x.Media(context.Background(), isoStaged); err == nil ||
		!strings.Contains(err.Error(), "read the installer root filesystem assets/rootfs.verity.squashfs: the squashfs needs") {
		t.Fatalf("short manifest: %v", err)
	}
}

// (c) A symlink in the media never redirects a read: a symlinked layout,
// a symlinked directory on the way, a symlinked release file and a
// symlinked image in the ISO are all refused.
func TestInstallerRootSymlinksRefused(t *testing.T) {
	files := map[string]string{"etc/admiral-release": "L4T_VERSION=\"39.2.1\"\n", "opt/layout.json": `{"boot_bytes":1073741824}`,
		"opt/admrl/partition-layout.json": `{"boot_bytes":1073741824}`}
	img := sqfstest.Image(t, sqfstest.Zstd(), files, map[string]string{"etc/admrl/partition-layout.json": "../../opt/layout.json"})
	x, _ := mediaHandoff(t, "amd64", plainAssets, img)
	if m, err := x.Media(context.Background(), isoStaged); err == nil || m != nil || !errors.Is(err, syscall.ELOOP) ||
		!strings.Contains(err.Error(), "read the installer's partition layout") {
		t.Fatalf("symlinked layout: %+v %v", m, err)
	}
	img = sqfstest.Image(t, sqfstest.Zstd(), files, map[string]string{"etc/admrl": "../opt/admrl"})
	x, _ = mediaHandoff(t, "amd64", plainAssets, img)
	if _, err := x.Media(context.Background(), isoStaged); err == nil || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("symlinked directory: %v", err)
	}
	img = sqfstest.Image(t, sqfstest.Zstd(), map[string]string{"opt/r": "L4T_VERSION=\"39.2.1\"\n"}, map[string]string{"etc/admiral-release": "../opt/r"})
	x, _ = mediaHandoff(t, "arm64", plainAssets, img)
	if _, err := x.Media(context.Background(), isoStaged); err == nil || !errors.Is(err, syscall.ELOOP) ||
		!strings.Contains(err.Error(), "read the installer's /etc/admiral-release") {
		t.Fatalf("symlinked release: %v", err)
	}
	// The image itself a symlink in the ISO: refused.
	img = sqfstest.Image(t, sqfstest.Zstd(), tegraRootfs, nil)
	x, _ = mediaHandoff(t, "amd64", map[string]string{"assets/real": sqfsMarker}, img)
	inner := x.Run
	x.Run = func(ctx context.Context, name string, args ...string) error {
		if err := inner(ctx, name, args...); err != nil || name != "mount" {
			return err
		}
		return os.Symlink("real", filepath.Join(args[len(args)-1], "assets/rootfs.squashfs"))
	}
	if _, err := x.Media(context.Background(), isoStaged); err == nil || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("symlinked image: %v", err)
	}
}

// Reads are bounded (64 KiB layout, 1 MiB manifest), a missing file is
// os.ErrNotExist, directories and non-regular files are refused, and a
// malformed image is an error, never a panic.
func TestInstallerRootReadFile(t *testing.T) {
	big := strings.Repeat("a", 70<<10)
	img := sqfstest.Image(t, sqfstest.Zstd(), map[string]string{"etc/big": big, "etc/admrl/x": "x"}, nil)
	r := openTestRoot(t, img, 0)
	if b, err := r.readFile("/etc/big", 64<<10); err != nil || len(b) != 64<<10 {
		t.Fatalf("bounded: %d %v", len(b), err)
	}
	for p, want := range map[string]error{"/etc/none": os.ErrNotExist, "/none/x": os.ErrNotExist, "/etc/big/x": syscall.ENOTDIR} {
		if _, err := r.readFile(p, 10); !errors.Is(err, want) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := r.readFile("/etc/admrl", 10); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}
	if _, err := r.readFile("/", 10); err == nil {
		t.Error("root read")
	}
	// A layout larger than 64 KiB is cut at 64 KiB (here: only blanks) and
	// refused, as on a mount.
	img = sqfstest.Image(t, sqfstest.Zstd(), map[string]string{"etc/admrl/partition-layout.json": strings.Repeat(" ", 70<<10) + `{"boot_bytes":1073741824}`}, nil)
	x, _ := mediaHandoff(t, "amd64", plainAssets, img)
	if _, err := x.Media(context.Background(), isoStaged); err == nil {
		t.Fatal("oversized layout read")
	}
	// Corrupt the tables after the superblock: an error, no panic.
	img = sqfstest.Image(t, sqfstest.Zstd(), tegraRootfs, nil)
	bad := append([]byte{}, img...)
	for i := 96; i < len(bad); i++ {
		bad[i] ^= 0x5a
	}
	p := filepath.Join(t.TempDir(), "bad.squashfs")
	if err := os.WriteFile(p, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := openInstallerRoot(p, 0); err == nil {
		_, err = r.readFile(PartitionLayoutPath, 64<<10)
		_ = r.Close()
		if err == nil {
			t.Fatal("corrupt image read")
		}
	}
}

func openTestRoot(t *testing.T, img []byte, dataSize int64) *installerRoot {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rootfs.squashfs")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := openInstallerRoot(p, dataSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}
