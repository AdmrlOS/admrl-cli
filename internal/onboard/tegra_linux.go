//go:build linux

package onboard

import (
	"fmt"
	"strings"
)

// TegraStagedFloor is the lowest disk byte an in-place Jetson onboard may
// stage a file at (CheckTegraStaged): head + MainNeed(unpacked), rounded up
// to a MiB.
func TegraStagedFloor(head, unpacked int64) int64 {
	return alignUp(head+MainNeed(unpacked), MiB)
}

// CheckTegraStaged refuses an in-place Jetson onboard whose staged files
// (installer, capture, kit) or map lie below head + MainNeed(unpacked): the
// installer keeps them intact until it has finished, so its rescue boot can
// read them again after a reset (design 7.3, 14b). A --stage map is not
// checked (nothing staged is on the target disk). The message names the
// lowest file and what to do about it.
func CheckTegraStaged(st *Staged, head int64) error {
	if st == nil || st.Map == nil || st.Map.StageDiskBytes != 0 {
		return nil
	}
	lowest, what := st.MapOffset, MapName
	for _, f := range st.Map.Files {
		for _, e := range f.Extents {
			if e.Offset < lowest {
				lowest, what = e.Offset, StagedFileName(f.Name)
			}
		}
	}
	floor := TegraStagedFloor(head, st.Map.CaptureUnpackedBytes)
	if lowest >= floor {
		return nil
	}
	var do string
	switch what {
	case InstallerName:
		do = fmt.Sprintf("Delete %s/%s and %s (a rerun would reuse it in place), free space on the disk, then run a new onboard command", DefaultStageDir, InstallerName, InstallerSumName)
	case MapName:
		do = "Free space on the disk (the map is rewritten on every run), then run a new onboard command"
	default:
		do = "Free space on the disk or leave large paths out with --exclude (the capture files were deleted), then run a new onboard command"
	}
	return fmt.Errorf("%s/%s was written too low on the disk (byte %d): Admiral's partitions and main need the first %s, and the installer keeps its staged files above them until the install has finished. "+
		"%s from the dashboard (this token is used up), or stage on a spare disk with --stage <disk>",
		DefaultStageDir, what, lowest, HumanBytes(floor), do)
}

// StagedFileName is the file in the stage directory of a map entry.
func StagedFileName(name string) string {
	switch name {
	case FileInstaller:
		return InstallerName
	case FileCapture:
		return CaptureName
	case FileKit:
		return KitName
	}
	return name
}

// OnboardGRUBConfig is onboard.cfg of the staged GRUB loader: a GRUB
// environment block whose admrl_onboard_cmdline is the installer's kernel
// command line (admiral-bsp scripts/installer/README.md). The loader boots
// \EFI\admrl-onboard\Image and rootfs.cpio itself.
func OnboardGRUBConfig(cmdline string) []byte {
	return GRUBEnv(GRUBCmdlineVar + "=" + strings.ReplaceAll(cmdline, `\`, `\\`))
}
