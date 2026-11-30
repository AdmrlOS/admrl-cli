package onboard

import (
	"encoding/json"
	"fmt"
)

// In-place capture sizing (design spec 2 "Staging the capture", contract
// 4.1). The installer creates ADMRL-MAIN after the Admiral head and ends it
// at the last 1 MiB boundary at or below the lowest capture/kit extent, so
// that space must hold 1.15 x the capture + 2 GiB. The installer refuses
// the same layout again before it writes; the CLI checks first so the
// operator hears it while the old system still runs.
//
// Head sizes pinned from admiral-init (read-only):
//   - internal/pkg/bootloader/profile.go GenericFirstLBA = 2048 (1 MiB)
//   - internal/system/installer/installer.go SizeEFI = 200 MiB,
//     SizeBoot = 600 MiB (legacy default, enlarged to 1 GiB for a large
//     boot payload; partition_layout.go reads boot_bytes of
//     /etc/admrl/partition-layout.json, which the BSP writes per build:
//     600M, 1024M for x86-nvidia), SizeData = 1 GiB. The CLI reads the
//     same file from the downloaded ISO (Handoff.BootBytes, addendum E8).
//   - internal/system/installer/layout.go planLayoutWithin: ESP, two boot
//     slots, data, then main
//   - internal/system/onboard/layout.go MainNeed: capture + ceil(0.15 x
//     capture) + 2 GiB
const (
	layoutFirstBytes = 2048 * 512
	layoutESPBytes   = 200 * MiB
	layoutBootBytes  = 600 * MiB
	layoutDataBytes  = 1 * GiB
	// gptTailBytes is the GPT backup area at the end of the disk (33
	// sectors after the last usable LBA).
	gptTailBytes = 33 * 512

	// AdmiralHeadBytes is where ADMRL-MAIN starts on an x86 UEFI disk with
	// the default 600 MiB boot slots.
	AdmiralHeadBytes = layoutFirstBytes + layoutESPBytes + 2*layoutBootBytes + layoutDataBytes

	// DefaultBootBytes is the installer's legacy boot slot size, and
	// LargeBootBytes the size it enlarges to (and the x86-nvidia builds set).
	DefaultBootBytes = layoutBootBytes
	LargeBootBytes   = 1024 * MiB
)

// HeadBytes is where ADMRL-MAIN starts with boot slots of bootBytes.
func HeadBytes(bootBytes int64) int64 {
	return layoutFirstBytes + layoutESPBytes + 2*bootBytes + layoutDataBytes
}

// EstimatedBootBytes is the boot slot size to plan with before the
// installer ISO is downloaded: the board's build default (x86-nvidia builds
// use 1 GiB slots).
func EstimatedBootBytes(board string) int64 {
	if board == BoardX86Nvidia || board == BoardTegra234 {
		return LargeBootBytes
	}
	return DefaultBootBytes
}

// PartitionLayoutPath is the installer's layout manifest inside its root
// filesystem (admiral-init internal/system/installer partition_layout.go).
const PartitionLayoutPath = "/etc/admrl/partition-layout.json"

// ParsePartitionLayout returns boot_bytes of a partition-layout.json with
// the installer's own validation (64 MiB to 8 GiB, a multiple of 1 MiB).
func ParsePartitionLayout(b []byte) (int64, error) {
	var m struct {
		BootBytes int64 `json:"boot_bytes"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return 0, fmt.Errorf("partition layout: %w", err)
	}
	if m.BootBytes < 64*MiB || m.BootBytes > 8*GiB || m.BootBytes%MiB != 0 {
		return 0, fmt.Errorf("partition layout: boot_bytes %d is not 64 MiB to 8 GiB in whole MiB", m.BootBytes)
	}
	return m.BootBytes, nil
}

// MainNeed is ceil(1.15 x unpacked) + 2 GiB, where unpacked is the
// capture's uncompressed layer size (map capture_unpacked_bytes, addendum
// D-5): main has to hold the unpacked image, not the archive.
func MainNeed(unpacked int64) int64 {
	return unpacked + (unpacked*3+19)/20 + 2*GiB
}

// CaptureEstimate is the expected archive size for used bytes of captured
// filesystems (rule of thumb: 0.6, gzip of a typical root).
func CaptureEstimate(used int64) int64 { return used / 10 * 6 }

// CaptureUnpackedEstimate is the expected uncompressed layer size for used
// bytes of captured filesystems: the used bytes plus 5 percent for tar
// headers and block padding.
func CaptureUnpackedEstimate(used int64) int64 { return used + used/20 }

// CheckMainRoom is the D-5 gate before anything is written, from the
// estimates, with head the start of main (HeadBytes). In place, the disk
// must hold Admiral's head, main for the unpacked capture (MainNeed) and,
// above main, the archive and the kit. With --stage the whole target disk
// after the head must hold MainNeed (addendum E8). The real gate is
// CheckInPlaceCapture on the staged map.
func CheckMainRoom(r *Report, head, unpackedEstimate, captureEstimate int64) []string {
	if r == nil || r.Target == nil || unpackedEstimate <= 0 {
		return nil
	}
	if r.StageDisk != nil {
		need := head + MainNeed(unpackedEstimate) + gptTailBytes
		if r.Target.Bytes < need {
			return []string{fmt.Sprintf("%s (%s) is too small for this capture: Admiral's partitions and the unpacked capture (estimated %s, x 1.15 + 2 GiB) need %s. "+
				"Leave large paths out with --exclude, or use --no-capture", r.Target.Path, HumanBytes(r.Target.Bytes), HumanBytes(unpackedEstimate), HumanBytes(need))}
		}
		return nil
	}
	need := head + MainNeed(unpackedEstimate) + alignUp(captureEstimate+KitEstimate, MiB)
	if r.Target.Bytes < need {
		return []string{fmt.Sprintf("%s (%s) is too small to capture this system in place: Admiral's partitions, the unpacked capture (estimated %s, x 1.15 + 2 GiB) and the archive above them need %s. "+
			"Leave large paths out with --exclude, stage on a spare disk with --stage <disk>, or use --no-capture", r.Target.Path, HumanBytes(r.Target.Bytes), HumanBytes(unpackedEstimate), HumanBytes(need))}
	}
	return nil
}

// KitEstimate is the room kept for the kit file beyond the ESP contents.
const KitEstimate = 64 * MiB

// CaptureGuardMargin is how far above its keep-free floor the in-place
// capture's free-space guard stops (the guard checks every this many bytes
// written, so it has to stop a check interval early). The preflight
// (CheckCaptureSpace) adds it to its need, so the guard cannot refuse a
// capture the preflight accepted at its own estimate (addendum F3).
const CaptureGuardMargin = 64 * MiB

// CheckInPlaceCapture refuses a staged map whose main partition would be
// too small for the unpacked capture, with head the start of main read
// from the installer ISO (HeadBytes). In place, main ends below the lowest
// capture/kit extent; with --stage it ends at the end of the target disk
// (addendum E6/E8).
func CheckInPlaceCapture(m *Map, head int64) error {
	if m == nil {
		return nil
	}
	c := m.File(FileCapture)
	if c == nil {
		return nil
	}
	unpacked := m.CaptureUnpackedBytes
	if unpacked <= 0 {
		unpacked = c.Size // a map without D-5's line fails Validate; never undersize here
	}
	need := MainNeed(unpacked)
	if m.StageDiskBytes != 0 {
		have := m.TargetBytes/512*512 - gptTailBytes - head
		if have < need {
			have = max(have, 0)
			return fmt.Errorf("the captured system (%s unpacked) does not fit on the target disk (%s): Admiral's main partition would get %s and needs %s (1.15 x unpacked capture + 2 GiB, after the first %s of Admiral's own partitions). "+
				"Leave large paths out with --exclude, or use --no-capture", HumanBytes(unpacked), HumanBytes(m.TargetBytes), HumanBytes(have), HumanBytes(need), HumanBytes(head))
		}
		return nil
	}
	lowest := int64(-1)
	for _, name := range []string{FileCapture, FileKit} {
		f := m.File(name)
		if f == nil {
			continue
		}
		for _, e := range f.Extents {
			if lowest < 0 || e.Offset < lowest {
				lowest = e.Offset
			}
		}
	}
	if lowest < 0 {
		return nil
	}
	have := lowest/MiB*MiB - head
	if have < need {
		have = max(have, 0)
		return fmt.Errorf("the captured system (%s unpacked) was written too low on the disk: Admiral's main partition would get %s below it and needs %s (1.15 x unpacked capture + 2 GiB, after the first %s of Admiral's own partitions). "+
			"Free space on the disk, leave large paths out with --exclude, or stage on a spare disk with --stage <disk>", HumanBytes(unpacked), HumanBytes(have), HumanBytes(need), HumanBytes(head))
	}
	return nil
}

// CheckCaptureSpace is CheckSize's space rule with the capture estimate and
// the kit added: in place, the staging filesystem keeps 5 percent free; a
// raw --stage device must hold everything 1 MiB aligned.
func CheckCaptureSpace(r *Report, installerBytes, haveBytes, captureEstimate int64) []string {
	extra := captureEstimate + KitEstimate
	switch {
	case r.StageDisk != nil:
		room := 3*StageAlign + alignUp(installerBytes, StageAlign) + alignUp(extra, StageAlign) + StageAlign
		if r.StageDisk.Bytes < room {
			return []string{fmt.Sprintf("--stage %s is %s; the installer and the capture (estimated %s) need %s. "+
				"Leave large paths out with --exclude <path>, use a larger --stage disk, or use --no-capture",
				r.StageDisk.Path, HumanBytes(r.StageDisk.Bytes), HumanBytes(captureEstimate), HumanBytes(room))}
		}
	case r.StagePart != nil:
		need := installerBytes - haveBytes + 2*Block + extra + CaptureGuardMargin
		keep := r.StageSize / 20
		if r.StageFree-need < keep {
			return []string{fmt.Sprintf("not enough free space on %s for the capture: the installer and the captured system (estimated %s, 0.6 x the used space) need %s and leave 5 percent (%s) free; %s is free. "+
				"Leave large paths out with --exclude <path>, free some space, stage on a spare disk with --stage, or use --no-capture", r.StageDir, HumanBytes(captureEstimate), HumanBytes(need), HumanBytes(keep), HumanBytes(r.StageFree))}
		}
	}
	return nil
}
