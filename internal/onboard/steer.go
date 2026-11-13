package onboard

// Steering the in-place capture above Admiral's partitions. The installer
// lays Admiral's partitions from the start of the disk and ends main below
// the lowest capture/kit extent (CheckInPlaceCapture), but the filesystem
// puts the capture wherever it likes, often low on a mostly empty disk.
// Before the capture the stage directory is filled with fallocated ballast
// chunks; every chunk wholly at or above the floor is then deleted, so the
// free space the capture (and anything else the running system writes) lands
// in lies above the floor, and only the space below it stays blocked. The
// below-floor chunks are deleted highest first only if the capture would
// still lack room. The capture's space guard reclaims the remaining ballast
// highest first, and everything is deleted once the kit is written.

const (
	// BallastPrefix names the ballast files in the stage directory.
	BallastPrefix = ".ballast-"
	// BallastChunk is the size of one ballast file (the last is smaller).
	BallastChunk = 256 * MiB
	// SteerMargin is kept above head + MainNeed for an unpacked capture a
	// little larger than its estimate.
	SteerMargin = 256 * MiB
)

// Ballast is one ballast file: Low is the lowest disk byte it holds, Size
// its allocated bytes.
type Ballast struct {
	Path      string
	Low, Size int64
}

// SteerFloor is the lowest disk byte the in-place capture should be
// written to, with head the start of main (HeadBytes).
func SteerFloor(head, unpackedEstimate int64) int64 {
	return head + MainNeed(unpackedEstimate) + SteerMargin
}

// SteerRelease picks the ballast to delete before the capture. With b
// sorted by Low, the chunks wholly at or above floor are the tail: all of
// them are deleted, since free space above the floor is harmless. Only if
// avail plus that is still below need does it go on deleting the next
// highest chunks, those below floor. It returns how many chunks from the
// end to delete, and the bytes the ballast holds wholly at or above floor
// (the room the capture can be steered into).
func SteerRelease(b []Ballast, floor, avail, need int64) (n int, above int64) {
	for _, c := range b {
		if c.Low >= floor {
			above += c.Size
			avail += c.Size
			n++
		}
	}
	for i := len(b) - n - 1; i >= 0 && avail < need; i-- {
		avail += b[i].Size
		n++
	}
	return n, above
}
