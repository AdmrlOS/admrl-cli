//go:build linux

package onboard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// ErrSteerUnsupported is returned when the stage filesystem cannot
// preallocate or map the ballast; the capture then runs unsteered.
var ErrSteerUnsupported = errors.New("the stage filesystem cannot preallocate or map ballast files")

// steerLeave is the free space the ballast leaves while the filesystem is
// filled, for whatever else the system writes in those seconds.
const steerLeave = 32 * MiB

// Steer is the ballast of one in-place capture, sorted by Low.
type Steer struct {
	dir  string
	b    []Ballast
	next int // number of the next ballast file
}

// RemoveBallast deletes every ballast file in dir, also one a crashed run
// left behind.
func RemoveBallast(dir string) {
	old, _ := filepath.Glob(filepath.Join(dir, BallastPrefix+"*"))
	for _, p := range old {
		_ = os.Remove(p)
	}
}

// SteerCapture fills dir (on a partition starting at disk byte partStart)
// with ballast, then deletes every chunk wholly at or above floor, and the
// chunks below it highest first only while the filesystem still has less
// than need bytes available (statfs f_bavail). It refuses when less than
// want bytes of ballast lie wholly at or above floor: the capture and kit
// could not be written above Admiral's partitions.
func SteerCapture(ctx context.Context, dir string, partStart, floor, need, want int64) (*Steer, error) {
	RemoveBallast(dir)
	free, avail, err := stageSpace(dir)
	if err != nil {
		return nil, err
	}
	reserved := free - avail // root's reserve: f_bavail stops at 0 once it is reached
	s := &Steer{dir: dir}
	if err := s.fill(ctx, partStart); err != nil {
		s.Remove()
		return nil, err
	}
	// Space freed in the background meanwhile (xfs) would be free low: top up.
	s.syncfs()
	time.Sleep(100 * time.Millisecond)
	if err := s.fill(ctx, partStart); err != nil {
		s.Remove()
		return nil, err
	}
	sort.Slice(s.b, func(i, j int) bool { return s.b[i].Low < s.b[j].Low })
	if free, _, err = stageSpace(dir); err != nil {
		s.Remove()
		return nil, err
	}
	n, above := SteerRelease(s.b, floor, free-reserved, need)
	if above < want {
		s.Remove()
		return nil, fmt.Errorf("the capture cannot be written high enough on the disk: Admiral's partitions and main for the unpacked capture end at byte %d (%s), "+
			"only %s is free above it and the capture and kit need %s. Free space on the disk, leave large paths out with --exclude, or stage on a spare disk with --stage <disk>",
			floor, HumanBytes(floor), HumanBytes(above), HumanBytes(want))
	}
	s.release(n)
	return s, nil
}

// fill preallocates ballast chunks until steerLeave is free.
func (s *Steer) fill(ctx context.Context, partStart int64) error {
	for ; ; s.next++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		free, _, err := stageSpace(s.dir)
		if err != nil {
			return err
		}
		n := min(BallastChunk, free-steerLeave) / Block * Block
		if n < MiB {
			return nil
		}
		b, full, err := s.chunk(filepath.Join(s.dir, fmt.Sprintf("%s%04d", BallastPrefix, s.next)), n, partStart)
		if err != nil {
			return err
		}
		if b.Size > 0 {
			s.b = append(s.b, b)
		}
		if full {
			s.next++
			return nil
		}
	}
}

// chunk preallocates one ballast file of n bytes and maps it; full reports
// the filesystem ran out of space.
func (s *Steer) chunk(path string, n, partStart int64) (b Ballast, full bool, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- fixed name under the stage directory
	if err != nil {
		return b, false, fmt.Errorf("create ballast: %w", err)
	}
	defer f.Close()
	b.Path, b.Low = path, -1
	if err := unix.Fallocate(int(f.Fd()), 0, 0, n); err != nil { // #nosec G115 -- fd fits int
		if !errors.Is(err, unix.ENOSPC) {
			_ = os.Remove(path)
			if errors.Is(err, unix.EOPNOTSUPP) {
				return b, false, ErrSteerUnsupported
			}
			return b, false, fmt.Errorf("allocate ballast: %w", err)
		}
		full = true
	}
	fe, err := Fiemap(f)
	if err != nil {
		_ = os.Remove(path)
		return b, false, fmt.Errorf("%w: %v", ErrSteerUnsupported, err)
	}
	for _, e := range fe {
		if e.Physical > 1<<62 || e.Length > 1<<62 {
			continue
		}
		off := partStart + int64(e.Physical) // #nosec G115 -- bounded above
		if b.Low < 0 || off < b.Low {
			b.Low = off
		}
		b.Size += int64(e.Length) // #nosec G115 -- bounded above
	}
	if b.Size == 0 {
		_ = os.Remove(path)
	}
	return b, full, nil
}

// drop deletes the highest remaining chunk and returns its size.
func (s *Steer) drop() int64 {
	k := len(s.b) - 1
	_ = os.Remove(s.b[k].Path)
	n := s.b[k].Size
	s.b = s.b[:k]
	return n
}

// release deletes the n highest chunks, commits the deletes (ext4 and xfs
// reuse freed extents only after the journal commit) and waits up to 2 s
// for statfs to show the space: xfs frees an unlinked file's blocks in the
// background, and a guard that rechecks at once would reclaim again.
func (s *Steer) release(n int) {
	before, _, _ := stageSpace(s.dir)
	var freed int64
	for ; n > 0 && len(s.b) > 0; n-- {
		freed += s.drop()
	}
	s.syncfs()
	for i := 0; i < 200 && freed > 0; i++ {
		if free, _, err := stageSpace(s.dir); err != nil || free >= before+freed/2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *Steer) syncfs() {
	if d, err := os.Open(s.dir); err == nil { // #nosec G304 -- the stage directory
		_ = unix.Syncfs(int(d.Fd())) // #nosec G115 -- fd fits int
		_ = d.Close()
	}
}

// Reclaim deletes the highest remaining ballast chunk for a capture larger
// than its estimate; false when none is left.
func (s *Steer) Reclaim() bool {
	if s == nil || len(s.b) == 0 {
		return false
	}
	s.release(1)
	return true
}

// Remove deletes all remaining ballast.
func (s *Steer) Remove() {
	if s == nil {
		return
	}
	for len(s.b) > 0 {
		s.drop()
	}
	RemoveBallast(s.dir)
}

// stageSpace is the free bytes (f_bfree, what root can allocate) and the
// available bytes (f_bavail) of the filesystem holding dir.
func stageSpace(dir string) (free, avail int64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, fmt.Errorf("statfs %s: %w", dir, err)
	}
	bs := int64(st.Bsize)
	return int64(st.Bfree) * bs, int64(st.Bavail) * bs, nil // #nosec G115 -- block counts of a real filesystem fit int64
}

// CheckStagedCapture is CheckInPlaceCapture on the in-place capture and kit
// files before the installer is downloaded, so a capture written too low
// fails before the download.
func CheckStagedCapture(files []StageFile, partStart, head int64) error {
	m := &Map{}
	for _, x := range files {
		f, err := os.Open(x.Path) // #nosec G304 -- written by the capture step under the stage directory
		if err != nil {
			return err
		}
		fe, err := Fiemap(f)
		st, serr := f.Stat()
		_ = f.Close()
		if err = errors.Join(err, serr); err != nil {
			return fmt.Errorf("%s: %w", x.Name, err)
		}
		exts, err := DiskExtents(fe, st.Size(), partStart)
		if err != nil {
			return fmt.Errorf("%s: %w", x.Name, err)
		}
		m.Files = append(m.Files, File{Name: x.Name, Size: st.Size(), Extents: exts})
		if x.Name == FileCapture {
			m.CaptureUnpackedBytes = x.UnpackedBytes
		}
	}
	return CheckInPlaceCapture(m, head)
}
