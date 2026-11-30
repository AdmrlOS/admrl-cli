//go:build linux

package onboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Staged file names under the stage directory.
const (
	InstallerName = "installer.iso"
	MapName       = "onboard.map"
	// InstallerSumName records which download installer.iso belongs to
	// (the expected sha256), written before its first byte is fetched.
	// Every build bakes a one-device token, so two sessions' installers
	// differ while their sizes are usually equal: a partial is resumed
	// only when this file names the same download.
	InstallerSumName = InstallerName + ".sha256"
	// CaptureName and KitName are the in-place capture and restore kit.
	CaptureName = "capture.tar"
	KitName     = "kit.tar"
)

// StageFile is an extra file to stage next to the installer. capture and
// kit (added by the capture step) are the only names the map accepts.
type StageFile struct {
	Name string
	Path string // in place: a file already under the stage directory; raw: a file to copy onto the device
	// Offset, Size and SHA256 describe a file the capture step already
	// wrote onto the raw --stage device (RawStageWriter); Path is then "".
	Offset int64
	Size   int64
	SHA256 string
	// UnpackedBytes is set on the capture: its layer's uncompressed size
	// (the map's capture_unpacked_bytes).
	UnpackedBytes int64
}

// captureUnpacked is the capture's UnpackedBytes among extra (0 without a
// capture).
func captureUnpacked(extra []StageFile) int64 {
	for _, x := range extra {
		if x.Name == FileCapture {
			return x.UnpackedBytes
		}
	}
	return 0
}

// RawStageOffset is where the first extra file starts on a raw --stage
// device, after the installer.
func RawStageOffset(installerBytes int64) int64 {
	return alignUp(StageAlign+installerBytes, StageAlign)
}

// RawStageWriter writes one file sequentially onto the raw --stage device
// from a 1 MiB aligned offset, hashing it, without passing the end of the
// device minus the cleared tail.
type RawStageWriter struct {
	f      *os.File
	path   string
	base   int64
	n      int64
	limit  int64
	sha    hash.Hash
	closed bool
}

// OpenRawStage opens the --stage device for a file at off.
func OpenRawStage(h *Host, r *Report, off int64) (*RawStageWriter, error) {
	d := r.StageDisk
	if d == nil {
		return nil, errors.New("no --stage device")
	}
	if off%StageAlign != 0 || off < StageAlign {
		return nil, fmt.Errorf("raw stage offset %d is not 1 MiB aligned", off)
	}
	f, err := os.OpenFile(h.P(d.Path), os.O_RDWR|os.O_EXCL, 0) // #nosec G304 -- the --stage device; O_EXCL fails while it is mounted
	if err != nil {
		return nil, fmt.Errorf("open --stage %s: %w", d.Path, err)
	}
	return &RawStageWriter{f: f, path: d.Path, base: off, limit: d.Bytes - 2*StageAlign, sha: sha256.New()}, nil
}

func (w *RawStageWriter) Write(p []byte) (int, error) {
	if w.base+w.n+int64(len(p)) > w.limit {
		return 0, fmt.Errorf("--stage %s is too small for the capture", w.path)
	}
	k, err := w.f.WriteAt(p, w.base+w.n)
	w.sha.Write(p[:k])
	w.n += int64(k)
	return k, err
}

// Finish syncs and closes the device and returns the staged file.
func (w *RawStageWriter) Finish(name string) (StageFile, error) {
	w.closed = true
	if err := w.f.Sync(); err != nil {
		_ = w.f.Close()
		return StageFile{}, fmt.Errorf("sync %s: %w", w.path, err)
	}
	if err := w.f.Close(); err != nil {
		return StageFile{}, err
	}
	return StageFile{Name: name, Offset: w.base, Size: w.n, SHA256: hex.EncodeToString(w.sha.Sum(nil))}, nil
}

// Close releases the device after a failure (no-op after Finish).
func (w *RawStageWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.f.Close()
}

// End is the first byte after the written data, 1 MiB aligned (where the
// next file may start).
func (w *RawStageWriter) End() int64 { return alignUp(w.base+w.n, StageAlign) }

// Stager writes the installer (and any extra files) where the onboard boot
// can read them from the raw disk, and the map that lists their extents.
type Stager struct {
	Host     *Host
	Report   *Report
	Session  string
	HTTP     *http.Client
	Download BuildDownload
	Extra    []StageFile
	Progress func(done, total int64)
	// MapHead, when > 0, is the start of main on a steered in-place Jetson
	// onboard (14b): the map is then placed at or above
	// TegraStagedFloor(MapHead, capture unpacked bytes) while the caller
	// still holds the ballast below it (writeMapAbove). 0 (x86, unsteered)
	// writes the map as before.
	MapHead int64
	// fetched is set by FetchInstaller: Stage then takes the installer as
	// downloaded (in place it resumes a complete file; on a raw device it
	// skips the download) and still reads every file back before the map
	// is accepted.
	fetched bool
}

// FetchInstaller downloads and checks the installer only, without the map
// (the Jetson path reads the media before the capture, design 4.1). The
// result names where the ISO is, for Handoff.Media; Stage completes it.
func (s *Stager) FetchInstaller(ctx context.Context) (*Staged, error) {
	if s.HTTP == nil {
		s.HTTP = &http.Client{}
	}
	h, r := s.Host, s.Report
	size := s.Download.Size
	if d := r.StageDisk; d != nil {
		f, err := os.OpenFile(h.P(d.Path), os.O_RDWR|os.O_EXCL, 0) // #nosec G304 -- the --stage device; O_EXCL fails while it is mounted
		if err != nil {
			return nil, fmt.Errorf("open --stage %s: %w", d.Path, err)
		}
		defer f.Close()
		if need := 2*StageAlign + alignUp(size, StageAlign); d.Bytes < need {
			return nil, fmt.Errorf("--stage %s is too small (%s, needs %s)", d.Path, HumanBytes(d.Bytes), HumanBytes(need))
		}
		if err := Fetch(ctx, s.HTTP, s.Download.URL, size, s.Download.SHA256, offsetRW{f, StageAlign}, 0, s.Progress); err != nil {
			return nil, fmt.Errorf("download the installer: %w", err)
		}
		if err := f.Sync(); err != nil {
			return nil, fmt.Errorf("sync %s: %w", d.Path, err)
		}
		s.fetched = true
		return &Staged{InstallerPath: d.Path, InstallerOffset: StageAlign, InstallerSize: size}, nil
	}
	if r.StagePart == nil || r.Target == nil {
		return nil, errors.New("no staging target (preflight did not pass)")
	}
	dir := h.P(r.StageDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", r.StageDir, err)
	}
	isoPath := filepath.Join(dir, InstallerName)
	f, err := os.OpenFile(isoPath, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- fixed name under the stage directory
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", isoPath, err)
	}
	defer f.Close()
	if err := s.fetchInstaller(ctx, f, dir); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("sync %s: %w", isoPath, err)
	}
	s.fetched = true
	return &Staged{InstallerPath: isoPath, InstallerSize: size}, nil
}

// Staged is the result of a successful Stage.
type Staged struct {
	Map             *Map
	MapBytes        []byte
	MapOffset       int64
	MapLength       int64
	DiskPath        string // the whole disk holding the map
	InstallerPath   string // file (in place) or the raw stage device
	InstallerOffset int64  // byte offset of the ISO in InstallerPath
	InstallerSize   int64
	Cmdline         string
}

// InstallerHave is how many bytes of download dl an earlier run left in
// the stage directory: 0 without an installer, when it belongs to another
// download (its sidecar names another sha256: another session's build) or
// is larger than dl. Callers count these bytes as already downloaded, so
// it is exactly what stageInPlace resumes from.
func InstallerHave(h *Host, stageDir string, dl BuildDownload) int64 {
	dir := h.P(stageDir)
	st, err := os.Stat(filepath.Join(dir, InstallerName))
	if err != nil || !st.Mode().IsRegular() || st.Size() > dl.Size || !installerSumIs(dir, dl.SHA256) {
		return 0
	}
	return st.Size()
}

// installerSumIs reports whether the sidecar in dir names sha.
func installerSumIs(dir, sha string) bool {
	b, err := os.ReadFile(filepath.Join(dir, InstallerSumName)) // #nosec G304 -- fixed name under the stage directory
	want := strings.ToLower(strings.TrimSpace(sha))
	return err == nil && want != "" && strings.ToLower(strings.TrimSpace(string(b))) == want
}

// writeInstallerSum records sha as the download installer.iso holds.
func writeInstallerSum(dir, sha string) error {
	p := filepath.Join(dir, InstallerSumName)
	tmp := p + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- fixed name under the stage directory
	if err != nil {
		return fmt.Errorf("record the installer checksum: %w", err)
	}
	_, err = f.WriteString(strings.ToLower(sha) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("record the installer checksum: %w", err)
	}
	return nil
}

// RemoveInstaller deletes installer.iso and its sidecar from dir (a host path).
func RemoveInstaller(dir string) {
	_ = os.Remove(filepath.Join(dir, InstallerName))
	_ = os.Remove(filepath.Join(dir, InstallerSumName))
}

// installerResume returns how many bytes of f (installer.iso in dir) to
// resume the download from. A file that belongs to another download (no
// sidecar, or one naming another sha256) or is larger than size is emptied
// first and the sidecar rewritten, in that order, so a crash in between
// never pairs old bytes with the new checksum.
func installerResume(f *os.File, dir string, dl BuildDownload) (int64, error) {
	have := int64(0)
	if st, err := f.Stat(); err == nil {
		have = st.Size()
	}
	if have > 0 && have <= dl.Size && installerSumIs(dir, dl.SHA256) {
		return have, nil
	}
	if err := installerRestart(f, dir, dl.SHA256); err != nil {
		return 0, err
	}
	return 0, nil
}

// installerRestart empties f and records sha as the download it will hold.
func installerRestart(f *os.File, dir, sha string) error {
	if err := f.Truncate(0); err != nil {
		return fmt.Errorf("empty %s: %w", InstallerName, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", InstallerName, err)
	}
	return writeInstallerSum(dir, sha)
}

// Stage downloads, pins, maps and verifies. Every file is read back
// through the whole-disk device before the map is accepted.
func (s *Stager) Stage(ctx context.Context) (*Staged, error) {
	for _, x := range s.Extra {
		if x.Name != FileCapture && x.Name != FileKit {
			return nil, fmt.Errorf("unknown staged file %q", x.Name)
		}
		if x.Path == "" && s.Report.StageDisk == nil {
			return nil, fmt.Errorf("staged file %s has no path", x.Name)
		}
	}
	if s.HTTP == nil {
		s.HTTP = &http.Client{}
	}
	if s.Report.StageDisk != nil {
		return s.stageRaw(ctx)
	}
	if s.Report.StagePart == nil || s.Report.Target == nil {
		return nil, errors.New("no staging target (preflight did not pass)")
	}
	return s.stageInPlace(ctx)
}

func (s *Stager) stageInPlace(ctx context.Context) (*Staged, error) {
	h, r := s.Host, s.Report
	dir := h.P(r.StageDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", r.StageDir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory
		return nil, err
	}
	isoPath := filepath.Join(dir, InstallerName)
	f, err := os.OpenFile(isoPath, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- fixed name under the stage directory
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", isoPath, err)
	}
	defer f.Close()
	size := s.Download.Size
	if err := s.fetchInstaller(ctx, f, dir); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("sync %s: %w", isoPath, err)
	}

	disk, err := os.Open(h.P(r.Target.Path)) // #nosec G304 -- the target disk from the preflight
	if err != nil {
		return nil, fmt.Errorf("open %s to verify: %w", r.Target.Path, err)
	}
	defer disk.Close()

	files := []File{{Name: FileInstaller, Size: size, SHA256: s.Download.SHA256}}
	open := []*os.File{f}
	for _, x := range s.Extra {
		xf, err := os.Open(x.Path) // #nosec G304 -- written by the capture step under the stage directory
		if err != nil {
			return nil, err
		}
		defer xf.Close()
		sum, n, err := HashFile(xf)
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", x.Path, err)
		}
		files = append(files, File{Name: x.Name, Size: n, SHA256: sum})
		open = append(open, xf)
	}
	for i := range files {
		fe, err := Fiemap(open[i])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", files[i].Name, err)
		}
		exts, err := DiskExtents(fe, files[i].Size, r.StagePart.Start)
		if err != nil {
			return nil, fmt.Errorf("%s on %s: %w", files[i].Name, r.StageFS, err)
		}
		files[i].Extents = exts
	}
	dropCache(disk)
	for _, fl := range files {
		if err := VerifyFile(disk, fl); err != nil {
			return nil, fmt.Errorf("verify through %s: %w", r.Target.Path, err)
		}
	}

	m := &Map{DiskBytes: r.Target.Bytes, Session: s.Session, CaptureUnpackedBytes: captureUnpacked(s.Extra), Files: files}
	mb, err := m.Encode()
	if err != nil {
		return nil, err
	}
	var ext Extent
	if s.MapHead > 0 {
		ext, err = writeMapAbove(filepath.Join(dir, MapName), mb, r.StagePart.Start, TegraStagedFloor(s.MapHead, m.CaptureUnpackedBytes))
	} else {
		ext, err = writeMapFile(filepath.Join(dir, MapName), mb, r.StagePart.Start)
	}
	if err != nil {
		return nil, err
	}
	dropCache(disk)
	if err := checkMapOnDisk(disk, ext, mb); err != nil {
		return nil, fmt.Errorf("verify the map through %s: %w", r.Target.Path, err)
	}
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- the stage directory
		_ = d.Sync()
		_ = d.Close()
	}
	return &Staged{Map: m, MapBytes: mb, MapOffset: ext.Offset, MapLength: ext.Length, DiskPath: r.Target.Path,
		InstallerPath: isoPath, InstallerSize: size, Cmdline: KernelCmdlineFor(r.Tegra, ext.Offset, ext.Length, mb)}, nil
}

// fetchInstaller downloads the installer into f (installer.iso in dir),
// resuming only a partial of this same download (installerResume). A
// checksum mismatch after a resume restarts once from zero, so a corrupt
// partial never needs a new session; a mismatch from zero removes the file.
func (s *Stager) fetchInstaller(ctx context.Context, f *os.File, dir string) error {
	dl := s.Download
	have, err := installerResume(f, dir, dl)
	if err != nil {
		return err
	}
	err = Fetch(ctx, s.HTTP, dl.URL, dl.Size, dl.SHA256, f, have, s.Progress)
	if have > 0 && errors.Is(err, ErrChecksum) {
		if err = installerRestart(f, dir, dl.SHA256); err == nil {
			err = Fetch(ctx, s.HTTP, dl.URL, dl.Size, dl.SHA256, f, 0, s.Progress)
		}
	}
	if err != nil {
		if errors.Is(err, ErrChecksum) {
			_ = f.Close()
			RemoveInstaller(dir)
		}
		return fmt.Errorf("download the installer: %w", err)
	}
	return nil
}

// writeMapFile writes the map as one preallocated extent and returns it.
// A fragmented allocation is retried a few times.
func writeMapFile(path string, mb []byte, partStart int64) (Extent, error) {
	for attempt := 0; attempt < 4; attempt++ {
		_ = os.Remove(path)
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- fixed name under the stage directory
		if err != nil {
			return Extent{}, fmt.Errorf("create %s: %w", path, err)
		}
		ext, err := func() (Extent, error) {
			defer f.Close()
			if err := unix.Fallocate(int(f.Fd()), 0, 0, int64(len(mb))); err != nil && !errors.Is(err, unix.EOPNOTSUPP) { // #nosec G115 -- fd fits int
				return Extent{}, fmt.Errorf("allocate %s: %w", path, err)
			}
			if _, err := f.WriteAt(mb, 0); err != nil {
				return Extent{}, fmt.Errorf("write %s: %w", path, err)
			}
			if err := f.Sync(); err != nil {
				return Extent{}, fmt.Errorf("sync %s: %w", path, err)
			}
			fe, err := Fiemap(f)
			if err != nil {
				return Extent{}, fmt.Errorf("map file: %w", err)
			}
			exts, err := DiskExtents(fe, int64(len(mb)), partStart)
			if err != nil {
				return Extent{}, fmt.Errorf("map file: %w", err)
			}
			if len(exts) != 1 {
				return Extent{}, errFragmented
			}
			return Extent{Offset: exts[0].Offset, Length: int64(len(mb))}, nil
		}()
		if errors.Is(err, errFragmented) {
			continue
		}
		return ext, err
	}
	return Extent{}, errors.New("the map file could not be written as one extent; free some space and try again")
}

var errFragmented = errors.New("fragmented")

// Map placement above a floor (writeMapAbove): each try preallocates
// mapReserve (one large request, which ext4 and xfs serve from large free
// space rather than the small free fragments a 4 KiB file gets) and keeps
// a try that lands low as ballast, so the next cannot reuse it.
const (
	mapReserve    = 8 * MiB
	mapPlaceTries = 16
)

// mapFiemap is Fiemap for writeMapAbove (a test seam).
var mapFiemap = Fiemap

// writeMapAbove writes the map as one extent starting at or above disk
// byte floor (a steered in-place Jetson onboard: ballast below the floor
// is still held). A try that lands low is renamed to a ballast file and
// held until the map is placed; all of them are deleted before it returns.
func writeMapAbove(path string, mb []byte, partStart, floor int64) (_ Extent, rerr error) {
	var held []string
	defer func() {
		for _, p := range held {
			_ = os.Remove(p)
		}
		// No non-success return leaves an onboard.map behind.
		if rerr != nil {
			_ = os.Remove(path)
		}
	}()
	lowest := int64(-1)
	for attempt := 0; attempt < mapPlaceTries; attempt++ {
		_ = os.Remove(path)
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- fixed name under the stage directory
		if err != nil {
			return Extent{}, fmt.Errorf("create %s: %w", path, err)
		}
		ext, err := func() (Extent, error) {
			defer f.Close()
			// Best effort: without room for the reservation the map is
			// written as it comes and still checked below.
			_ = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, mapReserve) // #nosec G115 -- fd fits int
			if _, err := f.WriteAt(mb, 0); err != nil {
				return Extent{}, fmt.Errorf("write %s: %w", path, err)
			}
			if err := f.Sync(); err != nil {
				return Extent{}, fmt.Errorf("sync %s: %w", path, err)
			}
			fe, err := mapFiemap(f)
			if err != nil {
				return Extent{}, fmt.Errorf("map file: %w", err)
			}
			exts, err := DiskExtents(fe, int64(len(mb)), partStart)
			if err != nil {
				return Extent{}, fmt.Errorf("map file: %w", err)
			}
			if len(exts) != 1 {
				return Extent{}, errFragmented
			}
			ext := Extent{Offset: exts[0].Offset, Length: int64(len(mb))}
			if ext.Offset < floor {
				if lowest < 0 || ext.Offset < lowest {
					lowest = ext.Offset
				}
				return ext, errMapLow
			}
			// Free the reservation past the end of the map.
			if err := f.Truncate(int64(len(mb))); err != nil {
				return Extent{}, fmt.Errorf("truncate %s: %w", path, err)
			}
			if err := f.Sync(); err != nil {
				return Extent{}, fmt.Errorf("sync %s: %w", path, err)
			}
			return ext, nil
		}()
		switch {
		case errors.Is(err, errMapLow), errors.Is(err, errFragmented):
			// Hold this allocation so the next try gets other blocks.
			h := filepath.Join(filepath.Dir(path), fmt.Sprintf("%smap-%02d", BallastPrefix, attempt))
			if rerr := os.Rename(path, h); rerr != nil {
				return Extent{}, fmt.Errorf("hold a low map allocation: %w", rerr)
			}
			held = append(held, h)
			continue
		case err != nil:
			return Extent{}, err
		}
		return ext, nil
	}
	_ = os.Remove(path)
	return Extent{}, fmt.Errorf("%w (%d tries, the lowest at byte %d; Admiral's partitions and main need everything below byte %d, %s). "+
		"Free space on the disk, then run a new onboard command from the dashboard, or stage on a spare disk with --stage <disk>",
		ErrMapLow, mapPlaceTries, lowest, floor, HumanBytes(floor))
}

// errMapLow is one writeMapAbove try below the floor.
var errMapLow = errors.New("map below the floor")

// ErrMapLow is returned when the map cannot be placed above the floor.
var ErrMapLow = errors.New("the onboard map could not be written above Admiral's partitions and main")

func checkMapOnDisk(disk io.ReaderAt, ext Extent, mb []byte) error {
	got := make([]byte, ext.Length)
	if _, err := disk.ReadAt(got, ext.Offset); err != nil {
		return err
	}
	if !bytes.Equal(got, mb) {
		return errors.New("the bytes on the disk differ from the map file")
	}
	return nil
}

// offsetRW shifts reads and writes by base bytes.
type offsetRW struct {
	f    *os.File
	base int64
}

func (o offsetRW) WriteAt(p []byte, off int64) (int, error) { return o.f.WriteAt(p, o.base+off) }
func (o offsetRW) ReadAt(p []byte, off int64) (int, error)  { return o.f.ReadAt(p, o.base+off) }

// stageRaw writes the files to the --stage device from 1 MiB, each aligned
// to 1 MiB, and the map at offset 0. The backup GPT header at the end of
// the device is cleared so firmware does not restore a table over the map.
func (s *Stager) stageRaw(ctx context.Context) (*Staged, error) {
	h, r := s.Host, s.Report
	d := r.StageDisk
	if r.Target == nil {
		return nil, errors.New("no target disk")
	}
	f, err := os.OpenFile(h.P(d.Path), os.O_RDWR|os.O_EXCL, 0) // #nosec G304 -- the --stage device; O_EXCL fails while it is mounted
	if err != nil {
		return nil, fmt.Errorf("open --stage %s: %w", d.Path, err)
	}
	defer f.Close()
	size := s.Download.Size
	if need := 2*StageAlign + alignUp(size, StageAlign); d.Bytes < need {
		return nil, fmt.Errorf("--stage %s is too small (%s, needs %s)", d.Path, HumanBytes(d.Bytes), HumanBytes(need))
	}
	if !s.fetched {
		if err := Fetch(ctx, s.HTTP, s.Download.URL, size, s.Download.SHA256, offsetRW{f, StageAlign}, 0, s.Progress); err != nil {
			return nil, fmt.Errorf("download the installer: %w", err)
		}
	}
	files := []File{{Name: FileInstaller, Size: size, SHA256: s.Download.SHA256,
		Extents: []Extent{{Offset: StageAlign, Length: alignUp(size, Block)}}}}
	off := alignUp(StageAlign+size, StageAlign)
	for _, x := range s.Extra {
		if x.Path == "" {
			// Already on the device (RawStageWriter): check and record it.
			if x.Offset < off || x.Offset%StageAlign != 0 || x.Size <= 0 || x.Offset+alignUp(x.Size, StageAlign)+StageAlign > d.Bytes {
				return nil, fmt.Errorf("%s on --stage %s at byte %d overlaps the installer or the end of the device", x.Name, d.Path, x.Offset)
			}
			files = append(files, File{Name: x.Name, Size: x.Size, SHA256: x.SHA256, Extents: []Extent{{Offset: x.Offset, Length: alignUp(x.Size, Block)}}})
			off = alignUp(x.Offset+x.Size, StageAlign)
			continue
		}
		xf, err := os.Open(x.Path) // #nosec G304 -- written by the capture step
		if err != nil {
			return nil, err
		}
		if st, err := xf.Stat(); err != nil || off+alignUp(st.Size(), StageAlign)+StageAlign > d.Bytes {
			_ = xf.Close()
			return nil, fmt.Errorf("--stage %s is too small for %s", d.Path, x.Name)
		}
		sum, n, err := copyHash(offsetRW{f, off}, xf)
		_ = xf.Close()
		if err != nil {
			return nil, fmt.Errorf("stage %s: %w", x.Name, err)
		}
		if off+alignUp(n, StageAlign)+StageAlign > d.Bytes {
			return nil, fmt.Errorf("--stage %s is too small for %s", d.Path, x.Name)
		}
		files = append(files, File{Name: x.Name, Size: n, SHA256: sum, Extents: []Extent{{Offset: off, Length: alignUp(n, Block)}}})
		off = alignUp(off+n, StageAlign)
	}
	if err := zeroTail(f, d.Bytes); err != nil {
		return nil, fmt.Errorf("clear the backup partition table of %s: %w", d.Path, err)
	}
	m := &Map{DiskBytes: d.Bytes, StageDiskBytes: d.Bytes, TargetBytes: r.Target.Bytes,
		TargetSerial: SafeSerial(r.Target.KernelSerial), Session: s.Session, CaptureUnpackedBytes: captureUnpacked(s.Extra), Files: files}
	mb, err := m.Encode()
	if err != nil {
		return nil, err
	}
	if int64(len(mb)) > StageAlign {
		return nil, errors.New("the map does not fit before the first staged file")
	}
	if _, err := f.WriteAt(mb, 0); err != nil {
		return nil, fmt.Errorf("write the map to %s: %w", d.Path, err)
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("sync %s: %w", d.Path, err)
	}
	dropCache(f)
	for _, fl := range files {
		if err := VerifyFile(f, fl); err != nil {
			return nil, fmt.Errorf("verify %s: %w", d.Path, err)
		}
	}
	ext := Extent{Offset: 0, Length: int64(len(mb))}
	if err := checkMapOnDisk(f, ext, mb); err != nil {
		return nil, fmt.Errorf("verify the map on %s: %w", d.Path, err)
	}
	return &Staged{Map: m, MapBytes: mb, MapOffset: 0, MapLength: ext.Length, DiskPath: d.Path,
		InstallerPath: d.Path, InstallerOffset: StageAlign, InstallerSize: size, Cmdline: KernelCmdlineFor(r.Tegra, 0, ext.Length, mb)}, nil
}

func copyHash(w io.WriterAt, r io.Reader) (string, int64, error) {
	h := sha256.New()
	tee := io.TeeReader(r, h)
	buf := make([]byte, 1<<20)
	var off int64
	for {
		k, rerr := tee.Read(buf)
		if k > 0 {
			if _, err := w.WriteAt(buf[:k], off); err != nil {
				return "", off, err
			}
			off += int64(k)
		}
		if rerr == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), off, nil
		}
		if rerr != nil {
			return "", off, rerr
		}
	}
}

// zeroTail clears the last MiB of a device (the backup GPT lives there).
func zeroTail(f *os.File, size int64) error {
	start := size - StageAlign
	if start < 0 {
		start = 0
	}
	_, err := f.WriteAt(make([]byte, size-start), start)
	return err
}
