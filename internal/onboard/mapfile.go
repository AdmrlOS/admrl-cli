// Package onboard is the host side of `admrl onboard`: preflight of the
// running Linux machine, the onboard session client, the installer
// download, pinned staging (FIEMAP) with the map file, and the kexec /
// BootNext handoff into the installer ISO's RAM boot.
//
// Shared on-disk contract: specs/device-onboard-contract.md sections 1.1
// (map file) and 1.2 (kernel cmdline). The installer side (iso-init) reads
// the map back with busybox tools, so the format here is deliberately
// plain text with fixed line shapes.
package onboard

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Block is the alignment of every offset and length in the map, and the
// unit the map itself is padded to.
const Block = 4096

// MapHeader is the first line of a version 1 map.
const MapHeader = "admrl-onboard-map 1"

// File names a map may carry. installer is required; capture and kit come
// together or not at all.
const (
	FileInstaller = "installer"
	FileCapture   = "capture"
	FileKit       = "kit"
)

// BaseCmdline is the installer ISO's own cmdline (build-iso.sh) with
// admiral=autoinstaller instead of admiral=installer (contract 1.2).
const BaseCmdline = "rw quiet loglevel=3 console=tty0 console=ttyS0,115200 rdinit=/init admiral=autoinstaller"

// Extent is a byte range absolute on a whole disk.
type Extent struct {
	Offset int64
	Length int64
}

// File is one staged file: its size, the sha256 of its bytes and the disk
// extents that, concatenated in order and truncated to Size, are its bytes.
type File struct {
	Name    string
	Size    int64
	SHA256  string
	Extents []Extent
}

// Map is the content of onboard.map.
type Map struct {
	// DiskBytes is the size of the whole disk that holds the map (iso-init
	// compares it with that disk's size).
	DiskBytes int64
	Session   string
	// StageDiskBytes, TargetBytes and TargetSerial are set with --stage:
	// the map is on a separate stage device and the target disk is named by
	// size (and serial when one is known).
	StageDiskBytes int64
	TargetBytes    int64
	TargetSerial   string
	// CaptureUnpackedBytes is the uncompressed size of the capture's layer
	// tar (map line capture_unpacked_bytes, addendum D-5): required with a
	// capture, absent without one.
	CaptureUnpackedBytes int64
	Files                []File
}

var (
	sessionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	serialRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	hexRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// SafeSerial returns the serial as the map may carry it, or "" when the
// serial cannot be written as one token (iso-init then matches by size).
func SafeSerial(s string) string {
	s = strings.TrimSpace(s)
	if serialRe.MatchString(s) {
		return s
	}
	return ""
}

// Validate checks the map against the contract rules.
func (m *Map) Validate() error {
	if m.DiskBytes <= 0 || m.DiskBytes%512 != 0 {
		return fmt.Errorf("map: invalid disk_bytes %d", m.DiskBytes)
	}
	if !sessionRe.MatchString(m.Session) {
		return fmt.Errorf("map: invalid session id %q", m.Session)
	}
	if m.StageDiskBytes < 0 || m.TargetBytes < 0 {
		return errors.New("map: negative stage or target size")
	}
	if (m.StageDiskBytes > 0) != (m.TargetBytes > 0) {
		return errors.New("map: stage_disk_bytes and target_bytes come together")
	}
	if m.TargetSerial != "" && (m.StageDiskBytes == 0 || !serialRe.MatchString(m.TargetSerial)) {
		return fmt.Errorf("map: invalid target_serial %q", m.TargetSerial)
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		switch f.Name {
		case FileInstaller, FileCapture, FileKit:
		default:
			return fmt.Errorf("map: unknown file %q", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("map: file %q twice", f.Name)
		}
		seen[f.Name] = true
		if f.Size <= 0 {
			return fmt.Errorf("map: file %s: invalid size %d", f.Name, f.Size)
		}
		if !hexRe.MatchString(f.SHA256) {
			return fmt.Errorf("map: file %s: sha256 must be 64 lowercase hex characters", f.Name)
		}
		if len(f.Extents) == 0 {
			return fmt.Errorf("map: file %s has no extents", f.Name)
		}
		var total int64
		for _, e := range f.Extents {
			if e.Offset < 0 || e.Length <= 0 || e.Offset%Block != 0 || e.Length%Block != 0 {
				return fmt.Errorf("map: file %s: extent %d+%d is not %d-byte aligned", f.Name, e.Offset, e.Length, Block)
			}
			if e.Offset+e.Length > m.DiskBytes {
				return fmt.Errorf("map: file %s: extent %d+%d is past the end of the disk", f.Name, e.Offset, e.Length)
			}
			total += e.Length
		}
		if total < f.Size {
			return fmt.Errorf("map: file %s: extents cover %d of %d bytes", f.Name, total, f.Size)
		}
		if total-f.Extents[len(f.Extents)-1].Length >= f.Size {
			return fmt.Errorf("map: file %s: last extent is beyond the file size", f.Name)
		}
	}
	if !seen[FileInstaller] {
		return errors.New("map: the installer file is required")
	}
	if seen[FileCapture] != seen[FileKit] {
		return errors.New("map: capture and kit come together")
	}
	if seen[FileCapture] != (m.CaptureUnpackedBytes > 0) {
		return fmt.Errorf("map: capture_unpacked_bytes %d must be positive with a capture and absent without one", m.CaptureUnpackedBytes)
	}
	return nil
}

// Encode renders the map, padded with '#' comment lines to a multiple of
// Block bytes.
func (m *Map) Encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s\n", MapHeader)
	fmt.Fprintf(&b, "disk_bytes %d\n", m.DiskBytes)
	if m.StageDiskBytes > 0 {
		fmt.Fprintf(&b, "stage_disk_bytes %d\n", m.StageDiskBytes)
		fmt.Fprintf(&b, "target_bytes %d\n", m.TargetBytes)
		if m.TargetSerial != "" {
			fmt.Fprintf(&b, "target_serial %s\n", m.TargetSerial)
		}
	}
	fmt.Fprintf(&b, "session %s\n", m.Session)
	if m.CaptureUnpackedBytes > 0 {
		fmt.Fprintf(&b, "capture_unpacked_bytes %d\n", m.CaptureUnpackedBytes)
	}
	for _, f := range m.Files {
		fmt.Fprintf(&b, "file %s %d %s\n", f.Name, f.Size, f.SHA256)
		for _, e := range f.Extents {
			fmt.Fprintf(&b, "ext %d %d\n", e.Offset, e.Length)
		}
	}
	b.WriteString("end\n")
	b.Write(padding(b.Len()))
	return b.Bytes(), nil
}

// padding returns the '#' comment lines that bring n bytes to a multiple
// of Block. Every line is at most 127 bytes; a single remaining byte
// cannot hold a comment line, so a whole block is added then.
func padding(n int) []byte {
	r := (Block - n%Block) % Block
	if r == 0 {
		return nil
	}
	if r < 2 {
		r += Block
	}
	var b bytes.Buffer
	for r >= 128 {
		b.WriteString(strings.Repeat("#", 63) + "\n")
		r -= 64
	}
	b.WriteString(strings.Repeat("#", r-1) + "\n")
	return b.Bytes()
}

// ParseMap reads a map back (strictly: the shapes Encode writes).
func ParseMap(data []byte) (*Map, error) {
	if len(data) == 0 || len(data)%Block != 0 {
		return nil, fmt.Errorf("map: length %d is not a multiple of %d", len(data), Block)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	m := &Map{}
	var cur *File
	line, ended := 0, false
	num := func(s string) (int64, error) {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < 0 || strconv.FormatInt(v, 10) != s {
			return 0, fmt.Errorf("map line %d: bad number %q", line, s)
		}
		return v, nil
	}
	for sc.Scan() {
		line++
		t := sc.Text()
		if ended {
			if !strings.HasPrefix(t, "#") {
				return nil, fmt.Errorf("map line %d: only comments may follow end", line)
			}
			continue
		}
		f := strings.Split(t, " ")
		if line == 1 {
			if t != MapHeader {
				return nil, fmt.Errorf("map: not a version 1 onboard map")
			}
			continue
		}
		var err error
		switch {
		case f[0] == "disk_bytes" && len(f) == 2:
			m.DiskBytes, err = num(f[1])
		case f[0] == "stage_disk_bytes" && len(f) == 2:
			m.StageDiskBytes, err = num(f[1])
		case f[0] == "target_bytes" && len(f) == 2:
			m.TargetBytes, err = num(f[1])
		case f[0] == "target_serial" && len(f) == 2:
			m.TargetSerial = f[1]
		case f[0] == "session" && len(f) == 2:
			m.Session = f[1]
		case f[0] == "capture_unpacked_bytes" && len(f) == 2:
			m.CaptureUnpackedBytes, err = num(f[1])
		case f[0] == "file" && len(f) == 4:
			var size int64
			if size, err = num(f[2]); err == nil {
				m.Files = append(m.Files, File{Name: f[1], Size: size, SHA256: f[3]})
				cur = &m.Files[len(m.Files)-1]
			}
		case f[0] == "ext" && len(f) == 3:
			if cur == nil {
				return nil, fmt.Errorf("map line %d: ext before file", line)
			}
			var off, ln int64
			if off, err = num(f[1]); err == nil {
				if ln, err = num(f[2]); err == nil {
					cur.Extents = append(cur.Extents, Extent{Offset: off, Length: ln})
				}
			}
		case t == "end":
			ended = true
		default:
			return nil, fmt.Errorf("map line %d: unexpected %q", line, t)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !ended {
		return nil, errors.New("map: no end line")
	}
	return m, m.Validate()
}

// File returns the named file entry, or nil.
func (m *Map) File(name string) *File {
	for i := range m.Files {
		if m.Files[i].Name == name {
			return &m.Files[i]
		}
	}
	return nil
}

// MapArg is the admrl.onboard= value: version, offset and length of the
// map on the disk, and the sha256 of its padded bytes.
func MapArg(offset, length int64, mapBytes []byte) string {
	sum := sha256.Sum256(mapBytes)
	return fmt.Sprintf("admrl.onboard=1,%d,%d,%s", offset, length, hex.EncodeToString(sum[:]))
}

// KernelCmdline is the full cmdline of the onboard boot (contract 1.2).
func KernelCmdline(offset, length int64, mapBytes []byte) string {
	return BaseCmdline + " " + MapArg(offset, length, mapBytes)
}

// KernelCmdlineFor is KernelCmdline with the consoles of the machine: the
// Tegra consoles on a Jetson (TegraCmdline), BaseCmdline elsewhere.
func KernelCmdlineFor(tegra bool, offset, length int64, mapBytes []byte) string {
	if tegra {
		return TegraCmdline + " " + MapArg(offset, length, mapBytes)
	}
	return KernelCmdline(offset, length, mapBytes)
}
