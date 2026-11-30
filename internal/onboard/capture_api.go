package onboard

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// The capture seam (spec 2). The layer writer (layer*.go, capture*.go, a
// separate change) walks the running root filesystem, applies the spec 2
// adjustments, writes the docker-save archive of the pre-admiral image to w
// and reports every adjusted and excluded path to kit. Until it is linked
// in, NewLayerWriter is nil and `admrl onboard` refuses capture before it
// writes anything.

// CaptureOptions are the operator's capture choices.
type CaptureOptions struct {
	Root     string   // the tree to capture ("/" on the real system)
	Include  []string // --include: default-excluded paths to capture anyway
	Exclude  []string // --exclude: extra paths to leave out (recorded via kit.AddExcluded)
	Hostname string   // the machine's hostname (image tag, labels)
	TTY      bool     // --tty: the getty units stay unmasked
	// IncludeSparse (--include-sparse) stores large sparse files in full
	// instead of refusing them (addendum E10).
	IncludeSparse bool
	// TegraLibs, on a Jetson, are the driver library names of the
	// installer's NVIDIA manifest: each such file in a system library
	// directory is replaced by a link to the library Admiral injects (its
	// original stays under /.pre-admiral), and the x86 NVIDIA rule is off.
	// Nil elsewhere.
	TegraLibs []string
}

// CaptureResult describes the written archive.
type CaptureResult struct {
	ImageRef string // admrl.local/pre-admiral:<host>-<yyyymmdd> (ImageRef)
	Systemd  bool   // /sbin/init resolves to systemd
	DiffID   string // sha256:<hex> of the uncompressed layer
	Digest   string // sha256:<hex> of the image config (the image id)
	Bytes    int64  // archive bytes written to w
	// UnpackedBytes is the size of the uncompressed layer tar: the map's
	// capture_unpacked_bytes (addendum D-5).
	UnpackedBytes int64
}

// LayerWriter writes the captured image archive.
type LayerWriter interface {
	Write(ctx context.Context, w io.Writer, kit *KitBuilder, opts CaptureOptions) (CaptureResult, error)
}

// NewLayerWriter returns the capture implementation; nil in a build
// without one.
var NewLayerWriter func() LayerWriter

// ErrCaptureUnavailable is the refusal while NewLayerWriter is nil.
const ErrCaptureUnavailable = "capture is not available in this build; rerun with --no-capture"

// DefaultCaptureExcludes omit virtual/transient paths, capture staging and
// the ESP (stored separately in the kit). Persistent stores, caches and data
// under /mnt and /media are captured by default. Unsupported mounts refuse
// capture unless explicitly excluded; --include cannot bypass staging safety.
var DefaultCaptureExcludes = []string{
	"/proc", "/sys", "/dev", "/run", "/tmp",
	"/boot/efi",
	DefaultStageDir,
}

// Sparse files (addendum E10, F3): a file over SparseMinBytes with less
// than half its size holding data (outside the holes SEEK_HOLE reports) is
// refused unless --include-sparse stores it in full (the layer and the
// device's copy hold every byte of the holes). Allocated blocks are not the
// measure: compressed filesystems (zfs, btrfs, ntfs3) allocate less than
// the data they hold.
const SparseMinBytes = 64 * MiB

// SparseFile is a refused sparse file.
type SparseFile struct {
	Path string // system path
	Size int64  // apparent size
	Data int64  // bytes outside the holes
}

// IsSparse reports whether a file of size bytes of which data bytes lie
// outside its holes is refused by E10.
func IsSparse(size, data int64) bool {
	return size > SparseMinBytes && data < size/2
}

// SparseError lists the refused sparse files.
type SparseError struct{ Files []SparseFile }

func (e *SparseError) Error() string {
	var b strings.Builder
	b.WriteString("sparse files would be stored in full (their holes as zeros):")
	for i, f := range e.Files {
		if i == 10 {
			fmt.Fprintf(&b, "\n  ... and %d more", len(e.Files)-10)
			break
		}
		fmt.Fprintf(&b, "\n  %s: %s, %s of data", f.Path, HumanBytes(f.Size), HumanBytes(f.Data))
	}
	b.WriteString("\nLeave them out with --exclude <path>, or store them in full with --include-sparse")
	return b.String()
}
