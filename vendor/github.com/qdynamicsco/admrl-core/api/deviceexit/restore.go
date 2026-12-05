package deviceexit

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// Volume modes (VolumeMap.Mode).
const (
	VolumeModeDefault = ""        // carried to Dest; refused when Dest exists in the restored root
	VolumeModeReplace = "replace" // an existing Dest is moved aside as <Dest>.pre-restore
	VolumeModeMerge   = "merge"   // copied over an existing Dest, volume files win
	VolumeModeSkip    = "skip"    // not carried
)

// VolumeDestRoot is the parent of every default volume destination.
const VolumeDestRoot = "/var/lib/admiral-volumes"

// DefaultVolumeDest is where a volume lands in the restored OS when the
// request names no destination.
func DefaultVolumeDest(set, name string) string {
	return VolumeDestRoot + "/" + set + "/" + name
}

// VolumeMap places one workload volume in the restored OS.
type VolumeMap struct {
	Set  string `cbor:"1,keyasint,omitempty" json:"set"`
	Name string `cbor:"2,keyasint,omitempty" json:"name"`
	Dest string `cbor:"3,keyasint,omitempty" json:"dest,omitempty"` // absolute path in the restored root; "" = DefaultVolumeDest
	Mode string `cbor:"4,keyasint,omitempty" json:"mode,omitempty"` // VolumeMode*
}

// Restore asks for the OS captured at onboard instead of an image.
type Restore struct {
	CaptureID string      `cbor:"1,keyasint,omitempty" json:"captureId,omitempty"` // "" = the device's only kit
	Fresh     bool        `cbor:"2,keyasint,omitempty" json:"fresh,omitempty"`     // day-zero capture, without changes made on Admiral
	Volumes   []VolumeMap `cbor:"3,keyasint,omitempty" json:"volumes,omitempty"`   // entries override the default
	// AllVolumes nil or true carries every unlisted volume to its default
	// destination; false skips unlisted volumes.
	AllVolumes  *bool  `cbor:"4,keyasint,omitempty" json:"allVolumes,omitempty"`
	SecretsDest string `cbor:"5,keyasint,omitempty" json:"secretsDest,omitempty"` // "" = secret files are not carried
}

// CarryUnlisted reports whether volumes absent from Volumes are carried.
func (r Restore) CarryUnlisted() bool { return r.AllVolumes == nil || *r.AllVolumes }

// forbiddenRoots are trees of the restored OS no carried file may land in.
var forbiddenRoots = []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/boot/efi"}

// ValidateRestorePath checks a destination in the restored root.
func ValidateRestorePath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%q must be an absolute path", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%q is not a clean path", p)
	}
	if p == "/" {
		return errors.New(`"/" is not allowed`)
	}
	for _, f := range forbiddenRoots {
		if p == f || strings.HasPrefix(p, f+"/") {
			return fmt.Errorf("%q is under %s", p, f)
		}
	}
	return nil
}

// Validate rejects a malformed restore request with an error naming the field.
func (r Restore) Validate() error {
	seen := map[[2]string]bool{}
	for i, v := range r.Volumes {
		if v.Set == "" || v.Name == "" {
			return fmt.Errorf("volumes[%d]: set and name are required", i)
		}
		k := [2]string{v.Set, v.Name}
		if seen[k] {
			return fmt.Errorf("volumes[%d]: %s/%s listed twice", i, v.Set, v.Name)
		}
		seen[k] = true
		switch v.Mode {
		case VolumeModeDefault, VolumeModeReplace, VolumeModeMerge:
		case VolumeModeSkip:
			if v.Dest != "" {
				return fmt.Errorf("volumes[%d]: dest is not allowed with mode skip", i)
			}
		default:
			return fmt.Errorf("volumes[%d]: mode %q (replace, merge or skip)", i, v.Mode)
		}
		if v.Dest != "" {
			if err := ValidateRestorePath(v.Dest); err != nil {
				return fmt.Errorf("volumes[%d]: dest %w", i, err)
			}
		}
	}
	if r.SecretsDest != "" {
		if err := ValidateRestorePath(r.SecretsDest); err != nil {
			return fmt.Errorf("secretsDest: %w", err)
		}
	}
	return nil
}

// VolumeInventory is one workload volume as the plan sees it, with the
// placement the request resolves to.
type VolumeInventory struct {
	Set           string    `cbor:"1,keyasint,omitempty" json:"set"`
	Service       string    `cbor:"2,keyasint,omitempty" json:"service,omitempty"` // first service mounting it
	Name          string    `cbor:"3,keyasint,omitempty" json:"name"`
	Bytes         int64     `cbor:"4,keyasint,omitempty" json:"bytes"`
	Files         int64     `cbor:"5,keyasint,omitempty" json:"files"`
	LastWrite     time.Time `cbor:"6,keyasint,omitempty,omitzero" json:"lastWrite"`
	UIDs          []int     `cbor:"7,keyasint,omitempty" json:"uids,omitempty"` // at most 16
	GIDs          []int     `cbor:"8,keyasint,omitempty" json:"gids,omitempty"` // at most 16
	BackupEnabled bool      `cbor:"9,keyasint,omitempty" json:"backupEnabled,omitempty"`
	Dest          string    `cbor:"10,keyasint,omitempty" json:"dest,omitempty"`       // resolved; "" when skipped
	Mode          string    `cbor:"11,keyasint,omitempty" json:"mode,omitempty"`       // resolved VolumeMode*
	DestExists    bool      `cbor:"12,keyasint,omitempty" json:"destExists,omitempty"` // Dest exists in the restored root
}

// RestorePlan is the result of the plan op (Preflight.Restore).
type RestorePlan struct {
	CaptureID           string            `cbor:"1,keyasint,omitempty" json:"captureId"`
	OSRelease           string            `cbor:"2,keyasint,omitempty" json:"osRelease,omitempty"`
	Hostname            string            `cbor:"3,keyasint,omitempty" json:"hostname,omitempty"`
	CapturedAt          time.Time         `cbor:"4,keyasint,omitempty,omitzero" json:"capturedAt"`
	RootBytes           int64             `cbor:"5,keyasint,omitempty" json:"rootBytes"`
	VolumeBytes         int64             `cbor:"6,keyasint,omitempty" json:"volumeBytes"`
	StreamEstimateBytes int64             `cbor:"7,keyasint,omitempty" json:"streamEstimateBytes"`
	MainFreeBytes       int64             `cbor:"8,keyasint,omitempty" json:"mainFreeBytes"`
	MainShrinkBytes     int64             `cbor:"9,keyasint,omitempty" json:"mainShrinkBytes"`
	RestoredRootBytes   int64             `cbor:"10,keyasint,omitempty" json:"restoredRootBytes"`
	EstimatedSeconds    int64             `cbor:"11,keyasint,omitempty" json:"estimatedSeconds"`
	Volumes             []VolumeInventory `cbor:"12,keyasint,omitempty" json:"volumes,omitempty"`
	Problems            []string          `cbor:"13,keyasint,omitempty" json:"problems,omitempty"` // non-empty: arm refuses
}
