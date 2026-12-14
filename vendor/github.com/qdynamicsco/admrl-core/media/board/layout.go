package board

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/qdynamicsco/admrl-core/media"
)

// LayoutEntry is one GPT partition as sfdisk reports it (sectors).
type LayoutEntry struct {
	Name        string
	Start, Size int64
}

// Entries are the table's partitions.
func Entries(t media.Table) []LayoutEntry {
	var out []LayoutEntry
	for _, p := range t.PartitionTable.Partitions {
		out = append(out, LayoutEntry{p.Name, p.Start, p.Size})
	}
	return out
}

// Layout is the board partitions of an IMG.
type Layout struct{ A, B, Data LayoutEntry }

// ParseLayout finds the bootA, bootB and DATA partitions by GPT name (case
// insensitive, no positional fallback). A role named twice (bootA, bootB,
// DATA/ADMRL-DATA, MAIN/ADMRL-MAIN) is refused rather than silently resolved
// to the last one.
func ParseLayout(entries []LayoutEntry) (Layout, error) {
	var l Layout
	var a, b, data, main bool
	for _, e := range entries {
		var seen *bool
		var dst *LayoutEntry
		var label string
		switch strings.ToUpper(e.Name) {
		case "BOOTA":
			seen, dst, label = &a, &l.A, "bootA"
		case "BOOTB":
			seen, dst, label = &b, &l.B, "bootB"
		case "ADMRL-DATA", "DATA":
			seen, dst, label = &data, &l.Data, "DATA"
		case "ADMRL-MAIN", "MAIN":
			seen, label = &main, "MAIN"
		default:
			continue
		}
		if *seen {
			return Layout{}, errors.New("duplicate partition name for " + label)
		}
		*seen = true
		if dst != nil {
			*dst = e
		}
	}
	if !a || !b || !data {
		return Layout{}, errors.New("required partition missing")
	}
	return l, nil
}

// ValidateRanges refuses partitions outside the image, sector arithmetic that
// overflows, and overlapping partitions.
func ValidateRanges(entries []LayoutEntry, sectorSize, imageSize int64) error {
	if sectorSize <= 0 || imageSize <= 0 {
		return errors.New("invalid board image or sector size")
	}
	type span struct{ start, end int64 }
	var spans []span
	for _, p := range entries {
		if p.Start <= 0 || p.Size <= 0 || p.Start > imageSize/sectorSize || p.Size > imageSize/sectorSize-p.Start {
			return errors.New("board partition outside image or sector overflow")
		}
		start, end := p.Start*sectorSize, (p.Start+p.Size)*sectorSize
		for _, other := range spans {
			if start < other.end && other.start < end {
				return errors.New("overlapping board partitions")
			}
		}
		spans = append(spans, span{start, end})
	}
	return nil
}

// PreflightLayout reads the partition table of the base media before it is
// copied, so a base without the board partitions fails without a full image
// copy.
func PreflightLayout(ctx context.Context, img string) error {
	t, err := media.ReadTable(ctx, img)
	if err != nil {
		return err
	}
	if _, err = ParseLayout(Entries(t)); err != nil {
		return err
	}
	info, err := os.Stat(img)
	if err != nil {
		return err
	}
	return ValidateRanges(Entries(t), t.SectorSize(), info.Size())
}

// fatSlot is boot slot e of img as a media.FATSlot.
func fatSlot(img string, e LayoutEntry, sector int64, scratch string) media.FATSlot {
	return media.FATSlot{P: media.Partition{Image: img, Offset: e.Start * sector, Size: e.Size * sector}, Scratch: scratch}
}
