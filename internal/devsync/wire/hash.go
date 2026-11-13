package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
)

// ManifestHash returns the hex SHA-256 identifying a set of manifest
// entries. Device and CLI must compute identical values.
//
// Canonical encoding: entries sorted by Path, bytewise ascending; one line
// per entry, each terminated by "\n":
//
//	kind TAB path TAB exec TAB size TAB sha256 TAB target
//
// where TAB is 0x09, exec is "1" or "0", size is the decimal Size, and kind,
// path, sha256 and target are the raw field values (empty when unset). The
// hash is taken over the concatenated lines; no entries hash the empty
// string. The input slice is not modified.
func ManifestHash(entries []Entry) string {
	sorted := make([]Entry, len(entries))
	copy(sorted, entries)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	for _, e := range sorted {
		h.Write(canonicalLine(e))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func canonicalLine(e Entry) []byte {
	x := "0"
	if e.Exec {
		x = "1"
	}
	b := make([]byte, 0, 96+len(e.Path)+len(e.Target))
	b = append(b, e.Kind...)
	b = append(b, '\t')
	b = append(b, e.Path...)
	b = append(b, '\t')
	b = append(b, x...)
	b = append(b, '\t')
	b = strconv.AppendInt(b, e.Size, 10)
	b = append(b, '\t')
	b = append(b, e.SHA256...)
	b = append(b, '\t')
	b = append(b, e.Target...)
	return append(b, '\n')
}
