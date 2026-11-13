package devsync

import (
	"path"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

// Diff returns the apply operations that turn the device's manifest old into
// new: deletes first (a directory whose contents all went becomes one
// recursive delete, which also covers renames), then puts and symlinks.
// With old == nil it is a full upload.
func Diff(old, cur []wire.Entry) []wire.Op {
	oldBy := map[string]wire.Entry{}
	for _, e := range old {
		oldBy[e.Path] = e
	}
	newBy := map[string]wire.Entry{}
	newDirs := map[string]bool{}
	for _, e := range cur {
		newBy[e.Path] = e
		if e.Kind == wire.KindDir {
			newDirs[e.Path] = true
		}
		for d := path.Dir(e.Path); d != "." && d != "/" && !newDirs[d]; d = path.Dir(d) {
			newDirs[d] = true
		}
	}
	var ops []wire.Op
	seen := map[string]bool{}
	oldPaths := make([]string, 0, len(old))
	for p := range oldBy {
		oldPaths = append(oldPaths, p)
	}
	sort.Strings(oldPaths)
	for _, p := range oldPaths {
		o := oldBy[p]
		if n, keep := newBy[p]; keep {
			if n.Kind == o.Kind || (n.Kind != wire.KindDir && o.Kind != wire.KindDir) {
				continue
			}
			// A directory became something else or the reverse: delete first.
			if !seen[p] {
				seen[p] = true
				ops = append(ops, wire.Op{Op: wire.OpDelete, Path: p, Recursive: o.Kind == wire.KindDir})
			}
			continue
		}
		if o.Kind == wire.KindDir && newDirs[p] {
			continue // now implied by something inside it
		}
		target, rec := p, false
		parts := strings.Split(p, "/")
		for i := 1; i < len(parts); i++ {
			if d := strings.Join(parts[:i], "/"); !newDirs[d] {
				target, rec = d, true
				break
			}
		}
		if seen[target] {
			continue
		}
		seen[target] = true
		ops = append(ops, wire.Op{Op: wire.OpDelete, Path: target, Recursive: rec})
	}
	for _, e := range cur {
		if o, ok := oldBy[e.Path]; ok && o == e {
			continue
		}
		switch e.Kind {
		case wire.KindSymlink:
			ops = append(ops, wire.Op{Op: wire.OpSymlink, Path: e.Path, Target: e.Target})
		case wire.KindFile:
			ops = append(ops, wire.Op{Op: wire.OpPut, Path: e.Path, Hash: e.SHA256, Exec: e.Exec})
		}
	}
	return ops
}

// maxFramePayload leaves headroom under wire.MaxPayload for CBOR framing.
const maxFramePayload = wire.MaxPayload - 1024

func opSize(o wire.Op) int { return len(o.Path) + len(o.Hash) + len(o.Target) + 24 }

// batchOps splits ops so each Apply payload stays under the frame limit.
func batchOps(ops []wire.Op) [][]wire.Op {
	var out [][]wire.Op
	var cur []wire.Op
	size := 0
	for _, o := range ops {
		if len(cur) > 0 && size+opSize(o) > maxFramePayload {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, o)
		size += opSize(o)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func entrySize(e wire.Entry) int { return len(e.Path) + len(e.SHA256) + len(e.Target) + 32 }

// splitManifest splits entries into parts that fit a frame.
func splitManifest(entries []wire.Entry) [][]wire.Entry {
	var out [][]wire.Entry
	var cur []wire.Entry
	size := 0
	for _, e := range entries {
		if len(cur) > 0 && size+entrySize(e) > maxFramePayload {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, e)
		size += entrySize(e)
	}
	return append(out, cur) // the final part may be empty: an empty tree is still sent
}
