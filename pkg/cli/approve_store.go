package cli

// admrl approve, the local half: the items of an approval proposal and the
// journal of 'approve watch'.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/qdynamicsco/admrl-core/sigverify/translog"
)

// checkApprovalItems checks an approval proposal's items against its
// statement: one item per leaf in tree order, each leaf recomputed from
// its inputs, each proof leading to the statement's root. It checks no
// item against its bytes (the signer does that after fetching them).
func checkApprovalItems(st *core.Statement, items []approvalItem) error {
	n := len(items)
	if n == 0 || n > core.MaxTreeLeaves {
		return fmt.Errorf("%d items (1 to %d)", n, core.MaxTreeLeaves)
	}
	seen := make(map[string]bool, n)
	for i, it := range items {
		bad := func(f string, a ...any) error { return fmt.Errorf("item %d (%s): %s", i, it.ID, fmt.Sprintf(f, a...)) }
		if !uuidRe.MatchString(it.ID) || seen[strings.ToLower(it.ID)] {
			return bad("not an item id, or listed twice")
		}
		seen[strings.ToLower(it.ID)] = true
		if it.LeafIndex != uint64(i) { // #nosec G115 -- i < MaxTreeLeaves
			return bad("leaf index %d where %d is due", it.LeafIndex, i)
		}
		if it.FleetID != "" && !uuidRe.MatchString(it.FleetID) {
			return bad("fleet id %q", it.FleetID)
		}
		content, err := hex32(it.ContentHash)
		if err != nil {
			return bad("content hash: %v", err)
		}
		leaf, err := core.Leaf(st.Class, it.DeviceID, it.SubjectClass, content)
		if err != nil {
			return bad("no leaf for device %q and subject class %q", it.DeviceID, it.SubjectClass)
		}
		if hex.EncodeToString(leaf[:]) != it.Leaf {
			return bad("the leaf is not the leaf of its inputs")
		}
		if len(it.Path) > core.MaxPath {
			return bad("path of %d hashes", len(it.Path))
		}
		for _, p := range it.Path {
			if len(p) != sha256.Size {
				return bad("a path hash is not 32 bytes")
			}
		}
		if !bytes.Equal(translog.InclusionRoot(leaf[:], it.LeafIndex, uint64(n), it.Path), st.Root) { // #nosec G115 -- n <= MaxTreeLeaves
			return bad("the proof does not lead to the statement's root")
		}
	}
	return nil
}

// hex32 decodes 64 lowercase hex characters.
func hex32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 || strings.ToLower(s) != s {
		return out, errors.New("not 64 lowercase hex characters")
	}
	_, err := hex.Decode(out[:], []byte(s))
	return out, err
}

// ---- journal ----

// maxJournalSize bounds the journal of one key set: live entries only are
// kept (expired ones are dropped at start).
const maxJournalSize = 64 << 20

// journalEntry is one statement 'approve watch' signed, written (and
// synced) before it is uploaded: what is needed to upload it again.
type journalEntry struct {
	V            int             `json:"v"`
	At           time.Time       `json:"at"`
	Class        string          `json:"class"`
	Statement    []byte          `json:"statement"`
	Signatures   []sigverify.Sig `json:"signatures"`
	DelegationID string          `json:"delegation_id,omitempty"`
	TreeSize     uint64          `json:"tree_size"`
	Expires      time.Time       `json:"expires"`
	Items        []journalItem   `json:"items"`
}

// journalItem is one signed leaf: its inputs (to verify the header again
// before an upload) and its proof.
type journalItem struct {
	ID           string   `json:"id"`
	DeviceID     string   `json:"device_id"`
	FleetID      string   `json:"fleet_id"`
	SubjectClass string   `json:"subject_class"`
	ContentHash  string   `json:"content_hash"`
	LeafIndex    uint64   `json:"leaf_index"`
	Path         [][]byte `json:"path"`
}

// journal is <keys>/journal/<org>/<name>.jsonl (0600): one JSON line per
// signed statement, with the lock <name>.lock beside it.
type journal struct {
	path   string
	f      *os.File
	unlock func()
	byItem map[string]*journalEntry // the newest live entry that signed each item
}

func journalPath(keys, ctl string) string {
	org, name := splitControl(ctl)
	return filepath.Join(keys, "journal", org, name+".jsonl")
}

// openJournal locks, reads and compacts the journal of ctl. A torn last
// line (a crash while writing it) is dropped: it was never uploaded, as
// the upload follows the synced write. Any other damage is an error.
func openJournal(keys, ctl string, now time.Time) (*journal, error) {
	j := &journal{path: journalPath(keys, ctl), byItem: map[string]*journalEntry{}}
	dir := filepath.Dir(j.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := lockJournal(strings.TrimSuffix(j.path, ".jsonl") + ".lock")
	if err != nil {
		return nil, err
	}
	j.unlock = unlock
	fail := func(err error) (*journal, error) { unlock(); return nil, err }
	b, err := readCapped(j.path, maxJournalSize)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(fmt.Errorf("journal: %w", err))
	}
	var live [][]byte
	dropped := false
	lines := bytes.Split(b, []byte("\n"))
	for i, l := range lines {
		if len(l) == 0 {
			continue
		}
		var en journalEntry
		if err := decodeStrictJSON(l, &en); err != nil || en.V != 1 {
			if i == len(lines)-1 { // torn last line: never uploaded
				dropped = true
				continue
			}
			return fail(fmt.Errorf("journal %s is damaged at line %d: it records what this machine signed; repair or move it aside knowingly", j.path, i+1))
		}
		if !now.Before(en.Expires) {
			dropped = true
			continue
		}
		live = append(live, l)
		j.index(&en)
	}
	if dropped {
		out := bytes.Join(live, []byte("\n"))
		if len(out) > 0 {
			out = append(out, '\n')
		}
		if err := replaceFile(j.path, out, 0o600); err != nil {
			return fail(err)
		}
	}
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the journal in the keys directory
	if err != nil {
		return fail(err)
	}
	if fi, err := f.Stat(); err != nil || privateMode(j.path, fi, "600") != nil {
		_ = f.Close()
		if err == nil {
			err = privateMode(j.path, fi, "600")
		}
		return fail(err)
	}
	j.f = f
	return j, nil
}

func (j *journal) index(en *journalEntry) {
	for _, it := range en.Items {
		if old := j.byItem[it.ID]; old == nil || en.Expires.After(old.Expires) {
			j.byItem[it.ID] = en
		}
	}
}

// add writes en and syncs it before it is uploaded.
func (j *journal) add(en *journalEntry) error {
	b, err := json.Marshal(en)
	if err != nil {
		return err
	}
	if _, err := j.f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	if err := j.f.Sync(); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	j.index(en)
	return nil
}

// live returns the entry that signed item id and is still valid at now.
func (j *journal) live(id string, now time.Time) *journalEntry {
	if en := j.byItem[id]; en != nil && now.Before(en.Expires) {
		return en
	}
	return nil
}

func (j *journal) close() {
	if j.f != nil {
		_ = j.f.Close()
	}
	j.unlock()
}
