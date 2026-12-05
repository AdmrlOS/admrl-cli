package cli

// admrl approve, class release (specs/customer-held-control.md C-D24): the
// item's bytes are a signed release statement (admiral.system-manifest/v1).
// The CLI verifies Admiral's signatures and the release log proof the way
// the agent does, against release keys compiled into this admrl for the
// environment of the API (never keys the API serves), and refuses a
// statement that does not verify, whatever the flags. Signing a release
// raises this machine's sequence floor for its component and fleet; a
// release below the floor is never signed here again.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/build"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
)

// releaseTrustFor is the release trust of the devices behind an API (tests
// replace it: their API is not a known host).
var releaseTrustFor = build.AgentReleaseTrust

// releaseInfo is what the policy and the floor read of a verified release.
type releaseInfo struct {
	component, target, version string
	sequence                   uint64
}

// releaseExtra is the part of the statement the outline shows beyond
// updates.ReleaseManifestView. Unknown fields are ignored here; --full
// prints the whole statement.
type releaseExtra struct {
	Media map[string]struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"media"`
	BoardFile *struct {
		Path        string `json:"path"`
		BaseRelease string `json:"base_release"`
	} `json:"board_file"`
}

// releaseSubject returns the device of a release item's subject: the
// update push (cmd.<device>.updates) or the update check reply
// (backend.<device>.updates.check).
func releaseSubject(s string) (string, bool) {
	if rest, ok := strings.CutPrefix(s, "cmd."); ok {
		dev, sub, _ := strings.Cut(rest, ".")
		return dev, sub == "updates" && dev != ""
	}
	if rest, ok := strings.CutPrefix(s, "backend."); ok {
		dev, sub, _ := strings.Cut(rest, ".")
		return dev, sub == "updates.check" && dev != ""
	}
	return "", false
}

// checkRelease verifies a release item's statement (ci.content is already
// sha256 of the bytes). A statement that does not verify is a refusal; a
// statement that verifies but is not what the API says is a mismatch.
func checkRelease(ci *checkedItem, apiBase string) {
	v := ci.v
	if v.Release == nil {
		ci.refusal = "the API serves no signatures with this release statement, so it cannot be verified here"
		return
	}
	if !bytes.Equal(v.Release.Manifest, v.Bytes) {
		ci.problems = append(ci.problems, "the signed release the API serves is not the statement in the item's bytes")
		return
	}
	env, trust, err := releaseTrustFor(apiBase)
	if err != nil {
		ci.refusal = "not signed: " + err.Error()
		return
	}
	rc, err := build.VerifyRelease(trust, v.Release)
	if err != nil {
		ci.refusal = fmt.Sprintf("not signed: against the %s release keys compiled into this admrl: %v", env, err)
		return
	}
	m := rc.View
	if m.Component != v.SubjectClass {
		ci.problems = append(ci.problems, fmt.Sprintf("the API says subject class %s, the statement is for component %s", v.SubjectClass, m.Component))
	}
	ci.release = &releaseInfo{component: m.Component, target: m.Target, version: m.Version, sequence: m.Sequence}
	ci.op = "install"
	add := func(f string, a ...any) { ci.lines = append(ci.lines, fmt.Sprintf(f, a...)) }
	seq := "none"
	if m.Sequence > 0 {
		seq = fmt.Sprint(m.Sequence)
	}
	add("release %s version %s, sequence %s, target %s, architecture %s", m.Component, orNone(m.Version), seq, orNone(m.Target), orNone(m.Architecture))
	var x releaseExtra
	_ = json.Unmarshal(v.Bytes, &x) // the statement parsed above; extra fields are display only
	if b := x.BoardFile; b != nil {
		add("board file %s for base release %s", orNone(b.Path), orNone(b.BaseRelease))
	}
	for _, f := range sortedKeys(x.Media) {
		add("  media %s sha256 %s (%d bytes)", f, x.Media[f].SHA256, x.Media[f].Size)
	}
	for _, f := range m.Files {
		add("  file %s sha256 %s", f.Path, f.SHA256)
	}
	var signers []string
	for _, s := range rc.Signers {
		signers = append(signers, s.KeyID+" ("+orDefault(s.Role, "build")+")")
	}
	add("verified: Admiral's signatures against the %s release keys compiled into this admrl: %s", env, strings.Join(signers, ", "))
	if rc.Log != nil {
		add("release log: index %d of %d (log %s), proof verified", rc.Log.LeafIndex, rc.Log.TreeSize, rc.Log.LogID)
	} else {
		add("release log: no proof required (the %s release keys hold no witness)", env)
	}
	var full any
	if json.Unmarshal(v.Bytes, &full) == nil {
		ci.full = full
	}
}

// ---- sequence floor ----

// maxFloorSize bounds the floor file: one short line per signed release,
// fleet and component.
const maxFloorSize = 4 << 20

// floorEntry is one release this machine signed: the floor of (fleet,
// component) is the highest sequence of its entries.
type floorEntry struct {
	Fleet     string    `json:"fleet"`
	Component string    `json:"component"`
	Sequence  uint64    `json:"sequence"`
	At        time.Time `json:"at"`
}

// floorPath is beside the journal: <keys>/journal/<org>/<name>.release-floor.
// Append-only lines, so concurrent signers never lose an entry.
func floorPath(keys, ctl string) string {
	return strings.TrimSuffix(journalPath(keys, ctl), ".jsonl") + ".release-floor"
}

// releaseFloor is the highest sequence this machine signed for component
// in fleet (0 when none).
func releaseFloor(keys, ctl, fleet, component string) (uint64, error) {
	b, err := readCapped(floorPath(keys, ctl), maxFloorSize)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("release floor: %w", err)
	}
	var floor uint64
	for i, l := range bytes.Split(b, []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var en floorEntry
		if err := decodeStrictJSON(l, &en); err != nil {
			return 0, fmt.Errorf("release floor %s is damaged at line %d: it records the newest releases this machine approved; repair it knowingly", floorPath(keys, ctl), i+1)
		}
		if strings.EqualFold(en.Fleet, fleet) && en.Component == component {
			floor = max(floor, en.Sequence)
		}
	}
	return floor, nil
}

// recordReleases appends the release items of cis to the floor file and
// syncs it: called after signing and before the approval leaves.
func recordReleases(keys, ctl string, now time.Time, cis []*checkedItem) error {
	var buf bytes.Buffer
	for _, ci := range cis {
		if ci.release == nil {
			continue
		}
		b, err := json.Marshal(floorEntry{Fleet: strings.ToLower(ci.fleet), Component: ci.release.component, Sequence: ci.release.sequence, At: now.UTC()})
		if err != nil {
			return err
		}
		buf.Write(append(b, '\n'))
	}
	if buf.Len() == 0 {
		return nil
	}
	p := floorPath(keys, ctl)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the floor file in the keys directory
	if err != nil {
		return fmt.Errorf("release floor: %w", err)
	}
	_, err = f.Write(buf.Bytes())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("release floor: %w", err)
	}
	return nil
}

// floorRefusal is why a release item is below this machine's floor, or "".
func (a *approver) floorRefusal(ci *checkedItem) string {
	if ci.release == nil || ci.v.Class != core.ClassRelease {
		return ""
	}
	floor, err := releaseFloor(a.keys, a.ctl, ci.fleet, ci.release.component)
	if err != nil {
		return "cannot approve: " + err.Error()
	}
	if ci.release.sequence < floor {
		return fmt.Sprintf("refused: sequence %d of %s is below %d, the newest this machine approved for %s in fleet %s (no downgrade is signed here)",
			ci.release.sequence, ci.release.component, floor, ci.release.component, ci.fleet)
	}
	return ""
}
