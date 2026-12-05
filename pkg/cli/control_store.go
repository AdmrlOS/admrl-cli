package cli

// Customer-held control, the local half: signer keys, the verified key set
// chains this machine holds and the proposal file that carries a document
// from signer to signer. Nothing here talks to the API (control.go does).
//
// Private keys are only ever written by writePrivate, to <keys>/<kid>.key.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

const (
	controlKeysEnv     = "ADMRL_CONTROL_KEYS"
	controlKeysDefault = ".admrl-control" // under the home directory

	proposalSchema     = "admiral.org-control-proposal/v1"
	proposalKeySet     = "key_set"
	proposalDelegation = "delegation"
	proposalApproval   = "approval"
	// maxProposalSize bounds a proposal file: a previous chain element
	// (up to about 430 KiB), a 128 KiB document and a rotation's 128
	// signatures, all in base64, fit; so do an approval's 4,096 items
	// with their paths (about 1 KiB each, indented).
	maxProposalSize = 8 << 20
	// maxSignerFileSize bounds a public signer file.
	maxSignerFileSize = 16 << 10
)

// kidRe is the kid of a signer this CLI creates: admrl-core's kid without
// ':' (it names the key file, and Windows refuses ':' in file names).
var kidRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$`)

// controlKeysDir is --keys, else $ADMRL_CONTROL_KEYS, else ~/.admrl-control.
func controlKeysDir(flag string) (string, error) {
	d := flag
	if d == "" {
		d = os.Getenv(controlKeysEnv)
	}
	if d == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("no home directory: pass --keys DIR or set %s", controlKeysEnv)
		}
		d = filepath.Join(home, controlKeysDefault)
	}
	return filepath.Abs(d)
}

// controlKeys resolves and checks the keys directory. It must not be the
// login's config directory or inside it: the staff CLI shares that one
// (C-D15). create makes it (0700) when missing; without create a missing
// directory is returned as is (no keys, no chains).
func (e *Env) controlKeys(flag string, create bool) (string, error) {
	dir, err := controlKeysDir(flag)
	if err != nil {
		return "", err
	}
	if s, err := e.Store(); err == nil {
		if rel, err := filepath.Rel(filepath.Dir(s.Path), dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("the keys directory %s is inside the login's config directory %s: choose another with --keys or %s", dir, filepath.Dir(s.Path), controlKeysEnv)
		}
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("create the keys directory: %w", err)
		}
	}
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) && !create {
		return dir, nil
	}
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	return dir, privateMode(dir, fi, "700")
}

// privateMode refuses a file or directory the group or others can reach.
func privateMode(path string, fi fs.FileInfo, want string) error {
	// shortcut: Windows has no mode bits; the user profile's ACL protects
	// the default directory. Check the ACL if keys move off the profile.
	if runtime.GOOS == "windows" {
		return nil
	}
	if p := fi.Mode().Perm(); p&0o077 != 0 {
		return fmt.Errorf("refusing %s: other users can reach it (mode %04o). Run 'chmod %s %s' and treat any key in it as possibly copied", path, p, want, path)
	}
	return nil
}

// writePrivate creates path (0600, never replacing a file) with b.
func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the key file path in the keys directory
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists", path)
	}
	if err != nil {
		return err
	}
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// writeNew creates path (0644, never replacing a file): public files.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304 G302 -- a public file the user names
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists: choose another file with --out", path)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// replaceFile writes b to path through a temporary file in the same
// directory, so a reader never sees half a file.
func replaceFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// ---- signer keys ----

func keyPath(dir, kid string) string { return filepath.Join(dir, kid+".key") }

// readSignerKey loads <dir>/<kid>.key: a regular file only its owner can
// reach, in the admrl-core private key format.
func readSignerKey(dir, kid string) (*core.PrivateKey, error) {
	if !kidRe.MatchString(kid) {
		return nil, usageErr("--kid %q: use up to 64 letters, digits and ._@+-", kid)
	}
	p := keyPath(dir, kid)
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("no signer key %q in %s ('admrl control signer list' shows the keys here)", kid, dir)
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing %s: not a regular file", p)
	}
	if err := privateMode(p, fi, "600"); err != nil {
		return nil, err
	}
	f, err := os.Open(p) // #nosec G304 -- checked above: a private regular file in the keys directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, core.MaxPrivateKeySize+1))
	if err != nil {
		return nil, err
	}
	k, err := core.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if k.KID() != kid {
		return nil, fmt.Errorf("%s holds the key of %q, not %q", p, k.KID(), kid)
	}
	return k, nil
}

// signerKIDs lists the kids of the key files in dir, sorted.
func signerKIDs(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, en := range ents {
		if kid, ok := strings.CutSuffix(en.Name(), ".key"); ok && kidRe.MatchString(kid) {
			out = append(out, kid)
		}
	}
	return out, nil
}

// signerJSON is the public signer file: the signer exactly as a key set or
// delegation lists it ({"kid", "keys": [Ed25519, ML-DSA-87]}).
func signerJSON(s core.Signer) []byte {
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// readSignerFile reads a public signer file strictly and checks it as
// admrl-core checks a key set's signer.
func readSignerFile(path string) (core.Signer, error) {
	var s core.Signer
	b, err := readCapped(path, maxSignerFileSize)
	if err != nil {
		return s, err
	}
	if err := decodeStrictJSON(b, &s); err != nil {
		return s, fmt.Errorf("%s: not a signer file: %v", path, err)
	}
	if err := checkSigner(s); err != nil {
		return s, fmt.Errorf("%s: %v", path, err)
	}
	return s, nil
}

// checkSigner runs admrl-core's signer checks (one Ed25519 and one
// ML-DSA-87 key of the right sizes, a valid kid) through a one-signer set.
func checkSigner(s core.Signer) error {
	_, err := core.EncodeKeySet(&core.KeySet{Schema: core.KeySetSchema, Org: "check", Version: 1, Threshold: 1,
		Signers: []core.Signer{s}, Enforce: core.ModeObserve, NotBefore: time.Unix(1, 0).UTC()})
	return err
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a file the user names, or one in the keys directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return b, err
}

// decodeStrictJSON decodes exactly one JSON value with no unknown fields.
func decodeStrictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// keyFP is the fingerprint of one public key: hex sha256 of its bytes (as
// the API's key set view).
func keyFP(k sigverify.Key) string {
	h := sha256.Sum256(k.Key)
	return hex.EncodeToString(h[:])
}

// signerLine is a signer with the start of each key fingerprint.
func signerLine(s core.Signer) string {
	parts := []string{s.KID}
	for _, k := range s.Keys {
		parts = append(parts, k.Alg+" "+keyFP(k)[:16])
	}
	return strings.Join(parts, "  ")
}

func sameSigner(a, b core.Signer) bool {
	if a.KID != b.KID || len(a.Keys) != len(b.Keys) {
		return false
	}
	for i := range a.Keys {
		if a.Keys[i].Alg != b.Keys[i].Alg || !bytes.Equal(a.Keys[i].Key, b.Keys[i].Key) {
			return false
		}
	}
	return true
}

func docFP(doc []byte) string {
	h := sha256.Sum256(doc)
	return hex.EncodeToString(h[:])
}

// ---- control ids ----

var controlNameRe = regexp.MustCompile(`^[a-z0-9-]{1,27}$`)

// controlID is the key set's org field for --name in org: the organisation
// id for "default", else "<org>:<name>" (the backend's rule).
func controlID(org, name string) (string, error) {
	if !uuidRe.MatchString(org) {
		return "", usageErr("organisation %q is not an organisation id: pass --org <id>, set ADMRL_ORG or run 'admrl use-org <id>'", org)
	}
	org = strings.ToLower(org)
	if name == "" || name == "default" {
		return org, nil
	}
	if !controlNameRe.MatchString(name) {
		return "", usageErr("--name %q: use 1 to 27 of a-z, 0-9 and -", name)
	}
	return org + ":" + name, nil
}

// splitControl returns the organisation and the name of a control id.
func splitControl(ctl string) (org, name string) {
	if org, name, ok := strings.Cut(ctl, ":"); ok {
		return org, name
	}
	return ctl, "default"
}

// ---- verified chains ----

// localChain is the verified chain of one control id on this machine,
// <keys>/chains/<org>/<name>/<version>.cbor (each a one-element
// orgcontrol.Chain). It always starts at version 1.
type localChain struct {
	ctl   string
	dir   string
	elems []core.SignedKeySet // elems[i] is version i+1
	set   *core.KeySet        // the newest, verified; nil when empty
}

func chainDir(keys, ctl string) string {
	org, name := splitControl(ctl)
	return filepath.Join(keys, "chains", org, name)
}

// loadChain reads and verifies the local chain of ctl: version 1 on its own
// signatures, every later one on top of the one before (Advance).
func loadChain(keys, ctl string) (*localChain, error) {
	lc := &localChain{ctl: ctl, dir: chainDir(keys, ctl)}
	for v := 1; ; v++ {
		b, err := readCapped(filepath.Join(lc.dir, strconv.Itoa(v)+".cbor"), core.MaxChainSize)
		if errors.Is(err, fs.ErrNotExist) {
			return lc, nil
		}
		if err != nil {
			return nil, err
		}
		if err := lc.verifyNext(b); err != nil {
			return nil, fmt.Errorf("local chain of %s is damaged at version %d (%v): move %s aside and fetch it again", ctl, v, err, lc.dir)
		}
	}
}

// verifyNext checks one-element chain b as the next version and keeps it in
// memory.
func (lc *localChain) verifyNext(b []byte) error {
	c, err := core.ParseChain(b)
	if err != nil {
		return err
	}
	if len(c.Sets) != 1 {
		return errors.New("not one element")
	}
	next, err := core.Advance(lc.set, b)
	if err != nil {
		return err
	}
	if next.Version != uint64(len(lc.elems))+1 || next.Org != lc.ctl {
		return fmt.Errorf("version %d of %s where version %d of %s was due", next.Version, next.Org, len(lc.elems)+1, lc.ctl)
	}
	lc.elems = append(lc.elems, c.Sets[0])
	lc.set = next
	return nil
}

// push verifies el as the next version and stores it.
func (lc *localChain) push(el core.SignedKeySet) error {
	b, err := core.EncodeChain(&core.Chain{Sets: []core.SignedKeySet{el}})
	if err != nil {
		return err
	}
	if err := lc.verifyNext(b); err != nil {
		return err
	}
	if err := os.MkdirAll(lc.dir, 0o700); err != nil {
		return err
	}
	return replaceFile(filepath.Join(lc.dir, strconv.Itoa(len(lc.elems))+".cbor"), b, 0o600)
}

// advance verifies chain (CBOR, as the API serves it) on top of the local
// newest and stores the versions above it. With nothing local the chain
// must start at version 1, verified on its own signatures. All or nothing:
// on an error nothing is stored.
func (lc *localChain) advance(chain []byte) (int, error) {
	c, err := core.ParseChain(chain)
	if err != nil {
		return 0, err
	}
	cur := lc.set
	if cur == nil {
		first, err := core.ParseKeySet(c.Sets[0].Doc)
		if err != nil {
			return 0, err
		}
		if first.Version != 1 {
			return 0, fmt.Errorf("a first copy must start at version 1, got %d", first.Version)
		}
		if cur, err = core.VerifyFirst(c.Sets[0].Doc, c.Sets[0].Signatures); err != nil {
			return 0, err
		}
	} else {
		// Advance skips versions below the pin unchecked: compare them here.
		for _, el := range c.Sets {
			ks, err := core.ParseKeySet(el.Doc)
			if err != nil {
				return 0, err
			}
			if ks.Version < cur.Version && !bytes.Equal(lc.elems[ks.Version-1].Doc, el.Doc) {
				return 0, fmt.Errorf("%w: another document for version %d", core.ErrVersion, ks.Version)
			}
		}
	}
	if _, err := core.Advance(cur, chain); err != nil {
		return 0, err
	}
	added := 0
	for _, el := range c.Sets {
		ks, _ := core.ParseKeySet(el.Doc)
		if ks.Version > uint64(len(lc.elems)) {
			if err := lc.push(el); err != nil {
				return added, err
			}
			added++
		}
	}
	return added, nil
}

// fingerprint is the document fingerprint of version v ("" when not held).
func (lc *localChain) fingerprint(v uint64) string {
	if v < 1 || v > uint64(len(lc.elems)) {
		return ""
	}
	return docFP(lc.elems[v-1].Doc)
}

// one is version v as a one-element chain.
func (lc *localChain) one(v uint64) []byte {
	b, _ := core.EncodeChain(&core.Chain{Sets: []core.SignedKeySet{lc.elems[v-1]}})
	return b
}

// export is the newest versions (at most core.MaxChain, as many as fit in
// core.MaxChainSize) as the chain a device takes.
func (lc *localChain) export() ([]byte, error) {
	for from := max(0, len(lc.elems)-core.MaxChain); from < len(lc.elems); from++ {
		b, err := core.EncodeChain(&core.Chain{Sets: lc.elems[from:]})
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, core.ErrMalformed) {
			return nil, err
		}
	}
	return nil, errors.New("the newest version alone does not fit in a chain file")
}

// ---- proposals ----

// proposal is the file signers pass on: a key set version or a delegation,
// the signatures so far and the key set element needed to check them.
// Strict JSON; []byte fields are standard base64.
type proposal struct {
	Schema string `json:"schema"`
	Kind   string `json:"kind"`
	// Document is the exact document bytes (key set or delegation JSON).
	Document []byte `json:"document"`
	// Previous is a one-element orgcontrol.Chain (CBOR): for a key set
	// version n+1 version n, for a delegation or an approval the key set at
	// its set_version. Absent for key set version 1.
	Previous   []byte          `json:"previous,omitempty"`
	Signatures []sigverify.Sig `json:"signatures"`
	// Items are an approval's leaves in tree order (kind approval only).
	Items []approvalItem `json:"items,omitempty"`
}

// approvalItem is one leaf of an approval proposal: the pending item, the
// leaf inputs and its inclusion proof (tree size is len(items)). The next
// signer fetches the item's bytes and recomputes all of it.
type approvalItem struct {
	ID           string   `json:"id"`
	DeviceID     string   `json:"device_id"`
	FleetID      string   `json:"fleet_id"`
	SubjectClass string   `json:"subject_class"`
	ContentHash  string   `json:"content_hash"`
	Leaf         string   `json:"leaf"`
	LeafIndex    uint64   `json:"leaf_index"`
	Path         [][]byte `json:"path"`
}

// controlProposal is a parsed proposal. Nothing in it is verified.
type controlProposal struct {
	p       proposal
	ks      *core.KeySet     // key set proposals
	deleg   *core.Delegation // delegation proposals
	st      *core.Statement  // approval proposals
	prev    *core.SignedKeySet
	prevSet *core.KeySet
}

func (cp *controlProposal) org() string {
	switch {
	case cp.ks != nil:
		return cp.ks.Org
	case cp.st != nil:
		return cp.st.Org
	}
	return cp.deleg.Org
}

// signedBytes is what signers sign.
func (cp *controlProposal) signedBytes() []byte {
	switch {
	case cp.ks != nil:
		return core.KeySetSignedBytes(cp.p.Document)
	case cp.st != nil:
		return core.ApprovalSignedBytes(cp.p.Document)
	}
	return core.DelegationSignedBytes(cp.p.Document)
}

func (cp *controlProposal) maxSigs() int {
	if cp.ks != nil {
		return 2 * core.MaxSigs
	}
	return core.MaxSigs
}

// parseProposal decodes a proposal strictly: size cap, no unknown fields,
// documents and the previous element as admrl-core parses them, signature
// shapes. It verifies no signature.
func parseProposal(b []byte) (*controlProposal, error) {
	if len(b) == 0 || len(b) > maxProposalSize {
		return nil, fmt.Errorf("proposal size %d (at most %d)", len(b), maxProposalSize)
	}
	cp := &controlProposal{}
	p := &cp.p
	if err := decodeStrictJSON(b, p); err != nil {
		return nil, fmt.Errorf("not a proposal file: %v", err)
	}
	if p.Schema != proposalSchema {
		return nil, fmt.Errorf("schema %q, want %q", p.Schema, proposalSchema)
	}
	var err error
	switch p.Kind {
	case proposalKeySet:
		if cp.ks, err = core.ParseKeySet(p.Document); err != nil {
			return nil, err
		}
	case proposalDelegation:
		if cp.deleg, err = core.ParseDelegation(p.Document); err != nil {
			return nil, err
		}
	case proposalApproval:
		if cp.st, err = core.ParseStatement(p.Document); err != nil {
			return nil, err
		}
		if err := checkApprovalItems(cp.st, p.Items); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("kind %q, want %s, %s or %s", p.Kind, proposalKeySet, proposalDelegation, proposalApproval)
	}
	if cp.st == nil && p.Items != nil {
		return nil, fmt.Errorf("items belong to an approval proposal only")
	}
	if len(p.Signatures) > cp.maxSigs() {
		return nil, fmt.Errorf("%d signatures (at most %d)", len(p.Signatures), cp.maxSigs())
	}
	for _, s := range p.Signatures {
		a, ok := sigverify.Lookup(s.Alg)
		if !ok || (s.Alg != sigverify.AlgEd25519 && s.Alg != sigverify.AlgMLDSA87) || len(s.Sig) != a.SigSize || s.KeyID == "" || len(s.KeyID) > core.MaxID {
			return nil, fmt.Errorf("a signature of %q with algorithm %q is malformed", s.KeyID, s.Alg)
		}
	}
	// The element the signatures are checked against.
	var want uint64
	switch {
	case cp.ks != nil && cp.ks.Version == 1:
		if p.Previous != nil {
			return nil, errors.New("version 1 has no previous version")
		}
		return cp, nil
	case cp.ks != nil:
		want = cp.ks.Version - 1
	case cp.st != nil:
		want = cp.st.SetVersion
	default:
		want = cp.deleg.SetVersion
	}
	if p.Previous == nil {
		return nil, errors.New("the previous key set version is missing")
	}
	c, err := core.ParseChain(p.Previous)
	if err != nil {
		return nil, fmt.Errorf("previous: %w", err)
	}
	if len(c.Sets) != 1 {
		return nil, errors.New("previous must be one key set version")
	}
	if cp.prevSet, err = core.ParseKeySet(c.Sets[0].Doc); err != nil {
		return nil, err
	}
	if cp.prevSet.Version != want || cp.prevSet.Org != cp.org() {
		return nil, fmt.Errorf("previous is version %d of %s, want version %d of %s", cp.prevSet.Version, cp.prevSet.Org, want, cp.org())
	}
	cp.prev = &c.Sets[0]
	return cp, nil
}

func readProposal(path string) (*controlProposal, error) {
	b, err := readCapped(path, maxProposalSize)
	if err != nil {
		return nil, err
	}
	cp, err := parseProposal(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cp, nil
}

func (cp *controlProposal) encode() []byte {
	if cp.p.Signatures == nil {
		cp.p.Signatures = []sigverify.Sig{}
	}
	b, _ := json.MarshalIndent(&cp.p, "", "  ")
	return append(b, '\n')
}

// signedKIDs lists the signers whose Ed25519 and ML-DSA-87 signatures over
// msg are both in sigs and valid (admrl-core's rule, for display; the
// verdict is always admrl-core's).
func signedKIDs(signers []core.Signer, msg []byte, sigs []sigverify.Sig) []string {
	var out []string
	for _, s := range signers {
		if sigOK(s, sigverify.AlgEd25519, msg, sigs) && sigOK(s, sigverify.AlgMLDSA87, msg, sigs) {
			out = append(out, s.KID)
		}
	}
	return out
}

func sigOK(s core.Signer, alg string, msg []byte, sigs []sigverify.Sig) bool {
	a, ok := sigverify.Lookup(alg)
	var pub []byte
	for _, k := range s.Keys {
		if k.Alg == alg {
			pub = k.Key
		}
	}
	if !ok || pub == nil {
		return false
	}
	for _, g := range sigs {
		if g.KeyID == s.KID && g.Alg == alg && a.Verify(pub, msg, g.Sig) {
			return true
		}
	}
	return false
}

// sigState says who signed against which threshold, and whether the
// proposal has enough signatures to submit.
func (cp *controlProposal) sigState() (string, bool) {
	msg := cp.signedBytes()
	part := func(label string, s *core.KeySet) (string, bool) {
		kids := signedKIDs(s.Signers, msg, cp.p.Signatures)
		who := "nobody"
		if len(kids) > 0 {
			who = strings.Join(kids, ", ")
		}
		return fmt.Sprintf("%s: %d of %d needed (%s)", label, len(kids), s.Threshold, who), len(kids) >= s.Threshold
	}
	switch {
	case cp.ks != nil && cp.prevSet == nil:
		return part("version 1", cp.ks)
	case cp.ks != nil:
		a, okA := part(fmt.Sprintf("current set (version %d)", cp.prevSet.Version), cp.prevSet)
		b, okB := part(fmt.Sprintf("new set (version %d)", cp.ks.Version), cp.ks)
		return a + "; " + b, okA && okB
	}
	return part(fmt.Sprintf("key set version %d", cp.prevSet.Version), cp.prevSet)
}

// sign adds k's signature pair. It reports false when k's pair is already
// there and valid. k must be a signer of a set the proposal counts.
func (cp *controlProposal) sign(k *core.PrivateKey) (bool, error) {
	me := k.Signer()
	var sets []*core.KeySet
	for _, s := range []*core.KeySet{cp.ks, cp.prevSet} {
		if s != nil {
			sets = append(sets, s)
		}
	}
	member := false
	for _, s := range sets {
		for _, sg := range s.Signers {
			member = member || sameSigner(sg, me)
		}
	}
	if !member {
		return false, fmt.Errorf("signer %q (with these keys) is not a signer of the key set this proposal is checked against", me.KID)
	}
	msg := cp.signedBytes()
	if sigOK(me, sigverify.AlgEd25519, msg, cp.p.Signatures) && sigOK(me, sigverify.AlgMLDSA87, msg, cp.p.Signatures) {
		return false, nil
	}
	var sigs []sigverify.Sig
	var err error
	switch {
	case cp.ks != nil:
		sigs, err = core.SignKeySet(cp.p.Document, k)
	case cp.st != nil:
		sigs, err = core.SignApproval(cp.p.Document, k)
	default:
		sigs, err = core.SignDelegation(cp.p.Document, k)
	}
	if err != nil {
		return false, err
	}
	kept := []sigverify.Sig{}
	for _, s := range cp.p.Signatures {
		if s.KeyID != me.KID {
			kept = append(kept, s)
		}
	}
	if len(kept)+len(sigs) > cp.maxSigs() {
		return false, fmt.Errorf("the proposal already holds %d signatures", len(kept))
	}
	cp.p.Signatures = append(kept, sigs...)
	return true, nil
}

// ---- delegations as the API stores them ----

var cborDet = func() cbor.EncMode {
	m, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

var signedDelegationDec = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField, MaxArrayElements: core.MaxSigs, MaxMapPairs: 16, MaxNestedLevels: 4,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// parseSignedDelegation decodes the API's stored delegation bytes strictly
// (core deterministic CBOR of orgcontrol.SignedDelegation).
func parseSignedDelegation(b []byte) (*core.SignedDelegation, error) {
	if len(b) == 0 || len(b) > core.MaxDelegationSize+core.MaxSigs*5<<10 {
		return nil, fmt.Errorf("signed delegation size %d", len(b))
	}
	var sd core.SignedDelegation
	if err := signedDelegationDec.Unmarshal(b, &sd); err != nil {
		return nil, err
	}
	if again, err := cborDet.Marshal(&sd); err != nil || !bytes.Equal(again, b) {
		return nil, errors.New("not core deterministic CBOR")
	}
	return &sd, nil
}

func sortedUnique(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	n := 0
	for i, s := range out {
		if i == 0 || s != out[n-1] {
			out[n] = s
			n++
		}
	}
	return out[:n]
}
