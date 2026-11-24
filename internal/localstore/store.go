// Package localstore is the CLI side of local mode keys (standalone-build
// Addendum C/D): one holder key per machine, one root key per build, the
// device pins (trust on first use) and the per-root files, all under
// <config dir>/local with mode 0600 files in 0700 directories.
package localstore

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/qdynamicsco/admrl-core/api/localmode"
)

// ErrNoRoot: no root of that kid is known on this machine.
var ErrNoRoot = errors.New("no such build root on this machine")

// backdate is the platform's credential nbf backdating (MintCredential):
// a credential minted at t has nbf t-60.
const backdate = 60 * time.Second

// Store is <config dir>/local.
type Store struct{ Dir string }

func (s *Store) rootDir(kid string) string { return filepath.Join(s.Dir, "roots", kid) }

// Holder is this machine's holder key, created on first use.
func (s *Store) Holder() (*identity.Keypair, error) { return identity.LoadOrCreate(s.Dir, "id") }

// PubString renders a public key as "<ed25519>.<mldsa65>" (base64), the
// form `admrl local id` prints and `admrl local grant` takes.
func PubString(p identity.PublicKey) string {
	ed, ml := p.B64()
	return ed + "." + ml
}

// ParsePub is the inverse of PubString.
func ParsePub(s string) (identity.PublicKey, error) {
	ed, ml, ok := strings.Cut(strings.TrimSpace(s), ".")
	if !ok {
		return identity.PublicKey{}, errors.New("not a public key (expected the line printed by 'admrl local id')")
	}
	return identity.ParseB64(ed, ml)
}

// NewRoot creates a build root (key, public root file with a fresh
// disc_build) and returns its public root.
func (s *Store) NewRoot() (localmode.Root, error) {
	kp, err := identity.Generate()
	if err != nil {
		return localmode.Root{}, err
	}
	disc := make([]byte, 16)
	if _, err := rand.Read(disc); err != nil {
		return localmode.Root{}, err
	}
	p := kp.Public()
	r := localmode.Root{Version: localmode.RootVersion, KID: localmode.KIDOf(p.Ed25519, p.MLDSA65), Ed25519: p.Ed25519, MLDSA65: p.MLDSA65, DiscBuild: disc}
	if err := kp.Save(s.rootDir(r.KID), "root.key"); err != nil {
		return localmode.Root{}, err
	}
	return r, writeJSON(filepath.Join(s.rootDir(r.KID), "root.json"), r)
}

// Root loads the public root of kid and, when this machine built it, its
// key (nil for a root known only from a grant).
func (s *Store) Root(kid string) (localmode.Root, *identity.Keypair, error) {
	var r localmode.Root
	if err := readJSON(filepath.Join(s.rootDir(kid), "root.json"), &r); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, nil, ErrNoRoot
		}
		return r, nil, err
	}
	if err := r.Validate(); err != nil || r.KID != kid {
		return r, nil, fmt.Errorf("root %s: damaged root.json in %s", kid, s.rootDir(kid))
	}
	k, err := identity.Load(s.rootDir(kid), "root.key")
	if errors.Is(err, os.ErrNotExist) {
		return r, nil, nil
	}
	return r, k, err
}

// Roots lists the kids known on this machine.
func (s *Store) Roots() []string {
	ents, _ := os.ReadDir(filepath.Join(s.Dir, "roots"))
	var out []string
	for _, e := range ents {
		if localmode.ValidKID(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// Credential is the credential this machine presents for kid: minted now
// with the root key when it is here, else the stored grant (an error that
// says what to do when it has expired).
func (s *Store) Credential(kid string, holder *identity.Keypair, now time.Time) (local.Signed, error) {
	_, key, err := s.Root(kid)
	if err != nil {
		return local.Signed{}, err
	}
	if key != nil {
		o, _, err := local.MintCredential(key, local.CredentialParams{HolderPub: holder.Public(), Now: now})
		return o, err
	}
	var o local.Signed
	if err := readJSON(filepath.Join(s.rootDir(kid), "cred.json"), &o); err != nil {
		return o, fmt.Errorf("no credential for build %s on this machine: ask its owner for a grant ('admrl local grant' there, 'admrl local trust --grant FILE' here)", kid)
	}
	c, err := local.DecodeCredential(o.Body)
	if err != nil || !c.HolderPub.Equal(holder.Public()) {
		return o, fmt.Errorf("the stored credential for build %s is not for this machine's key: ask for a new grant", kid)
	}
	if now.Unix() >= c.EXP {
		return o, fmt.Errorf("the credential for build %s expired: ask its owner for a new grant ('admrl local grant')", kid)
	}
	return o, nil
}

// Grant is what `admrl local grant` prints: the public root (with the
// discovery secret) and a credential for another machine's holder key.
type Grant struct {
	Root       localmode.Root `json:"root"`
	Credential local.Signed   `json:"credential"`
}

// Grant signs a credential for holder (ttl 0: 30 days) with the root key of kid.
func (s *Store) Grant(kid string, holder identity.PublicKey, ttl time.Duration, devs []string) (*Grant, error) {
	r, key, err := s.Root(kid)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("the key of build %s is not on this machine: only its builder can grant access", kid)
	}
	o, _, err := local.MintCredential(key, local.CredentialParams{HolderPub: holder, TTL: ttl, Devs: devs})
	if err != nil {
		return nil, err
	}
	return &Grant{Root: r, Credential: o}, nil
}

// Import stores a grant for this machine's holder key.
func (s *Store) Import(g *Grant, holder identity.PublicKey, now time.Time) error {
	if err := g.Root.Validate(); err != nil {
		return err
	}
	rootPub := local.Root(g.Root).Pub()
	c, err := local.VerifyCredential(rootPub, g.Credential, now)
	if err != nil {
		return fmt.Errorf("the grant is not valid: %w", err)
	}
	if !c.HolderPub.Equal(holder) {
		return errors.New("the grant is for another machine's key: send the owner the line printed by 'admrl local id' here")
	}
	d := s.rootDir(g.Root.KID)
	if _, err := os.Stat(filepath.Join(d, "root.json")); err != nil {
		if err := writeJSON(filepath.Join(d, "root.json"), g.Root); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(d, "cred.json"), g.Credential)
}

// MinNBF is the revoke-all floor that revokes every credential minted
// before now (a credential minted at t has nbf t-60) and none after.
func MinNBF(now time.Time) int64 { return now.Add(-backdate).Unix() }

// ---- device pins ----

// Device is one pinned device.
type Device struct {
	Name    string             `json:"name"`
	ID      string             `json:"device_id"`
	Pub     identity.PublicKey `json:"pub"`
	RootKID string             `json:"root_kid"`
	Addrs   []string           `json:"addrs,omitempty"`
	Claimed bool               `json:"claimed,omitempty"`
}

// Devices is devices.json.
type Devices []Device

func (s *Store) devicesPath() string { return filepath.Join(s.Dir, "devices.json") }

// Devices reads the pins (none when the file does not exist).
func (s *Store) Devices() (Devices, error) {
	var d Devices
	err := readJSON(s.devicesPath(), &d)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return d, err
}

// Save writes the pins.
func (s *Store) Save(d Devices) error { return writeJSON(s.devicesPath(), d) }

// Find returns the device named arg: by name, id, <id>.admrl or address.
func (d Devices) Find(arg string) *Device {
	arg = strings.TrimSuffix(strings.ToLower(arg), ".admrl")
	for i := range d {
		if strings.ToLower(d[i].Name) == arg || d[i].ID == arg || slices.Contains(d[i].Addrs, arg) {
			return &d[i]
		}
	}
	return nil
}

// FindKey is the saved device with this identity key (the pin), or nil.
func (d Devices) FindKey(pub identity.PublicKey) *Device {
	for i := range d {
		if d[i].Pub.Equal(pub) {
			return &d[i]
		}
	}
	return nil
}

// Rebind gives the device pinned to pub the id dev (a never-online device's
// local id becomes its backend id after the first online boot; Addendum
// D5.3) and reports whether it changed.
func (d Devices) Rebind(pub identity.PublicKey, dev string) (Devices, bool) {
	x := d.FindKey(pub)
	if x == nil || x.ID == dev {
		return d, false
	}
	x.ID = dev
	return d, true
}

// Put adds or replaces (by id) a device.
func (d Devices) Put(x Device) Devices {
	for i := range d {
		if d[i].ID == x.ID {
			d[i] = x
			return d
		}
	}
	return append(d, x)
}

// Remove drops the device named arg and reports whether there was one.
func (d Devices) Remove(arg string) (Devices, bool) {
	x := d.Find(arg)
	if x == nil {
		return d, false
	}
	return slices.DeleteFunc(slices.Clone(d), func(y Device) bool { return y.ID == x.ID }), true
}

// UniqueName is name, or name-2, name-3 ... when another device has it.
func (d Devices) UniqueName(name, id string) string {
	try := name
	for n := 2; ; n++ {
		if x := d.Find(try); x == nil || x.ID == id {
			return try
		}
		try = fmt.Sprintf("%s-%d", name, n)
	}
}

// ---- boards.json ----

// BoardRec is what the CLI remembers of one build board.
type BoardRec struct {
	BoardID   string `json:"board_id"`
	SourceSHA string `json:"source_sha,omitempty"` // of the last uploaded normal revision
	Revision  uint32 `json:"revision,omitempty"`
}

// Boards reads boards.json of kid (key: "<base>/<name>").
func (s *Store) Boards(kid string) map[string]BoardRec {
	m := map[string]BoardRec{}
	_ = readJSON(filepath.Join(s.rootDir(kid), "boards.json"), &m)
	return m
}

// SaveBoards writes boards.json of kid.
func (s *Store) SaveBoards(kid string, m map[string]BoardRec) error {
	return writeJSON(filepath.Join(s.rootDir(kid), "boards.json"), m)
}

// ---- files ----

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- our config directory
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON writes v atomically with mode 0600 in a 0700 directory.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
