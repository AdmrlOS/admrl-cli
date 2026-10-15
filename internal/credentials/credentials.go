// Package credentials stores the admrl-cli login on disk.
//
// The file holds the day-long CLI token (never a session credential) and is
// written 0600 in the user's config directory, atomically.
package credentials

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Credentials is one signed-in API.
type Credentials struct {
	API       string    `json:"api"`
	Token     string    `json:"token"`
	UserID    string    `json:"user_id"`
	ExpiresAt time.Time `json:"expires_at"`
	// Org is the default organisation for document commands (X-Organization-ID).
	Org string `json:"org,omitempty"`
	// EdgeWire caches exchanged admrl_ew_ tokens (one per API + org).
	EdgeWire []EdgeWireToken `json:"edgewire,omitempty"`
}

// EdgeWireToken is a cached EdgeWire token for one API and organisation.
type EdgeWireToken struct {
	API       string    `json:"api"`
	Org       string    `json:"org"`
	Token     string    `json:"token"`
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

func trimAPI(s string) string { return strings.TrimRight(s, "/") }

// EdgeWireFor returns the cached token for api+org with more than minLeft
// remaining at now, or nil.
func (c *Credentials) EdgeWireFor(api, org string, now time.Time, minLeft time.Duration) *EdgeWireToken {
	for i := range c.EdgeWire {
		t := &c.EdgeWire[i]
		if trimAPI(t.API) == trimAPI(api) && t.Org == org && t.Token != "" && t.ExpiresAt.Sub(now) > minLeft {
			return t
		}
	}
	return nil
}

// SetEdgeWire stores t for its api+org, replacing the previous entry and
// dropping expired ones.
func (c *Credentials) SetEdgeWire(t EdgeWireToken, now time.Time) {
	keep := c.EdgeWire[:0:0]
	for _, o := range c.EdgeWire {
		if o.ExpiresAt.After(now) && !(trimAPI(o.API) == trimAPI(t.API) && o.Org == t.Org) {
			keep = append(keep, o)
		}
	}
	c.EdgeWire = append(keep, t)
}

// DropEdgeWire forgets the cached token for api+org.
func (c *Credentials) DropEdgeWire(api, org string) {
	keep := c.EdgeWire[:0:0]
	for _, o := range c.EdgeWire {
		if !(trimAPI(o.API) == trimAPI(api) && o.Org == org) {
			keep = append(keep, o)
		}
	}
	c.EdgeWire = keep
}

// Valid reports whether the token is still usable at now (with a minute of
// margin so a request does not start with a token about to expire).
func (c *Credentials) Valid(now time.Time) bool {
	return c != nil && c.Token != "" && now.Add(time.Minute).Before(c.ExpiresAt)
}

// ErrNotSignedIn means there is no usable login.
var ErrNotSignedIn = errors.New("not signed in: run `admrl login`")

// Store reads and writes the credentials file.
type Store struct{ Path string }

// DefaultStore is $ADMRL_CONFIG_DIR/credentials.json, else
// <user config dir>/admrl/credentials.json.
func DefaultStore() (*Store, error) {
	dir := os.Getenv("ADMRL_CONFIG_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, fmt.Errorf("locate config dir: %w", err)
		}
		dir = filepath.Join(base, "admrl")
	}
	return &Store{Path: filepath.Join(dir, "credentials.json")}, nil
}

// lock serialises read-modify-write cycles across processes (several
// ssh-proxy children renew and cache tokens at once). It uses its own
// sidecar file, distinct from Lock's sign-in lock (which is held across
// Load/Save calls and would otherwise deadlock), and not the credentials
// file itself because Save replaces that by rename.
func (s *Store) lock() (func(), error) {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return lockFile(s.Path + ".data.lock")
}

// Update runs f on the freshly loaded credentials while holding the file
// lock, and saves them if f returns nil. Use it for every modify-and-save so
// concurrent processes do not overwrite each other's changes.
func (s *Store) Update(f func(*Credentials) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	if err := f(c); err != nil {
		return err
	}
	return s.save(c)
}

// Load returns the stored login, or ErrNotSignedIn.
func (s *Store) Load() (*Credentials, error) {
	// A read does not need the lock to be safe (Save renames atomically), so
	// an unwritable config dir must not stop it.
	if unlock, err := s.lock(); err == nil {
		defer unlock()
	}
	return s.load()
}

func (s *Store) load() (*Credentials, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotSignedIn
	}
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(s.Path); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users: chmod 600 it or run `admrl login` again", s.Path)
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("read %s: %w", s.Path, err)
	}
	if c.Token == "" {
		return nil, ErrNotSignedIn
	}
	return &c, nil
}

// Save writes the login atomically with mode 0600.
func (s *Store) Save(c *Credentials) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return s.save(c)
}

func (s *Store) save(c *Credentials) error {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".credentials-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}

// Clear removes the stored login.
func (s *Store) Clear() error {
	err := os.Remove(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
