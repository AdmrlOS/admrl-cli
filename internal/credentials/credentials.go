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

// Load returns the stored login, or ErrNotSignedIn.
func (s *Store) Load() (*Credentials, error) {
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
