package ewtrust

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"os"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
)

// trustEnv names a file that replaces the embedded issuer keys (development
// against a non-production backend). It is deliberately a file, not a flag:
// a ProxyCommand line written into ~/.ssh/config should not be able to swap
// the keys the CLI trusts.
const trustEnv = "ADMRL_EDGEWIRE_TRUST"

// ErrNoTrust is returned when no issuer keys are available. The CLI must not
// dial on an unverified grant: a compromised or spoofed API could otherwise
// point the client at any device key and read the session.
var ErrNoTrust = errors.New("EdgeWire issuer keys are not embedded in this build")

// override, if set by SetOverride, replaces the embedded keys.
var override []byte

// SetOverride makes the program trust b (the JSON key list) instead of the
// embedded production keys, for a binary built for another environment.
// $ADMRL_EDGEWIRE_TRUST still wins. Call it before any session is opened;
// nil restores the embedded keys.
func SetOverride(b []byte) { override = b }

// trustJSON is the issuer key set, JSON [{kid, scope, ed25519, mldsa65}] with
// padded base64url public keys (the format the backend serves). Production
// standard/rescue roots are embedded; private-install overrides replace them.
//
//go:embed trust.json
var trustJSON []byte

type trustEntry struct {
	KID     string `json:"kid"`
	Scope   string `json:"scope"`
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

// ParseTrust builds a trust store from the JSON key list. An empty list is
// ErrNoTrust; a malformed entry (bad key, kid not derived from the key, bad
// scope) fails the whole load rather than being skipped.
func ParseTrust(b []byte) (*rescue.TrustStore, error) {
	var entries []trustEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("EdgeWire issuer keys: %w", err)
	}
	if len(entries) == 0 {
		return nil, ErrNoTrust
	}
	ts := rescue.NewTrustStore()
	for i, e := range entries {
		pub, err := identity.ParseB64(e.Ed25519, e.MLDSA65)
		if err != nil {
			return nil, fmt.Errorf("EdgeWire issuer key %d: %w", i, err)
		}
		if err := ts.Add(e.KID, e.Scope, pub); err != nil {
			return nil, fmt.Errorf("EdgeWire issuer key %d: %w", i, err)
		}
	}
	return ts, nil
}

// LoadTrust returns the issuer keys: the file named by $ADMRL_EDGEWIRE_TRUST
// if set, else the SetOverride keys, else the ones embedded in the binary.
func LoadTrust() (*rescue.TrustStore, error) {
	b, err := JSON()
	if err != nil {
		return nil, err
	}
	return ParseTrust(b)
}

// JSON returns the trust roots LoadTrust parses.
func JSON() ([]byte, error) {
	if p := os.Getenv(trustEnv); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 -- operator-chosen trust override file (development only)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", trustEnv, err)
		}
		return b, nil
	}
	if override != nil {
		return override, nil
	}
	return trustJSON, nil
}
