package edgewire

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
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
func ParseTrust(b []byte) (*grant.TrustStore, error) {
	var entries []trustEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("EdgeWire issuer keys: %w", err)
	}
	if len(entries) == 0 {
		return nil, ErrNoTrust
	}
	ts := grant.NewTrustStore()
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
// if set, else the ones embedded in the binary.
func LoadTrust() (*grant.TrustStore, error) {
	if p := os.Getenv(trustEnv); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", trustEnv, err)
		}
		return ParseTrust(b)
	}
	return ParseTrust(trustJSON)
}
