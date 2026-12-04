package updates

import (
	"fmt"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Developer-unlock scopes. Only DevUnlockScopeUnsigned changes agent behaviour
// today; the others are reserved for the loader.
const (
	DevUnlockScopeParams      = "params"
	DevUnlockScopeDebugBuilds = "debug-builds"
	DevUnlockScopeUnsigned    = "unsigned"
)

// MaxDevUnlockLife is the longest a grant may last, in seconds (30 days).
const MaxDevUnlockLife = 30 * 24 * 3600

// DevUnlockGrant lets one device relax signature enforcement for a limited
// time. Signature is Ed25519 over Statement() by KeyID, a key compiled into
// the agent (never one the control plane delivers). Times are unix seconds.
type DevUnlockGrant struct {
	DeviceID  string   `json:"device_id" cbor:"1,keyasint"`
	Scopes    []string `json:"scopes" cbor:"2,keyasint"`
	Issued    int64    `json:"issued" cbor:"3,keyasint"`
	Expires   int64    `json:"expires" cbor:"4,keyasint"`
	KeyID     string   `json:"key_id" cbor:"5,keyasint"`
	Signature []byte   `json:"signature" cbor:"6,keyasint"`
	// Signatures is the algorithm-tagged list over Statement() (sigverify).
	Signatures []sigverify.Sig `json:"signatures,omitempty" cbor:"7,keyasint,omitempty"`
}

// DevUnlockStatement is the exact byte string a DevUnlockGrant signature
// covers. scopes must already be sorted and unique (Validate checks).
func DevUnlockStatement(deviceID string, scopes []string, issued, expires int64) []byte {
	return []byte(fmt.Sprintf("admiral-dev-unlock/v1\ndevice=%s\nscopes=%s\nissued=%d\nexpires=%d\n",
		deviceID, strings.Join(scopes, ","), issued, expires))
}

// Statement is DevUnlockStatement over the grant's own fields.
func (g *DevUnlockGrant) Statement() []byte {
	return DevUnlockStatement(g.DeviceID, g.Scopes, g.Issued, g.Expires)
}

// ValidDevUnlockScope reports whether s is a known scope.
func ValidDevUnlockScope(s string) bool {
	return s == DevUnlockScopeParams || s == DevUnlockScopeDebugBuilds || s == DevUnlockScopeUnsigned
}

// Validate checks the grant's shape; it does not verify the signature, the
// device or the clock.
func (g *DevUnlockGrant) Validate() error {
	switch {
	case !plainToken(g.DeviceID):
		return badField("device_id")
	case len(g.Scopes) == 0 || !sort.StringsAreSorted(g.Scopes):
		return badField("scopes")
	case g.Issued <= 0:
		return badField("issued")
	case g.Expires <= g.Issued || g.Expires-g.Issued > MaxDevUnlockLife:
		return badField("expires")
	case g.KeyID == "":
		return badField("key_id")
	case len(g.Signature) != 64:
		return badField("signature")
	}
	for i, s := range g.Scopes {
		if !ValidDevUnlockScope(s) || (i > 0 && g.Scopes[i-1] == s) {
			return badField("scopes")
		}
	}
	return nil
}

// Has reports whether the grant carries scope.
func (g *DevUnlockGrant) Has(scope string) bool {
	if g == nil {
		return false
	}
	for _, s := range g.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// DevUnlockSubject is where the backend sends a DevUnlockCommand (CBOR) to a
// device. The device answers with an empty body when it accepted the command,
// or an error text.
func DevUnlockSubject(deviceID string) string { return "cmd." + deviceID + ".devunlock" }

// DevUnlockCommand is the body of DevUnlockSubject. A nil Grant clears the
// stored grant.
type DevUnlockCommand struct {
	Grant *DevUnlockGrant `cbor:"1,keyasint,omitempty"`
}
