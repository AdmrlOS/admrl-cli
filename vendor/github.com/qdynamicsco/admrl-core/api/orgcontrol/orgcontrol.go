// Package orgcontrol holds the objects of customer-held control: the
// organisation's key set and its chain of versions, delegations to day-to-day
// signers, approval statements over a hash tree of items, the approval header
// a device verifies, the signer the CLI uses, and the content and carrier of
// trust items (trust.go) and session items (session.go), and sealed secret
// files (seal.go).
//
// Every function is pure: no I/O, no clock reads, no package state. Time is a
// parameter. A signer "signs" only when both its Ed25519 and its ML-DSA-87
// signature over the signed bytes verify.
//
// Contract: specs/customer-held-control.md (Order step 11, C1).
package orgcontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Classes of approved content.
const (
	ClassConfig  = "config"
	ClassCommand = "command"
	ClassSession = "session"
	ClassRelease = "release"
	ClassTrust   = "trust"
	ClassSecret  = "secret"
)

// Classes lists every class, sorted.
func Classes() []string {
	return []string{ClassCommand, ClassConfig, ClassRelease, ClassSecret, ClassSession, ClassTrust}
}

// MaxLifetime is the longest Expires - Issued of an approval statement of a
// class.
func MaxLifetime(class string) (time.Duration, bool) {
	switch class {
	case ClassCommand, ClassSession:
		return time.Hour, true
	case ClassConfig, ClassSecret:
		return 30 * 24 * time.Hour, true
	case ClassRelease, ClassTrust:
		return 365 * 24 * time.Hour, true
	}
	return 0, false
}

// Modes of a key set.
const (
	ModeObserve = "observe"
	ModeEnforce = "enforce"
)

// Bounds on untrusted input.
const (
	// MaxSigners bounds KeySet.Signers.
	MaxSigners = 32
	// MaxSigs bounds one signature list: a pair per signer. VerifyNext
	// takes up to 2 x MaxSigs, since the current and the next set may need
	// their thresholds from disjoint signers.
	MaxSigs = 2 * MaxSigners
	// MaxRevoked bounds KeySet.RevokedDelegations.
	MaxRevoked = 256
	// MaxScope bounds Delegation.Scope.
	MaxScope = 128
	// MaxID bounds org ids, kids and fleet ids.
	MaxID = 64
	// MaxDeviceID and MaxSubjectClass bound the strings of a leaf.
	MaxDeviceID     = 128
	MaxSubjectClass = 64
	// MaxKeySetSize bounds a key set document: 32 signers with the longest
	// kids and MaxRevoked ids fit.
	MaxKeySetSize = 128 << 10
	// MaxDelegationSize bounds a delegation document.
	MaxDelegationSize = 16 << 10
	// MaxStatementSize bounds an approval statement.
	MaxStatementSize = 512
	// MaxHeaderSize bounds the approval header (CBOR).
	MaxHeaderSize = 256 << 10
	// MaxPath bounds an inclusion proof path (a tree of up to 2^64 leaves).
	MaxPath = 64
	// MaxDelegationLifetime bounds Delegation.NotAfter - NotBefore.
	MaxDelegationLifetime = 90 * 24 * time.Hour
	// Skew is the clock tolerance before the start of a validity window.
	// There is none after its end: a replay store keeps a leaf until the
	// approval's expiry and Verify refuses it from then on.
	Skew = 120 * time.Second
	// NonceSize is the size of Statement.Nonce, IDSize of a delegation id
	// in bytes (it travels as lowercase hex).
	NonceSize = 16
	IDSize    = 16
	// maxUnix is 9999-12-31T23:59:59Z.
	maxUnix = 253402300799
)

// Errors. Every error of Verify, VerifyFirst, VerifyNext and
// VerifyDelegation wraps exactly one of them, so callers can count refusals
// by reason.
var (
	ErrMalformed = errors.New("orgcontrol: malformed")
	ErrNoKeySet  = errors.New("orgcontrol: no key set")
	ErrQuery     = errors.New("orgcontrol: bad query")
	ErrOrg       = errors.New("orgcontrol: wrong organisation")
	// ErrSetVersion: the statement or delegation names another set version.
	ErrSetVersion = errors.New("orgcontrol: wrong key set version")
	// ErrVersion: a next key set is not exactly one version above the current.
	ErrVersion      = errors.New("orgcontrol: key set version is not the next one")
	ErrClass        = errors.New("orgcontrol: wrong class")
	ErrLifetime     = errors.New("orgcontrol: lifetime over the class maximum")
	ErrNotYet       = errors.New("orgcontrol: approval not yet valid")
	ErrExpired      = errors.New("orgcontrol: approval expired")
	ErrThreshold    = errors.New("orgcontrol: fewer signers than the threshold")
	ErrPrevious     = errors.New("orgcontrol: fewer signers of the current key set than its threshold")
	ErrDelegate     = errors.New("orgcontrol: delegate signature does not verify")
	ErrRevoked      = errors.New("orgcontrol: delegation revoked")
	ErrDelegClass   = errors.New("orgcontrol: class not in the delegation")
	ErrScope        = errors.New("orgcontrol: fleet not in the delegation's scope")
	ErrDelegNotYet  = errors.New("orgcontrol: delegation not yet valid")
	ErrDelegExpired = errors.New("orgcontrol: delegation expired")
	// ErrDelegThreshold: the delegation is not signed by the threshold.
	ErrDelegThreshold = errors.New("orgcontrol: delegation signed by fewer signers than the threshold")
	ErrProof          = errors.New("orgcontrol: inclusion proof does not match the root")
)

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// ident reports whether s is 1..max bytes of letters, digits and ".-_:@+".
// These bytes encode in JSON as themselves.
func ident(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == '_' || c == ':' || c == '@' || c == '+':
		default:
			return false
		}
	}
	return true
}

// plain reports whether s is 1..max printable ASCII bytes without spaces
// (so never 0x00).
func plain(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func knownClass(c string) bool {
	_, ok := MaxLifetime(c)
	return ok
}

// sortedSet reports whether list is non-empty, strictly increasing (sorted,
// no duplicates) and every item passes ok.
func sortedSet(list []string, ok func(string) bool) bool {
	for i, s := range list {
		if !ok(s) || (i > 0 && list[i-1] >= s) {
			return false
		}
	}
	return len(list) > 0
}

// wholeUTC reports whether t is in UTC, has no fraction of a second and lies
// within years 1970..9999.
func wholeUTC(t time.Time) bool {
	return t.Location() == time.UTC && t.Nanosecond() == 0 && t.Unix() > 0 && t.Unix() <= maxUnix
}

// parseJSON decodes data into v and refuses it unless encoding v again gives
// exactly data. That one check refuses unknown, duplicate, missing or
// reordered members, whitespace, other spellings of a value and trailing
// data.
func parseJSON(data []byte, v any) error {
	if err := json.Unmarshal(data, v); err != nil {
		return malformed("%v", err)
	}
	again, err := json.Marshal(v)
	if err != nil || !bytes.Equal(again, data) {
		return malformed("not the canonical encoding")
	}
	return nil
}

var (
	encMode = func() cbor.EncMode {
		m, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
	decMode = func() cbor.DecMode {
		m, err := cbor.DecOptions{
			DupMapKey:         cbor.DupMapKeyEnforcedAPF,
			IndefLength:       cbor.IndefLengthForbidden,
			TagsMd:            cbor.TagsForbidden,
			ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
			MaxArrayElements:  MaxSigs,
			MaxMapPairs:       16,
			MaxNestedLevels:   4,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

// parseCBOR decodes data into v strictly and refuses it unless core
// deterministic encoding of v gives exactly data.
func parseCBOR(data []byte, v any) error {
	return parseCBORWith(decMode, data, v)
}

func parseCBORWith(dm cbor.DecMode, data []byte, v any) error {
	if err := dm.Unmarshal(data, v); err != nil {
		return malformed("%v", err)
	}
	again, err := encMode.Marshal(v)
	if err != nil || !bytes.Equal(again, data) {
		return malformed("not core deterministic CBOR")
	}
	return nil
}

// signedBy returns the kids of signers whose Ed25519 and ML-DSA-87
// signatures over msg are both among sigs and valid, in signer order. A
// signer appearing more than once counts once. Signatures of unknown kids or
// algorithms are ignored. Kids are unique within signers, so each signature
// is verified at most once.
func signedBy(signers []Signer, msg []byte, sigs []sigverify.Sig) []string {
	var kids []string
	for _, s := range signers {
		if valid(s, sigverify.AlgEd25519, msg, sigs) && valid(s, sigverify.AlgMLDSA87, msg, sigs) {
			kids = append(kids, s.KID)
		}
	}
	return kids
}

func valid(s Signer, alg string, msg []byte, sigs []sigverify.Sig) bool {
	a, ok := sigverify.Lookup(alg)
	pub := s.key(alg)
	if !ok || pub == nil {
		return false
	}
	return slices.ContainsFunc(sigs, func(g sigverify.Sig) bool {
		return g.KeyID == s.KID && g.Alg == alg && a.Verify(pub, msg, g.Sig)
	})
}

// sigShape checks a signature list's count: 1..max.
func sigShape(sigs []sigverify.Sig, max int) error {
	if len(sigs) == 0 || len(sigs) > max {
		return malformed("%d signatures", len(sigs))
	}
	return nil
}
