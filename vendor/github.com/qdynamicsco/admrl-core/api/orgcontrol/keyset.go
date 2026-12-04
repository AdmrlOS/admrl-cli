package orgcontrol

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Schemas and signed-bytes prefixes.
const (
	KeySetSchema = "admiral.org-control/v1"
	// KeySetDomain is prefixed to the key set document to form its signed
	// bytes.
	KeySetDomain = "admiral-org-control/v1\n"
)

// Signer is one person or system of an organisation: a kid and exactly one
// Ed25519 and one ML-DSA-87 public key, in that order.
type Signer struct {
	KID  string          `json:"kid"`
	Keys []sigverify.Key `json:"keys"`
}

func (s *Signer) key(alg string) []byte {
	for _, k := range s.Keys {
		if k.Alg == alg {
			return k.Key
		}
	}
	return nil
}

func (s *Signer) validate() error {
	if !ident(s.KID, MaxID) {
		return fmt.Errorf("bad kid %q", s.KID)
	}
	if len(s.Keys) != 2 || s.Keys[0].Alg != sigverify.AlgEd25519 || s.Keys[1].Alg != sigverify.AlgMLDSA87 {
		return fmt.Errorf("signer %q: want one Ed25519 then one ML-DSA-87 key", s.KID)
	}
	for _, k := range s.Keys {
		if a, ok := sigverify.Lookup(k.Alg); !ok || len(k.Key) != a.PubSize {
			return fmt.Errorf("signer %q: %s key is %d bytes", s.KID, k.Alg, len(k.Key))
		}
	}
	return nil
}

// KeySet is the organisation's key set (schema KeySetSchema): strict JSON in
// the canonical form of encoding/json for this struct, signed as
// KeySetDomain followed by the document bytes.
type KeySet struct {
	Schema string `json:"schema"`
	Org    string `json:"org"`
	// Version is 1 for the first set and goes up by exactly one per change.
	Version uint64 `json:"version"`
	// Threshold m: how many signers of this set must sign its own changes,
	// delegations and threshold approvals. 1 <= m <= len(Signers).
	Threshold int      `json:"threshold"`
	Signers   []Signer `json:"signers"`
	// Enforce is ModeObserve or ModeEnforce.
	Enforce string `json:"enforce"`
	// NotBefore is when the set was made (RFC 3339, UTC, whole seconds). It
	// is informational: no check here reads it.
	NotBefore time.Time `json:"not_before"`
	// RevokedDelegations lists delegation ids (sorted, unique) that are
	// refused even if signed for this version. Omitted when empty.
	RevokedDelegations []string `json:"revoked_delegations,omitempty"`
}

func (s *KeySet) validate() error {
	switch {
	case s.Schema != KeySetSchema:
		return fmt.Errorf("unknown schema %q", s.Schema)
	case !ident(s.Org, MaxID):
		return fmt.Errorf("bad org %q", s.Org)
	case s.Version == 0:
		return fmt.Errorf("version 0")
	case len(s.Signers) == 0 || len(s.Signers) > MaxSigners:
		return fmt.Errorf("%d signers", len(s.Signers))
	case s.Threshold < 1 || s.Threshold > len(s.Signers):
		return fmt.Errorf("threshold %d of %d signers", s.Threshold, len(s.Signers))
	case s.Enforce != ModeObserve && s.Enforce != ModeEnforce:
		return fmt.Errorf("enforce %q", s.Enforce)
	case !wholeUTC(s.NotBefore):
		return fmt.Errorf("not_before %s", s.NotBefore)
	case len(s.RevokedDelegations) > MaxRevoked:
		return fmt.Errorf("%d revoked delegations", len(s.RevokedDelegations))
	case len(s.RevokedDelegations) > 0 && !sortedSet(s.RevokedDelegations, validID):
		return fmt.Errorf("revoked delegations are not sorted unique ids")
	}
	kids, keys := map[string]bool{}, map[string]bool{}
	for i := range s.Signers {
		sg := &s.Signers[i]
		if err := sg.validate(); err != nil {
			return err
		}
		if kids[sg.KID] {
			return fmt.Errorf("duplicate kid %q", sg.KID)
		}
		kids[sg.KID] = true
		// One key under two kids would let one signer count twice.
		for _, k := range sg.Keys {
			if keys[string(k.Key)] {
				return fmt.Errorf("signer %q: %s key already used", sg.KID, k.Alg)
			}
			keys[string(k.Key)] = true
		}
	}
	return nil
}

// EncodeKeySet checks s and returns its document bytes.
func EncodeKeySet(s *KeySet) ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, malformed("key set: %v", err)
	}
	b, err := json.Marshal(s)
	if err == nil && len(b) > MaxKeySetSize {
		err = malformed("key set is %d bytes", len(b))
	}
	return b, err
}

// ParseKeySet decodes a key set document without checking signatures. It
// refuses inputs over MaxKeySetSize and any document that is not the
// canonical encoding of a valid key set. Errors wrap ErrMalformed.
func ParseKeySet(doc []byte) (*KeySet, error) {
	if len(doc) == 0 || len(doc) > MaxKeySetSize {
		return nil, malformed("key set size %d", len(doc))
	}
	var s KeySet
	if err := parseJSON(doc, &s); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	if err := s.validate(); err != nil {
		return nil, malformed("key set: %v", err)
	}
	return &s, nil
}

// Bytes is the document of s (what was parsed, since only the canonical form
// parses).
func (s *KeySet) Bytes() []byte {
	b, _ := json.Marshal(s)
	return b
}

// Fingerprint is the sha256 of the document bytes.
func (s *KeySet) Fingerprint() [32]byte {
	return sha256.Sum256(s.Bytes())
}

// Revoked reports whether delegation id is revoked by s.
func (s *KeySet) Revoked(id string) bool {
	_, found := slices.BinarySearch(s.RevokedDelegations, id)
	return found
}

// KeySetSignedBytes is what signers sign for a key set document.
func KeySetSignedBytes(doc []byte) []byte {
	return append([]byte(KeySetDomain), doc...)
}

func (s *KeySet) threshold(msg []byte, sigs []sigverify.Sig) ([]string, bool) {
	kids := signedBy(s.Signers, msg, sigs)
	// A set built by hand with threshold 0 must not pass everything.
	return kids, s.Threshold >= 1 && len(kids) >= s.Threshold
}

// VerifyFirst verifies a key set pinned with nothing before it (enrolment):
// signed by its own threshold. Any version is taken: a first pin trusts
// whoever delivers it (C2), and a caller holding the chain from version 1
// walks it with VerifyNext instead.
func VerifyFirst(doc []byte, sigs []sigverify.Sig) (*KeySet, error) {
	return verifyFirst(doc, sigs, MaxSigs)
}

// verifyFirst is VerifyFirst with a signature bound: Advance pins the last
// element of a chain, whose list may hold a rotation's 2 x MaxSigs.
func verifyFirst(doc []byte, sigs []sigverify.Sig, max int) (*KeySet, error) {
	if err := sigShape(sigs, max); err != nil {
		return nil, err
	}
	s, err := ParseKeySet(doc)
	if err != nil {
		return nil, err
	}
	if _, ok := s.threshold(KeySetSignedBytes(doc), sigs); !ok {
		return nil, ErrThreshold
	}
	return s, nil
}

// VerifyNext verifies the key set that replaces current: same org, version
// exactly current.Version+1, signed by current's threshold of current's
// signers (ErrPrevious) and by its own threshold of its own signers
// (ErrThreshold). A signer in both sets counts for both with one signature
// pair when its keys are unchanged. sigs holds up to 2 x MaxSigs: the two
// thresholds may come from disjoint signers. Each signature is verified at
// most once per set.
func VerifyNext(current *KeySet, doc []byte, sigs []sigverify.Sig) (*KeySet, error) {
	if current == nil {
		return nil, ErrNoKeySet
	}
	if err := sigShape(sigs, 2*MaxSigs); err != nil {
		return nil, err
	}
	s, err := ParseKeySet(doc)
	if err != nil {
		return nil, err
	}
	switch {
	case s.Org != current.Org:
		return nil, ErrOrg
	case s.Version != current.Version+1:
		return nil, fmt.Errorf("%w: %d after %d", ErrVersion, s.Version, current.Version)
	}
	msg := KeySetSignedBytes(doc)
	if _, ok := current.threshold(msg, sigs); !ok {
		return nil, ErrPrevious
	}
	if _, ok := s.threshold(msg, sigs); !ok {
		return nil, ErrThreshold
	}
	return s, nil
}
