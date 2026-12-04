package orgcontrol

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Delegation schema and signed-bytes prefix.
const (
	DelegationSchema = "admiral.org-delegation/v1"
	// DelegationDomain is prefixed to the delegation document to form its
	// signed bytes.
	DelegationDomain = "admiral-org-delegation/v1\n"
	// ScopeAll is the single Scope entry that covers every fleet of the org.
	ScopeAll = "*"
)

// Delegation lets one delegate sign approvals of some classes for some
// fleets for up to MaxDelegationLifetime. Strict JSON in the canonical form
// of encoding/json for this struct, signed as DelegationDomain followed by
// the document bytes, by the threshold of the key set at SetVersion.
//
// A delegation stays valid across key set changes (C-D17): SetVersion may be
// at most the pinned set's version, and its signatures are always counted
// against the pinned set's signers and threshold. So it survives a change
// while enough of its signers remain, stops at once when removals leave it
// below the pinned threshold, and is ended early by listing its id in the
// set's RevokedDelegations.
type Delegation struct {
	Schema string `json:"schema"`
	// ID is IDSize random bytes in lowercase hex.
	ID         string `json:"id"`
	Org        string `json:"org"`
	SetVersion uint64 `json:"set_version"`
	Delegate   Signer `json:"delegate"`
	// Classes is a non-empty sorted subset of Classes().
	Classes []string `json:"classes"`
	// Scope is a sorted list of fleet ids, or the single entry ScopeAll.
	Scope     []string  `json:"scope"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

func validID(s string) bool {
	if len(s) != 2*IDSize {
		return false
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

func (d *Delegation) validate() error {
	life := d.NotAfter.Sub(d.NotBefore)
	switch {
	case d.Schema != DelegationSchema:
		return fmt.Errorf("unknown schema %q", d.Schema)
	case !validID(d.ID):
		return fmt.Errorf("bad id %q", d.ID)
	case !ident(d.Org, MaxID):
		return fmt.Errorf("bad org %q", d.Org)
	case d.SetVersion == 0:
		return fmt.Errorf("set version 0")
	case !sortedSet(d.Classes, knownClass):
		return fmt.Errorf("classes are not a sorted subset of %v", Classes())
	case len(d.Scope) > MaxScope:
		return fmt.Errorf("%d scope entries", len(d.Scope))
	case !(len(d.Scope) == 1 && d.Scope[0] == ScopeAll) && !sortedSet(d.Scope, func(s string) bool { return ident(s, MaxID) }):
		return fmt.Errorf("scope is not sorted fleet ids or %q", ScopeAll)
	case !wholeUTC(d.NotBefore) || !wholeUTC(d.NotAfter):
		return fmt.Errorf("times must be UTC whole seconds")
	case life <= 0 || life > MaxDelegationLifetime:
		return fmt.Errorf("lifetime %s", life)
	}
	return d.Delegate.validate()
}

// EncodeDelegation checks d and returns its document bytes.
func EncodeDelegation(d *Delegation) ([]byte, error) {
	if err := d.validate(); err != nil {
		return nil, malformed("delegation: %v", err)
	}
	b, err := json.Marshal(d)
	if err == nil && len(b) > MaxDelegationSize {
		err = malformed("delegation is %d bytes", len(b))
	}
	return b, err
}

// ParseDelegation decodes a delegation document without checking signatures.
// It refuses inputs over MaxDelegationSize and any document that is not the
// canonical encoding of a valid delegation. Errors wrap ErrMalformed.
func ParseDelegation(doc []byte) (*Delegation, error) {
	if len(doc) == 0 || len(doc) > MaxDelegationSize {
		return nil, malformed("delegation size %d", len(doc))
	}
	var d Delegation
	if err := parseJSON(doc, &d); err != nil {
		return nil, fmt.Errorf("delegation: %w", err)
	}
	if err := d.validate(); err != nil {
		return nil, malformed("delegation: %v", err)
	}
	return &d, nil
}

// DelegationSignedBytes is what signers sign for a delegation document.
func DelegationSignedBytes(doc []byte) []byte {
	return append([]byte(DelegationDomain), doc...)
}

// VerifyDelegation checks a delegation against the pinned set, in this
// order: shape (ErrMalformed), org (ErrOrg), set version not above the
// pinned one (ErrSetVersion), id not revoked (ErrRevoked), signed by the
// pinned set's threshold of the pinned set's signers (ErrDelegThreshold),
// whatever set version it names. It does not check the time: see Covers.
func VerifyDelegation(set *KeySet, doc []byte, sigs []sigverify.Sig) (*Delegation, error) {
	if set == nil {
		return nil, ErrNoKeySet
	}
	if err := sigShape(sigs, MaxSigs); err != nil {
		return nil, err
	}
	d, err := ParseDelegation(doc)
	if err != nil {
		return nil, err
	}
	switch {
	case d.Org != set.Org:
		return nil, ErrOrg
	case d.SetVersion > set.Version:
		return nil, fmt.Errorf("%w: delegation for %d, set is %d", ErrSetVersion, d.SetVersion, set.Version)
	case set.Revoked(d.ID):
		return nil, ErrRevoked
	}
	if _, ok := set.threshold(DelegationSignedBytes(doc), sigs); !ok {
		return nil, ErrDelegThreshold
	}
	return d, nil
}

// Covers checks that d allows class for fleetID (ErrDelegClass, ErrScope)
// and, when clockTrusted, that now is within [NotBefore-Skew, NotAfter)
// (ErrDelegNotYet, ErrDelegExpired).
func (d *Delegation) Covers(class, fleetID string, now time.Time, clockTrusted bool) error {
	switch {
	case !slices.Contains(d.Classes, class):
		return ErrDelegClass
	case d.Scope[0] != ScopeAll && !slices.Contains(d.Scope, fleetID):
		return ErrScope
	case clockTrusted && now.Add(Skew).Before(d.NotBefore):
		return ErrDelegNotYet
	case clockTrusted && !now.Before(d.NotAfter):
		return ErrDelegExpired
	}
	return nil
}
