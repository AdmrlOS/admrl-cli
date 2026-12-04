package sigverify

import (
	"errors"
	"fmt"
	"slices"
)

// Purpose is what a signed object is used for; the policy sets the families
// each purpose needs.
type Purpose string

// Purposes. Release, board, policy and envelope-issuer are root class; the
// rest are online.
const (
	PurposeRelease  Purpose = "release"
	PurposeBoard    Purpose = "board"
	PurposePolicy   Purpose = "policy"
	PurposeGrant    Purpose = "grant"
	PurposeToken    Purpose = "token"
	PurposeIdentity Purpose = "identity"
	PurposeEnvelope Purpose = "envelope"
	// PurposeEnvelopeIssuer is the root-signed envelope issuer certificate
	// (api/envelope). A policy that does not name it requires for it what it
	// requires for PurposeRelease.
	PurposeEnvelopeIssuer Purpose = "envelope-issuer"
)

// RootClass reports whether p is a root-class purpose (two signer roles when
// a witness is trusted, a floor of two families).
func (p Purpose) RootClass() bool {
	return p == PurposeRelease || p == PurposeBoard || p == PurposePolicy || p == PurposeEnvelopeIssuer
}

// PolicySchema is the schema string of a crypto policy.
const PolicySchema = "admiral.crypto-policy/v1"

// MaxPolicySize bounds the bytes given to ParsePolicy.
const MaxPolicySize = 64 << 10

const maxName = 64

// Policy is the signed crypto policy (S11.3). JSON, signed as bytes like a
// release manifest.
type Policy struct {
	Schema   string               `json:"schema"` // PolicySchema
	Sequence uint64               `json:"sequence"`
	Require  map[Purpose][]string `json:"require"` // families required per purpose
	Revoked  Revoked              `json:"revoked"`
}

// Revoked lists algorithms and key ids whose signatures are ignored.
type Revoked struct {
	Algs []string `json:"algs,omitempty"`
	Kids []string `json:"kids,omitempty"`
}

// require is the families p names for purpose. PurposeEnvelopeIssuer falls
// back to PurposeRelease, so policies signed before it existed keep
// tightening the default and apply their release families to it.
func (p *Policy) require(purpose Purpose) []string {
	if fams, ok := p.Require[purpose]; ok || purpose != PurposeEnvelopeIssuer {
		return fams
	}
	return p.Require[PurposeRelease]
}

func (p *Policy) revokedAlg(a string) bool { return slices.Contains(p.Revoked.Algs, a) }
func (p *Policy) revokedKid(k string) bool { return slices.Contains(p.Revoked.Kids, k) }

// DefaultPolicy is the compiled floor: three families for root-class
// purposes, two for online ones, nothing revoked, sequence 0.
func DefaultPolicy() *Policy {
	root := func() []string { return []string{FamilyEC, FamilyLattice, FamilyHash} }
	online := func() []string { return []string{FamilyEC, FamilyLattice} }
	return &Policy{
		Schema: PolicySchema,
		Require: map[Purpose][]string{
			PurposeRelease: root(), PurposeBoard: root(), PurposePolicy: root(), PurposeEnvelopeIssuer: root(),
			PurposeGrant: online(), PurposeToken: online(), PurposeIdentity: online(), PurposeEnvelope: online(),
		},
	}
}

// ParsePolicy decodes a crypto policy whose signature the caller has already
// verified. It refuses unknown fields, trailing data, inputs over
// MaxPolicySize, another schema, and empty or duplicate names. Unknown
// purposes and families are kept: a newer policy may name them.
func ParsePolicy(data []byte) (*Policy, error) {
	if len(data) > MaxPolicySize {
		return nil, errors.New("sigverify: policy too large")
	}
	var p Policy
	if err := decodeStrict(data, &p); err != nil {
		return nil, fmt.Errorf("sigverify: policy: %w", err)
	}
	if p.Schema != PolicySchema {
		return nil, fmt.Errorf("sigverify: policy: unknown schema %q", p.Schema)
	}
	for purpose, fams := range p.Require {
		if !plain(string(purpose), maxName) || !names(fams, maxName) {
			return nil, fmt.Errorf("sigverify: policy: bad require entry %q", purpose)
		}
	}
	if !names(p.Revoked.Algs, maxName) || !names(p.Revoked.Kids, maxKeyID) {
		return nil, errors.New("sigverify: policy: bad revoked list")
	}
	return &p, nil
}

// names reports whether every item is plain and unique.
func names(list []string, max int) bool {
	seen := make(map[string]bool, len(list))
	for _, s := range list {
		if !plain(s, max) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

// Tightens returns nil only when p may replace prev: a higher sequence, every
// family prev required for a purpose still required, and every revoked
// algorithm and kid still revoked. A nil prev means DefaultPolicy.
func (p *Policy) Tightens(prev *Policy) error {
	if p == nil {
		return errors.New("sigverify: no policy")
	}
	if prev == nil {
		prev = DefaultPolicy()
	}
	if p.Sequence <= prev.Sequence {
		return fmt.Errorf("sigverify: policy sequence %d is not above %d", p.Sequence, prev.Sequence)
	}
	purposes := []Purpose{PurposeEnvelopeIssuer} // may be implicit in prev (see require)
	for purpose := range prev.Require {
		purposes = append(purposes, purpose)
	}
	for _, purpose := range purposes {
		for _, f := range prev.require(purpose) {
			if !slices.Contains(p.require(purpose), f) {
				return fmt.Errorf("sigverify: policy drops family %q for %q", f, purpose)
			}
		}
	}
	for _, a := range prev.Revoked.Algs {
		if !slices.Contains(p.Revoked.Algs, a) {
			return fmt.Errorf("sigverify: policy un-revokes alg %q", a)
		}
	}
	for _, k := range prev.Revoked.Kids {
		if !slices.Contains(p.Revoked.Kids, k) {
			return fmt.Errorf("sigverify: policy un-revokes kid %q", k)
		}
	}
	return nil
}
