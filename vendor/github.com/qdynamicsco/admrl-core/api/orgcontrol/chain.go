package orgcontrol

import (
	"bytes"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Bounds of a key set chain.
const (
	// MaxChain bounds the elements of a Chain.
	MaxChain = 16
	// MaxChainSize bounds the CBOR of a Chain: one NATS message (1 MiB).
	// It holds the largest legal element (a 128 KiB document with a full
	// rotation's 2 x MaxSigs signatures, about 430 KiB) twice; a sender
	// with more versions than fit sends the oldest the device lacks first,
	// and the device advances over several deliveries.
	MaxChainSize = 1 << 20
)

// SignedKeySet is one key set document with its signatures.
type SignedKeySet struct {
	Doc        []byte          `cbor:"1,keyasint"`
	Signatures []sigverify.Sig `cbor:"2,keyasint"`
}

// Chain is consecutive key set versions in ascending order, as delivered to
// a device (onboard reply, update reply, desired push). Core deterministic
// CBOR: {1: [SignedKeySet, 1..MaxChain]}.
type Chain struct {
	Sets []SignedKeySet `cbor:"1,keyasint"`
}

var chainDecMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxArrayElements:  2 * MaxSigs,
		MaxMapPairs:       16,
		MaxNestedLevels:   5,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// validate checks the shape and parses every document: 1..MaxChain
// elements, documents that parse (ErrMalformed), signature lists of
// 1..2 x MaxSigs (ErrMalformed), one org (ErrOrg) and versions consecutive
// ascending (ErrVersion). It verifies no signature.
func (c *Chain) validate() ([]*KeySet, error) {
	if len(c.Sets) == 0 || len(c.Sets) > MaxChain {
		return nil, malformed("chain of %d sets", len(c.Sets))
	}
	sets := make([]*KeySet, len(c.Sets))
	for i, e := range c.Sets {
		if err := sigShape(e.Signatures, 2*MaxSigs); err != nil {
			return nil, err
		}
		s, err := ParseKeySet(e.Doc)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			switch {
			case s.Org != sets[0].Org:
				return nil, ErrOrg
			case s.Version != sets[i-1].Version+1:
				return nil, fmt.Errorf("%w: chain has %d after %d", ErrVersion, s.Version, sets[i-1].Version)
			}
		}
		sets[i] = s
	}
	return sets, nil
}

// EncodeChain checks c's shape and encodes it as core deterministic CBOR.
func EncodeChain(c *Chain) ([]byte, error) {
	if _, err := c.validate(); err != nil {
		return nil, err
	}
	b, err := encMode.Marshal(c)
	if err == nil && len(b) > MaxChainSize {
		err = malformed("chain is %d bytes", len(b))
	}
	return b, err
}

// ParseChain decodes a chain strictly (over MaxChainSize, unknown or
// duplicate keys, trailing bytes, a form other than core deterministic) and
// checks its shape (see EncodeChain). It verifies no signature.
func ParseChain(b []byte) (*Chain, error) {
	_, c, err := parseChain(b)
	return c, err
}

func parseChain(b []byte) ([]*KeySet, *Chain, error) {
	if len(b) == 0 || len(b) > MaxChainSize {
		return nil, nil, malformed("chain size %d", len(b))
	}
	var c Chain
	if err := parseCBORWith(chainDecMode, b, &c); err != nil {
		return nil, nil, fmt.Errorf("chain: %w", err)
	}
	sets, err := c.validate()
	if err != nil {
		return nil, nil, err
	}
	return sets, &c, nil
}

// Advance returns the key set a device holds after receiving chain.
//
//   - pinned nil (first pin): the last element only, signed by its own
//     threshold (VerifyFirst, with up to 2 x MaxSigs signatures); earlier
//     elements are shape-checked and otherwise ignored.
//   - pinned set: a chain of another org is refused (ErrOrg); elements at
//     or below the pinned version are skipped, but
//     an element of the pinned version whose document differs from the
//     pinned one is refused (ErrVersion); every newer element must follow
//     its predecessor by one version (a gap after the pinned version is
//     ErrVersion) and pass VerifyNext from the set before it.
//
// All or nothing: on any error it returns nil and the caller keeps pinned.
// With nothing newer it returns pinned itself.
func Advance(pinned *KeySet, chain []byte) (*KeySet, error) {
	sets, c, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	if pinned == nil {
		last := c.Sets[len(c.Sets)-1]
		return verifyFirst(last.Doc, last.Signatures, 2*MaxSigs)
	}
	if sets[0].Org != pinned.Org {
		return nil, ErrOrg
	}
	cur := pinned
	for i, s := range sets {
		e := c.Sets[i]
		if s.Version <= pinned.Version {
			if s.Version == pinned.Version && !bytes.Equal(e.Doc, pinned.Bytes()) {
				return nil, fmt.Errorf("%w: another document for pinned version %d", ErrVersion, s.Version)
			}
			continue
		}
		next, err := VerifyNext(cur, e.Doc, e.Signatures)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}
