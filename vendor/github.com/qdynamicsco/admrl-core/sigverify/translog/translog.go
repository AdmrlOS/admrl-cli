// Package translog verifies inclusion proofs of the Admiral release log: an
// RFC 6962 Merkle tree (SHA-256) whose leaves are the SHA-256 of signed
// release manifests, with a tree head signed by the witness.
//
// Contract: specs/signature-formats.md, wave 3 (S8).
package translog

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// HeadSchema is the first line of a signed tree head statement.
const HeadSchema = "admiral-release-log/v1"

// Bounds on untrusted input.
const (
	// MaxProofSize bounds the CBOR given to ParseProof.
	MaxProofSize = 48 << 10
	// MaxPath bounds the audit path (a tree of up to 2^64 leaves).
	MaxPath = 64
	// MaxLogID bounds Proof.LogID in bytes.
	MaxLogID = 64
)

// ErrInclusion means the audit path does not lead from the manifest to the
// proof's root.
var ErrInclusion = errors.New("translog: inclusion proof does not match the root")

// Proof is an inclusion proof for one manifest plus the witness's signatures
// over the tree head (Statement).
type Proof struct {
	LogID      string          `cbor:"1,keyasint"`
	TreeSize   uint64          `cbor:"2,keyasint"`
	LeafIndex  uint64          `cbor:"3,keyasint"`
	Path       [][]byte        `cbor:"4,keyasint"` // RFC 6962 audit path, 32 bytes each
	Root       []byte          `cbor:"5,keyasint"` // 32 bytes
	Signatures []sigverify.Sig `cbor:"6,keyasint"`
}

var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxArrayElements:  1024,
		MaxMapPairs:       16,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// ParseProof decodes a CBOR proof strictly: unknown or duplicate keys,
// trailing bytes, inputs over MaxProofSize and wrong sizes are refused.
func ParseProof(data []byte) (*Proof, error) {
	if len(data) > MaxProofSize {
		return nil, errors.New("translog: proof too large")
	}
	var p Proof
	if err := decMode.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("translog: proof: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Proof) validate() error {
	switch {
	case len(p.LogID) == 0 || len(p.LogID) > MaxLogID:
		return errors.New("translog: bad log id")
	case p.TreeSize == 0 || p.LeafIndex >= p.TreeSize:
		return errors.New("translog: leaf index outside the tree")
	case len(p.Path) > MaxPath:
		return errors.New("translog: audit path too long")
	case len(p.Root) != sha256.Size:
		return errors.New("translog: root is not 32 bytes")
	case len(p.Signatures) > sigverify.MaxSigs:
		return sigverify.ErrTooManySigs
	}
	for i := 0; i < len(p.LogID); i++ {
		if p.LogID[i] <= ' ' || p.LogID[i] > '~' {
			return errors.New("translog: bad log id")
		}
	}
	for _, h := range p.Path {
		if len(h) != sha256.Size {
			return errors.New("translog: path hash is not 32 bytes")
		}
	}
	return nil
}

// Statement is the tree head the witness signs.
func (p *Proof) Statement() []byte {
	return fmt.Appendf(nil, "%s\nlog=%s\nsize=%d\nroot=%x\n", HeadSchema, p.LogID, p.TreeSize, p.Root)
}

// Verify checks that manifest is leaf LeafIndex of the tree of TreeSize
// leaves with root Root, and that the tree head's signatures verify under
// PurposeRelease against the witness entries taken as one role.
func Verify(witness []sigverify.Entry, pol *sigverify.Policy, manifest []byte, p *Proof) error {
	if p == nil {
		return errors.New("translog: no proof")
	}
	if err := p.validate(); err != nil {
		return err
	}
	leaf := sha256.Sum256(manifest)
	if !bytes.Equal(rootFromPath(leafHash(leaf[:]), p.LeafIndex, p.TreeSize, p.Path), p.Root) {
		return ErrInclusion
	}
	// The caller passes only witness entries; as one role, any one of them
	// completing is enough.
	es := slices.Clone(witness)
	for i := range es {
		es[i].Role = ""
	}
	if _, err := sigverify.Verify(es, pol, sigverify.PurposeRelease, p.Statement(), p.Signatures); err != nil {
		return fmt.Errorf("translog: tree head: %w", err)
	}
	return nil
}

// rootFromPath is the RFC 9162 section 2.1.3.2 inclusion check over the RFC
// 6962 section 2.1.1 audit path; nil when the path does not fit (index, size).
func rootFromPath(r []byte, index, size uint64, path [][]byte) []byte {
	fn, sn := index, size-1
	for _, p := range path {
		if sn == 0 {
			return nil
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil
	}
	return r
}

// InclusionRoot is the root the RFC 6962 audit path implies for leaf (a leaf
// as Root takes it) at index in a tree of size leaves; nil when the path does
// not fit the index and size. Compare it with the expected root.
func InclusionRoot(leaf []byte, index, size uint64, path [][]byte) []byte {
	if index >= size {
		return nil
	}
	return rootFromPath(leafHash(leaf), index, size, path)
}

func leafHash(leaf []byte) []byte {
	h := sha256.Sum256(append([]byte{0}, leaf...))
	return h[:]
}

func nodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// split is the largest power of two below n (n > 1), RFC 6962 section 2.1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// Root is the RFC 6962 Merkle tree hash of leaves (each leaf is the SHA-256
// of a signed manifest). The root of no leaves is SHA-256 of nothing.
func Root(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		h := sha256.Sum256(nil)
		return h[:]
	case 1:
		return leafHash(leaves[0])
	}
	k := split(len(leaves))
	return nodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// Path is the RFC 6962 section 2.1.1 audit path of leaf index in leaves; nil
// when index is outside the tree or the tree has one leaf.
func Path(leaves [][]byte, index uint64) [][]byte {
	n := uint64(len(leaves))
	if index >= n || n == 1 {
		return nil
	}
	k := uint64(split(len(leaves)))
	if index < k {
		return append(Path(leaves[:k], index), Root(leaves[k:]))
	}
	return append(Path(leaves[k:], index-k), Root(leaves[:k]))
}
