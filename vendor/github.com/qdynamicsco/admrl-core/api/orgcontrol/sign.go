package orgcontrol

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/qdynamicsco/admrl-core/sigverify/translog"
)

// PrivateKeySchema is the schema of a signer's private key file.
const PrivateKeySchema = "admiral.org-signer-key/v1"

// MaxPrivateKeySize bounds a private key file.
const MaxPrivateKeySize = 1 << 10

// PrivateKey is a signer's two private keys. String, GoString and
// MarshalJSON never print them; MarshalFile is the only encoding that does.
type PrivateKey struct {
	kid string
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
}

// GenerateSigner makes a signer named kid from 64 bytes of rand (nil:
// crypto/rand): the Ed25519 seed, then the ML-DSA-87 seed.
func GenerateSigner(kid string, r io.Reader) (*PrivateKey, error) {
	if r == nil {
		r = rand.Reader
	}
	var seeds [2 * ed25519.SeedSize]byte
	if _, err := io.ReadFull(r, seeds[:]); err != nil {
		return nil, fmt.Errorf("orgcontrol: generate signer: %w", err)
	}
	return newPrivateKey(kid, seeds[:ed25519.SeedSize], seeds[ed25519.SeedSize:])
}

func newPrivateKey(kid string, edSeed, mlSeed []byte) (*PrivateKey, error) {
	if !ident(kid, MaxID) {
		return nil, fmt.Errorf("orgcontrol: bad kid %q", kid)
	}
	if len(edSeed) != ed25519.SeedSize {
		return nil, errors.New("orgcontrol: bad Ed25519 seed")
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlSeed)
	if err != nil {
		return nil, fmt.Errorf("orgcontrol: bad ML-DSA-87 seed: %w", err)
	}
	return &PrivateKey{kid: kid, ed: ed25519.NewKeyFromSeed(edSeed), ml: ml}, nil
}

// KID is the signer's kid.
func (k *PrivateKey) KID() string { return k.kid }

// Signer is the public half, as a key set or delegation lists it.
func (k *PrivateKey) Signer() Signer {
	return Signer{KID: k.kid, Keys: []sigverify.Key{
		{Alg: sigverify.AlgEd25519, Key: sigverify.Base64URL(k.ed.Public().(ed25519.PublicKey))},
		{Alg: sigverify.AlgMLDSA87, Key: k.ml.PublicKey().Bytes()},
	}}
}

func (k *PrivateKey) String() string               { return "orgcontrol.PrivateKey(" + k.kid + ", redacted)" }
func (k *PrivateKey) GoString() string             { return k.String() }
func (k *PrivateKey) MarshalJSON() ([]byte, error) { return []byte(`"redacted"`), nil }

type keyFile struct {
	Schema  string              `json:"schema"`
	KID     string              `json:"kid"`
	Ed25519 sigverify.Base64URL `json:"ed25519_seed"`
	MLDSA87 sigverify.Base64URL `json:"ml_dsa_87_seed"`
}

// MarshalFile is the private key file: canonical JSON with schema
// PrivateKeySchema, the kid and both 32-byte seeds in unpadded base64url.
// Store it with mode 0600.
func (k *PrivateKey) MarshalFile() []byte {
	b, _ := json.Marshal(keyFile{Schema: PrivateKeySchema, KID: k.kid, Ed25519: k.ed.Seed(), MLDSA87: k.ml.Bytes()})
	return b
}

// ParsePrivateKey decodes a private key file (MarshalFile), strictly.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) == 0 || len(b) > MaxPrivateKeySize {
		return nil, malformed("private key size %d", len(b))
	}
	var f keyFile
	if err := parseJSON(b, &f); err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	if f.Schema != PrivateKeySchema {
		return nil, malformed("private key schema %q", f.Schema)
	}
	return newPrivateKey(f.KID, f.Ed25519, f.MLDSA87)
}

// sign signs msg with each key: Ed25519 (deterministic) and ML-DSA-87
// (hedged: FIPS 204 default, fresh randomness from the standard library).
func sign(msg []byte, keys []*PrivateKey) ([]sigverify.Sig, error) {
	if len(keys) == 0 || len(keys) > MaxSigners {
		return nil, fmt.Errorf("orgcontrol: %d signing keys", len(keys))
	}
	var sigs []sigverify.Sig
	for _, k := range keys {
		ml, err := k.ml.Sign(nil, msg, nil)
		if err != nil {
			return nil, fmt.Errorf("orgcontrol: sign: %w", err)
		}
		sigs = append(sigs,
			sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: k.kid, Sig: ed25519.Sign(k.ed, msg)},
			sigverify.Sig{Alg: sigverify.AlgMLDSA87, KeyID: k.kid, Sig: ml})
	}
	return sigs, nil
}

// SignKeySet signs a key set document (it must parse) with keys.
func SignKeySet(doc []byte, keys ...*PrivateKey) ([]sigverify.Sig, error) {
	if _, err := ParseKeySet(doc); err != nil {
		return nil, err
	}
	return sign(KeySetSignedBytes(doc), keys)
}

// SignDelegation signs a delegation document (it must parse) with keys.
func SignDelegation(doc []byte, keys ...*PrivateKey) ([]sigverify.Sig, error) {
	if _, err := ParseDelegation(doc); err != nil {
		return nil, err
	}
	return sign(DelegationSignedBytes(doc), keys)
}

// SignApproval signs a statement (it must parse) with keys: one delegate,
// or signers of the key set.
func SignApproval(statement []byte, keys ...*PrivateKey) ([]sigverify.Sig, error) {
	if _, err := ParseStatement(statement); err != nil {
		return nil, err
	}
	return sign(ApprovalSignedBytes(statement), keys)
}

// Proof places one leaf in a tree: Header.LeafIndex, TreeSize and Path.
type Proof struct {
	Index uint64
	Size  uint64
	Path  [][]byte
}

// MaxTreeLeaves bounds BuildTree: each proof costs a pass over the tree
// (translog.Path), about 2 s for 4096 leaves. Larger rollouts sign one
// statement per batch.
const MaxTreeLeaves = 1 << 12

// BuildTree returns the RFC 6962 root of leaves (Statement.Root) and the
// proof of each leaf, in order.
func BuildTree(leaves [][32]byte) ([32]byte, []Proof, error) {
	if len(leaves) == 0 || len(leaves) > MaxTreeLeaves {
		return [32]byte{}, nil, fmt.Errorf("orgcontrol: %d leaves", len(leaves))
	}
	ls := make([][]byte, len(leaves))
	for i := range leaves {
		ls[i] = leaves[i][:]
	}
	var root [32]byte
	copy(root[:], translog.Root(ls))
	proofs := make([]Proof, len(ls))
	for i := range ls {
		proofs[i] = Proof{Index: uint64(i), Size: uint64(len(ls)), Path: translog.Path(ls, uint64(i))}
	}
	return root, proofs, nil
}
