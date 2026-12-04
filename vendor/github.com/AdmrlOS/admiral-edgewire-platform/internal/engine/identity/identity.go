// Package identity holds the hybrid keypair used by devices, clients and
// grant issuers (Ed25519 with ML-DSA-65, or with ML-DSA-87 in the tagged
// form of spec/grant.md section 1.3), and the channel-bound Auth message.
package identity

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/fxamacker/cbor/v2"
)

// PublicKey is the hybrid public key as it appears in a grant. The legacy
// form sets MLDSA65 and encodes {ed25519, mldsa65}; the tagged form sets PQ
// and encodes {ed25519, pq: {alg, key}} (pq.go). A key holds one form.
type PublicKey struct {
	Ed25519 []byte `cbor:"ed25519" json:"ed25519"`
	MLDSA65 []byte `cbor:"mldsa65" json:"mldsa65"`
	PQ      *PQKey `cbor:"pq,omitempty" json:"pq,omitempty"`
}

// ParseB64 decodes a public key from padded URL-safe base64 (base64.URLEncoding,
// as used by the Admiral device-auth API) and validates it.
func ParseB64(ed25519, mldsa65 string) (PublicKey, error) {
	ed, err := base64.URLEncoding.DecodeString(ed25519)
	if err != nil {
		return PublicKey{}, fmt.Errorf("identity: ed25519 key: %w", err)
	}
	ml, err := base64.URLEncoding.DecodeString(mldsa65)
	if err != nil {
		return PublicKey{}, fmt.Errorf("identity: mldsa65 key: %w", err)
	}
	p := PublicKey{Ed25519: ed, MLDSA65: ml}
	if err := p.Validate(); err != nil {
		return PublicKey{}, err
	}
	return p, nil
}

// B64 encodes the key halves as padded URL-safe base64 (inverse of ParseB64).
func (p PublicKey) B64() (ed25519, mldsa65 string) {
	return base64.URLEncoding.EncodeToString(p.Ed25519), base64.URLEncoding.EncodeToString(p.MLDSA65)
}

// Signature carries both signatures; a verifier requires both. An ML-DSA-65
// key signs into MLDSA65; any other algorithm signs into PQ, the tagged
// signature {alg, kid, sig} of internal/sigalg with kid = KeyID(signer).
type Signature struct {
	Ed25519 []byte      `cbor:"sig_ed25519" json:"sig_ed25519"`
	MLDSA65 []byte      `cbor:"sig_mldsa65" json:"sig_mldsa65"`
	PQ      *sigalg.Sig `cbor:"sig_pq,omitempty" json:"sig_pq,omitempty"`
}

// Equal reports whether two public keys are the same key: equal Ed25519
// halves and the same algorithm and bytes in the post-quantum half, in
// whichever form each is held.
func (p PublicKey) Equal(o PublicKey) bool {
	return p.Alg() != "" && p.Alg() == o.Alg() && string(p.Ed25519) == string(o.Ed25519) && string(p.PQBytes()) == string(o.PQBytes())
}

// Validate checks key lengths and that the ML-DSA key parses.
func (p PublicKey) Validate() error {
	if len(p.Ed25519) != ed25519.PublicKeySize {
		return errors.New("identity: bad ed25519 public key length")
	}
	if p.PQ != nil {
		return p.validateTagged()
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.MLDSA65); err != nil {
		return fmt.Errorf("identity: bad mldsa65 public key: %w", err)
	}
	return nil
}

// Keypair is a hybrid private key. It is safe for concurrent use.
type Keypair struct {
	edSeed []byte
	ed     ed25519.PrivateKey
	ml     *mldsa.PrivateKey
	alg    string // sigalg name of ml
}

// Generate creates a fresh Ed25519 + ML-DSA-65 keypair.
func Generate() (*Keypair, error) { return GenerateAlg(sigalg.MLDSA65) }

// GenerateAlg creates a fresh keypair whose post-quantum half is alg
// (ML-DSA-65 or ML-DSA-87).
func GenerateAlg(alg string) (*Keypair, error) {
	params, ok := pqParams[alg]
	if !ok {
		return nil, fmt.Errorf("identity: unsupported pq algorithm %q", alg)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(params())
	if err != nil {
		return nil, err
	}
	return &Keypair{edSeed: seed, ed: ed25519.NewKeyFromSeed(seed), ml: ml, alg: alg}, nil
}

// FromSeeds rebuilds an Ed25519 + ML-DSA-65 keypair deterministically (test
// vectors, storage).
func FromSeeds(edSeed, mlSeed []byte) (*Keypair, error) {
	if len(edSeed) != ed25519.SeedSize {
		return nil, errors.New("identity: bad ed25519 seed length")
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, fmt.Errorf("identity: bad mldsa65 seed: %w", err)
	}
	s := append([]byte(nil), edSeed...)
	return &Keypair{edSeed: s, ed: ed25519.NewKeyFromSeed(s), ml: ml, alg: sigalg.MLDSA65}, nil
}

// FromSeedsAlg is FromSeeds for a post-quantum half of algorithm alg
// (ML-DSA-65 or ML-DSA-87; pqSeed is the 32-byte FIPS 204 seed).
func FromSeedsAlg(alg string, edSeed, pqSeed []byte) (*Keypair, error) {
	if alg == sigalg.MLDSA65 {
		return FromSeeds(edSeed, pqSeed)
	}
	params, ok := pqParams[alg]
	if !ok {
		return nil, fmt.Errorf("identity: unsupported pq algorithm %q", alg)
	}
	if len(edSeed) != ed25519.SeedSize {
		return nil, errors.New("identity: bad ed25519 seed length")
	}
	ml, err := mldsa.NewPrivateKey(params(), pqSeed)
	if err != nil {
		return nil, fmt.Errorf("identity: bad %s seed: %w", alg, err)
	}
	s := append([]byte(nil), edSeed...)
	return &Keypair{edSeed: s, ed: ed25519.NewKeyFromSeed(s), ml: ml, alg: alg}, nil
}

// Alg is the algorithm of the post-quantum half.
func (k *Keypair) Alg() string { return k.alg }

// Public returns the public half: the legacy form for ML-DSA-65, the tagged
// form otherwise.
func (k *Keypair) Public() PublicKey {
	ed := append([]byte(nil), k.ed.Public().(ed25519.PublicKey)...)
	if k.alg != sigalg.MLDSA65 {
		return PublicKey{Ed25519: ed, PQ: &PQKey{Alg: k.alg, Key: k.ml.PublicKey().Bytes()}}
	}
	return PublicKey{Ed25519: ed, MLDSA65: k.ml.PublicKey().Bytes()}
}

// Sign signs msg with both keys. ML-DSA is the deterministic variant so that
// test vectors are reproducible; callers domain-separate msg themselves.
func (k *Keypair) Sign(msg []byte) (Signature, error) {
	ml, err := k.ml.SignDeterministic(msg, &mldsa.Options{})
	if err != nil {
		return Signature{}, err
	}
	if k.alg != sigalg.MLDSA65 {
		return Signature{Ed25519: ed25519.Sign(k.ed, msg), PQ: &sigalg.Sig{Alg: k.alg, KID: KeyID(k.Public()), Sig: ml}}, nil
	}
	return Signature{Ed25519: ed25519.Sign(k.ed, msg), MLDSA65: ml}, nil
}

// Verify requires both signatures to be valid for msg. An ML-DSA-65 key (in
// either form) needs MLDSA65; any other key needs PQ with its algorithm and
// key id, verified through internal/sigalg, and no MLDSA65.
func Verify(pub PublicKey, msg []byte, sig Signature) error {
	if len(pub.Ed25519) != ed25519.PublicKeySize {
		return errors.New("identity: bad ed25519 public key length")
	}
	if pub.PQ != nil {
		return verifyTagged(pub, msg, sig)
	}
	mpk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub.MLDSA65)
	if err != nil {
		return fmt.Errorf("identity: bad mldsa65 public key: %w", err)
	}
	if !ed25519.Verify(pub.Ed25519, msg, sig.Ed25519) {
		return errors.New("identity: ed25519 signature invalid")
	}
	if err := mldsa.Verify(mpk, msg, sig.MLDSA65, &mldsa.Options{}); err != nil {
		return errors.New("identity: mldsa65 signature invalid")
	}
	return nil
}

func verifyTagged(pub PublicKey, msg []byte, sig Signature) error {
	if err := pub.Validate(); err != nil {
		return err
	}
	if pub.PQ.Alg == sigalg.MLDSA65 { // an ML-DSA-65 signer always signs the legacy field
		return Verify(PublicKey{Ed25519: pub.Ed25519, MLDSA65: pub.PQ.Key}, msg, sig)
	}
	if !ed25519.Verify(pub.Ed25519, msg, sig.Ed25519) {
		return errors.New("identity: ed25519 signature invalid")
	}
	if sig.PQ == nil || sig.MLDSA65 != nil || sig.PQ.Alg != pub.PQ.Alg || sig.PQ.KID != KeyID(pub) {
		return fmt.Errorf("identity: want one %s signature by kid %s", pub.PQ.Alg, KeyID(pub))
	}
	if a, ok := sigalg.Lookup(pub.PQ.Alg); !ok || !a.Verify(pub.PQ.Key, msg, sig.PQ.Sig) {
		return fmt.Errorf("identity: %s signature invalid", pub.PQ.Alg)
	}
	return nil
}

type stored struct {
	Ed25519 []byte `cbor:"ed25519_seed" json:"ed25519_seed"`
	MLDSA65 []byte `cbor:"mldsa65_seed" json:"mldsa65_seed"`
}

// storedPQ is the key file of a keypair whose post-quantum half is not
// ML-DSA-65; an SDK that predates it refuses the file (no mldsa65_seed).
type storedPQ struct {
	Ed25519 []byte `cbor:"ed25519_seed"`
	Alg     string `cbor:"pq_alg"`
	Seed    []byte `cbor:"pq_seed"`
}

// Marshal encodes the private seeds as CBOR (used for files and for the
// issuer secrets in the backend environment): {ed25519_seed, mldsa65_seed}
// for ML-DSA-65, {ed25519_seed, pq_alg, pq_seed} otherwise.
func (k *Keypair) Marshal() ([]byte, error) {
	if k.alg != sigalg.MLDSA65 {
		return cbor.Marshal(storedPQ{Ed25519: k.edSeed, Alg: k.alg, Seed: k.ml.Bytes()})
	}
	return cbor.Marshal(stored{Ed25519: k.edSeed, MLDSA65: k.ml.Bytes()})
}

// Unmarshal is the inverse of Marshal.
func Unmarshal(b []byte) (*Keypair, error) {
	var s struct {
		stored
		Alg  string `cbor:"pq_alg"`
		Seed []byte `cbor:"pq_seed"`
	}
	if err := cbor.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("identity: decode key: %w", err)
	}
	if s.Alg != "" || s.Seed != nil {
		if s.MLDSA65 != nil || s.Alg == sigalg.MLDSA65 {
			return nil, errors.New("identity: key file holds both seed forms")
		}
		return FromSeedsAlg(s.Alg, s.Ed25519, s.Seed)
	}
	return FromSeeds(s.Ed25519, s.MLDSA65)
}

// syncFile flushes a file to stable storage; a variable so tests can observe it.
var syncFile = (*os.File).Sync

// Save writes the key to dir/name with mode 0600. The directory is created
// 0700 and, if it already existed with wider permissions, tightened to 0700:
// the key's confidentiality should not hinge on the file mode alone. The
// write is atomic and durable: the new file is fsynced before the rename and
// the directory after it, so a crash or power loss leaves either the old key
// or the new one, never an empty file under the key's name (which would cost
// a device its identity).
func (k *Keypair) Save(dir, name string) error {
	b, err := k.Marshal()
	if err != nil {
		return err
	}
	return WriteFileAtomic(dir, name, b)
}

// WriteFileAtomic writes b to dir/name with mode 0600 in a 0700 directory,
// atomically and durably (temp file fsynced, renamed, directory fsynced).
func WriteFileAtomic(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if st.Mode().Perm() != 0o700 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("identity: key directory %s has mode %v and cannot be restricted: %w", dir, st.Mode().Perm(), err)
			}
		}
	}
	tmp, err := os.CreateTemp(dir, name+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := syncFile(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

// Load reads a key written by Save. It refuses files readable by group or
// other, because a leaked identity key lets anyone impersonate the device,
// and refuses a symlink in place of the file. The checks run on the opened
// descriptor, so the file that was checked is the file that is read.
func Load(dir, name string) (*Keypair, error) {
	p := filepath.Join(dir, name)
	f, err := openNoFollow(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("identity: %s is not a regular file", p)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("identity: %s has mode %v, want 0600", p, st.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20)) // a key file is a few KiB
	if err != nil {
		return nil, err
	}
	return Unmarshal(b)
}

// OpenNoFollow opens p for reading and refuses a symlink at the final path
// element (where the platform supports it).
func OpenNoFollow(p string) (*os.File, error) { return openNoFollow(p) }

// LoadOrCreate loads the key or generates and saves a new one.
func LoadOrCreate(dir, name string) (*Keypair, error) {
	k, err := Load(dir, name)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if k, err = Generate(); err != nil {
		return nil, err
	}
	return k, k.Save(dir, name)
}

// SignEd25519 signs msg with the classical half only. It exists for
// endpoints that cannot take the hybrid signature; hybrid verifiers must
// keep using Sign.
func (k *Keypair) SignEd25519(msg []byte) []byte { return ed25519.Sign(k.ed, msg) }

// VerifyEd25519 checks a signature made by SignEd25519. It tolerates
// malformed key or signature lengths by returning false.
func VerifyEd25519(pub []byte, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}
