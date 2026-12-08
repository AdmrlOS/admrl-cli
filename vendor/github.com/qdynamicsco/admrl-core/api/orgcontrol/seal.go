package orgcontrol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/desired"
)

// Sealed secret files (C6a, contract C-D29).
//
// A secret file is sealed on the customer's machine so that only the device
// reads it. Suite: HPKE (RFC 9180) base mode from crypto/hpke with KEM
// MLKEM1024-P384 (0x0051, draft-ietf-hpke-pq), KDF HKDF-SHA384 (0x0002) and
// AEAD AES-256-GCM (0x0002).
//
// Device seal key: one HPKE key pair per device. Private form: the KEM's
// 32 byte seed (SealKey.Bytes, a 0600 file on the device). Public form
// SealPub: the KEM's public key, ML-KEM-1024 encapsulation key followed by
// the uncompressed P-384 point (SealPubSize bytes). Fingerprint: sha256 of
// SealPub.
//
// Content: one random 32 byte content key per file version.
//
//	ct  = nonce (12 random bytes) || AES-256-GCM(content key, nonce, plaintext, aad)
//	aad = core deterministic CBOR {1 org, 2 id, 3 path, 4 mode, 5 uid, 6 gid}
//
// SealedFile is {1 id, 2 path, 3 mode, 4 uid, 5 gid, 6 ct}, every key present;
// SealedHash is sha256 of its core deterministic CBOR. It replaces the
// plaintext sha256 for a sealed file: desired.SecretRef.Sealed carries it in
// lowercase hex and the config approval covers it.
//
// Wrap: HPKE base mode, one message, to the device's SealPub:
//
//	info = "admrl-seal-v1" || 0x00 || org || 0x00 || device id || 0x00 || file id
//	aad  = SealedHash
//	wrap = enc (SealEncSize bytes) || HPKE ciphertext of the content key
//
// Delivery: SealedItem {1 file, 2 wrap}; desired.Push key 8 carries the core
// deterministic CBOR list of them (EncodeSealedItems, ParseSealedItems).
//
// org is the organisation id, device the device id, both as the backend
// names them; with the file id each is printable ASCII without spaces, so the
// info string is unambiguous.

// Seal constants.
const (
	// SealDomain starts the HPKE info of a wrap.
	SealDomain = "admrl-seal-v1"
	// SealKeySize is the size of the private form (the KEM seed).
	SealKeySize = 32
	// SealPubSize is the size of SealPub: ML-KEM-1024 encapsulation key and
	// an uncompressed P-384 point.
	SealPubSize = mlkem.EncapsulationKeySize1024 + 97
	// SealEncSize is the size of the HPKE encapsulated key: ML-KEM-1024
	// ciphertext and an uncompressed P-384 point.
	SealEncSize = mlkem.CiphertextSize1024 + 97
	// ContentKeySize is the size of a content key (AES-256).
	ContentKeySize = 32
	// SealNonceSize is the nonce at the start of SealedFile.CT.
	SealNonceSize = 12
	sealTagSize   = 16
	// WrapSize is the size of every wrap.
	WrapSize = SealEncSize + ContentKeySize + sealTagSize
	// MaxSealedContent bounds a file's plaintext (as for clear files).
	MaxSealedContent = 64 << 10
	// MaxSealedCT bounds SealedFile.CT.
	MaxSealedCT = SealNonceSize + MaxSealedContent + sealTagSize
	// MaxSealedPath bounds SealedFile.Path in bytes.
	MaxSealedPath = 1024
	// MaxSealedItems bounds one delivered list.
	MaxSealedItems = 64
	// MaxSealedListSize bounds the encoded list (Push key 8).
	MaxSealedListSize = MaxSealedItems * (MaxSealedCT + WrapSize + 2*MaxSealedPath)
)

// Seal errors. Open, CheckSealed and the codecs return one of them or an
// error wrapping ErrMalformed.
var (
	// ErrSealOpen: the item does not open with this key for this
	// organisation, device and file (wrong key, wrong binding, altered bytes).
	ErrSealOpen = errors.New("orgcontrol: sealed item does not open for this device and file")
	// ErrSealHash: an item has no approved reference, or its path, mode or
	// SealedHash differs from the reference with its id.
	ErrSealHash = errors.New("orgcontrol: sealed item does not match an approved reference")
	// ErrSealMissing: an approved sealed reference has no item.
	ErrSealMissing = errors.New("orgcontrol: sealed reference without an item")
	// ErrSealTooLarge: content, ciphertext or list over its bound.
	ErrSealTooLarge = errors.New("orgcontrol: sealed content too large")
)

var (
	sealKEM  = hpke.MLKEM1024P384()
	sealKDF  = hpke.HKDFSHA384()
	sealAEAD = hpke.AES256GCM()

	sealDec = func() cbor.DecMode {
		m, err := cbor.DecOptions{
			DupMapKey:         cbor.DupMapKeyEnforcedAPF,
			IndefLength:       cbor.IndefLengthForbidden,
			TagsMd:            cbor.TagsForbidden,
			ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
			MaxArrayElements:  MaxSealedItems,
			MaxMapPairs:       16,
			MaxNestedLevels:   4,
			UTF8:              cbor.UTF8RejectInvalid,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

// SealKey is a device's private seal key. It is never printed.
type SealKey struct {
	priv hpke.PrivateKey
	seed []byte
}

// GenerateSealKey makes a seal key from SealKeySize bytes of r (nil:
// crypto/rand).
func GenerateSealKey(r io.Reader) (*SealKey, error) {
	if r == nil {
		r = rand.Reader
	}
	seed := make([]byte, SealKeySize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, fmt.Errorf("orgcontrol: generate seal key: %w", err)
	}
	return ParseSealKey(seed)
}

// ParseSealKey reads the private form (exactly SealKeySize bytes).
func ParseSealKey(b []byte) (*SealKey, error) {
	if len(b) != SealKeySize {
		return nil, malformed("seal key of %d bytes", len(b))
	}
	priv, err := sealKEM.NewPrivateKey(b)
	if err != nil {
		return nil, malformed("seal key: %v", err)
	}
	return &SealKey{priv: priv, seed: append([]byte(nil), b...)}, nil
}

// Bytes is the private form, for a 0600 file.
func (k *SealKey) Bytes() []byte { return append([]byte(nil), k.seed...) }

// Public is SealPub.
func (k *SealKey) Public() []byte { return k.priv.PublicKey().Bytes() }

// Fingerprint is sha256(SealPub).
func (k *SealKey) Fingerprint() [32]byte { return sha256.Sum256(k.Public()) }

// String never prints the key.
func (k *SealKey) String() string { return "orgcontrol.SealKey" }

// GoString never prints the key.
func (k *SealKey) GoString() string { return k.String() }

// SealFingerprint checks that pub is a SealPub and returns sha256(pub).
func SealFingerprint(pub []byte) ([32]byte, error) {
	if _, err := parseSealPub(pub); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(pub), nil
}

func parseSealPub(pub []byte) (hpke.PublicKey, error) {
	if len(pub) != SealPubSize {
		return nil, malformed("seal public key of %d bytes", len(pub))
	}
	pk, err := sealKEM.NewPublicKey(pub)
	if err != nil {
		return nil, malformed("seal public key: %v", err)
	}
	return pk, nil
}

// SealedFile is a sealed secret file: its metadata and the content
// ciphertext. Every key is always present.
type SealedFile struct {
	ID   string `cbor:"1,keyasint"`
	Path string `cbor:"2,keyasint"`
	Mode uint32 `cbor:"3,keyasint"` // permission bits, at most 0o7777
	UID  uint32 `cbor:"4,keyasint"`
	GID  uint32 `cbor:"5,keyasint"`
	CT   []byte `cbor:"6,keyasint"`
}

// SealedItem is one sealed file with the wrap of its content key for one
// device.
type SealedItem struct {
	File SealedFile `cbor:"1,keyasint"`
	Wrap []byte     `cbor:"2,keyasint"`
}

// sealAAD is the AES-GCM additional data of the content.
type sealAAD struct {
	Org  string `cbor:"1,keyasint"`
	ID   string `cbor:"2,keyasint"`
	Path string `cbor:"3,keyasint"`
	Mode uint32 `cbor:"4,keyasint"`
	UID  uint32 `cbor:"5,keyasint"`
	GID  uint32 `cbor:"6,keyasint"`
}

// checkMeta checks the metadata of f (not CT).
func checkMeta(f *SealedFile) error {
	switch {
	case !plain(f.ID, MaxID):
		return malformed("sealed file id %q", f.ID)
	case len(f.Path) == 0 || len(f.Path) > MaxSealedPath || f.Path[0] != '/' ||
		strings.IndexByte(f.Path, 0) >= 0 || !utf8.ValidString(f.Path):
		return malformed("sealed file path")
	case f.Mode > 0o7777:
		return malformed("sealed file mode %o", f.Mode)
	}
	return nil
}

func checkFile(f *SealedFile) error {
	if err := checkMeta(f); err != nil {
		return err
	}
	if len(f.CT) > MaxSealedCT {
		return fmt.Errorf("%w: ciphertext of %d bytes", ErrSealTooLarge, len(f.CT))
	}
	if len(f.CT) < SealNonceSize+sealTagSize {
		return malformed("sealed file ciphertext of %d bytes", len(f.CT))
	}
	return nil
}

func contentAAD(org string, f *SealedFile) ([]byte, error) {
	if !plain(org, MaxID) {
		return nil, malformed("org %q", org)
	}
	b, err := encMode.Marshal(sealAAD{org, f.ID, f.Path, f.Mode, f.UID, f.GID})
	if err != nil {
		return nil, malformed("sealed file aad: %v", err)
	}
	return b, nil
}

func wrapInfo(org, device, fileID string) ([]byte, error) {
	if !plain(org, MaxID) || !plain(device, MaxDeviceID) || !plain(fileID, MaxID) {
		return nil, malformed("wrap binding")
	}
	return []byte(SealDomain + "\x00" + org + "\x00" + device + "\x00" + fileID), nil
}

// SealContent encrypts plaintext for the file meta (CT empty) of org with a
// fresh content key and nonce: ContentKeySize then SealNonceSize bytes of r
// (nil: crypto/rand). It returns the sealed file and the content key, which
// Wrap wraps for each device.
func SealContent(r io.Reader, org string, meta SealedFile, plaintext []byte) (SealedFile, []byte, error) {
	if len(plaintext) > MaxSealedContent {
		return SealedFile{}, nil, fmt.Errorf("%w: %d bytes", ErrSealTooLarge, len(plaintext))
	}
	if meta.CT != nil {
		return SealedFile{}, nil, malformed("meta carries a ciphertext")
	}
	if err := checkMeta(&meta); err != nil {
		return SealedFile{}, nil, err
	}
	aad, err := contentAAD(org, &meta)
	if err != nil {
		return SealedFile{}, nil, err
	}
	if r == nil {
		r = rand.Reader
	}
	rnd := make([]byte, ContentKeySize+SealNonceSize)
	if _, err := io.ReadFull(r, rnd); err != nil {
		return SealedFile{}, nil, fmt.Errorf("orgcontrol: seal content: %w", err)
	}
	key, nonce := rnd[:ContentKeySize], rnd[ContentKeySize:]
	gcm, err := contentGCM(key)
	if err != nil {
		return SealedFile{}, nil, err
	}
	meta.CT = gcm.Seal(append([]byte(nil), nonce...), nonce, plaintext, aad)
	return meta, key, nil
}

func contentGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("orgcontrol: content key: %w", err)
	}
	return cipher.NewGCM(block)
}

// SealedHash is sha256 of the core deterministic CBOR of f.
func SealedHash(f *SealedFile) ([32]byte, error) {
	if err := checkFile(f); err != nil {
		return [32]byte{}, err
	}
	b, err := encMode.Marshal(f)
	if err != nil {
		return [32]byte{}, malformed("sealed file: %v", err)
	}
	return sha256.Sum256(b), nil
}

// SealedHashHex is SealedHash in lowercase hex, as desired.SecretRef.Sealed
// and container.SecretFileStatus.SHA256 carry it.
func SealedHashHex(f *SealedFile) (string, error) {
	h, err := SealedHash(f)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h[:]), nil
}

// Wrap wraps contentKey to the device's SealPub pub for the file fileID of
// org whose SealedHash is sealedHash. The HPKE randomness comes from the
// standard library (testing/cryptotest.SetGlobalRandom fixes it in tests).
func Wrap(pub []byte, org, device, fileID string, sealedHash [32]byte, contentKey []byte) ([]byte, error) {
	if len(contentKey) != ContentKeySize {
		return nil, malformed("content key of %d bytes", len(contentKey))
	}
	info, err := wrapInfo(org, device, fileID)
	if err != nil {
		return nil, err
	}
	pk, err := parseSealPub(pub)
	if err != nil {
		return nil, err
	}
	enc, s, err := hpke.NewSender(pk, sealKDF, sealAEAD, info)
	if err != nil {
		return nil, fmt.Errorf("orgcontrol: wrap: %w", err)
	}
	ct, err := s.Seal(sealedHash[:], contentKey)
	if err != nil {
		return nil, fmt.Errorf("orgcontrol: wrap: %w", err)
	}
	return append(enc, ct...), nil
}

// Open returns the plaintext of item for device of org with key k. Errors:
// ErrMalformed or ErrSealTooLarge for a bad shape, ErrSealOpen when the wrap
// or the content does not open.
func Open(k *SealKey, org, device string, item *SealedItem) ([]byte, error) {
	if err := checkItem(item); err != nil {
		return nil, err
	}
	h, err := SealedHash(&item.File)
	if err != nil {
		return nil, err
	}
	info, err := wrapInfo(org, device, item.File.ID)
	if err != nil {
		return nil, err
	}
	aad, err := contentAAD(org, &item.File)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(item.Wrap[:SealEncSize], k.priv, sealKDF, sealAEAD, info)
	if err != nil {
		return nil, ErrSealOpen
	}
	key, err := r.Open(h[:], item.Wrap[SealEncSize:])
	if err != nil || len(key) != ContentKeySize {
		return nil, ErrSealOpen
	}
	gcm, err := contentGCM(key)
	if err != nil {
		return nil, ErrSealOpen
	}
	ct := item.File.CT
	pt, err := gcm.Open(nil, ct[:SealNonceSize], ct[SealNonceSize:], aad)
	if err != nil {
		return nil, ErrSealOpen
	}
	return pt, nil
}

func checkItem(it *SealedItem) error {
	if err := checkFile(&it.File); err != nil {
		return err
	}
	if len(it.Wrap) != WrapSize {
		return malformed("wrap of %d bytes", len(it.Wrap))
	}
	return nil
}

func checkItems(items []SealedItem) error {
	if len(items) > MaxSealedItems {
		return fmt.Errorf("%w: %d items", ErrSealTooLarge, len(items))
	}
	if len(items) == 0 {
		return malformed("no sealed items")
	}
	ids := make(map[string]bool, len(items))
	for i := range items {
		if err := checkItem(&items[i]); err != nil {
			return err
		}
		if ids[items[i].File.ID] {
			return malformed("sealed file id %q twice", items[i].File.ID)
		}
		ids[items[i].File.ID] = true
	}
	return nil
}

// EncodeSealedItems is the core deterministic CBOR of items (1..MaxSealedItems
// items, unique file ids), the value of desired.Push.Sealed.
func EncodeSealedItems(items []SealedItem) ([]byte, error) {
	if err := checkItems(items); err != nil {
		return nil, err
	}
	b, err := encMode.Marshal(items)
	if err != nil {
		return nil, malformed("sealed items: %v", err)
	}
	return b, nil
}

// ParseSealedItems decodes desired.Push.Sealed strictly: at most
// MaxSealedListSize bytes, core deterministic CBOR, no unknown keys,
// 1..MaxSealedItems items of valid shape with unique file ids. It does not
// open anything.
func ParseSealedItems(b []byte) ([]SealedItem, error) {
	if len(b) > MaxSealedListSize {
		return nil, fmt.Errorf("%w: list of %d bytes", ErrSealTooLarge, len(b))
	}
	var items []SealedItem
	if err := parseCBORWith(sealDec, b, &items); err != nil {
		return nil, err
	}
	if err := checkItems(items); err != nil {
		return nil, err
	}
	return items, nil
}

// CheckSealed checks delivered items against the refs of the approved
// bundle: every sealed ref (Sealed set) has exactly one item with the same
// id, path, mode and SealedHash, and every item has such a ref. Refs without
// Sealed (clear files) need no item. ErrSealMissing for a ref without an
// item, ErrSealHash for an item without a matching ref, ErrMalformed for a
// sealed ref that also carries a plaintext sha256, a sealed hash that is not
// 64 lowercase hex digits, or two refs with one id or path.
func CheckSealed(refs []desired.SecretRef, items []SealedItem) error {
	byID := map[string]*desired.SecretRef{}
	paths := map[string]bool{}
	for i := range refs {
		r := &refs[i]
		if paths[r.Path] {
			return malformed("secret path %q twice", r.Path)
		}
		paths[r.Path] = true
		if r.Sealed == "" {
			continue
		}
		if r.SHA256 != "" || !lowerHex32(r.Sealed) {
			return malformed("sealed ref %q", r.ID)
		}
		if byID[r.ID] != nil {
			return malformed("sealed ref id %q twice", r.ID)
		}
		byID[r.ID] = r
	}
	seen := map[string]bool{}
	for i := range items {
		f := &items[i].File
		r := byID[f.ID]
		if r == nil || seen[f.ID] || r.Path != f.Path || r.Mode != f.Mode {
			return ErrSealHash
		}
		h, err := SealedHashHex(f)
		if err != nil {
			return err
		}
		if h != r.Sealed {
			return ErrSealHash
		}
		seen[f.ID] = true
	}
	if len(seen) != len(byID) {
		return ErrSealMissing
	}
	return nil
}

func lowerHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
