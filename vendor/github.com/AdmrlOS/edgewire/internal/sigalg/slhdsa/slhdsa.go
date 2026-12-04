// Copied unchanged from github.com/qdynamicsco/admrl-core sigverify/slhdsa at
// commit a615306 (same authors); keep the two copies identical.

// Package slhdsa verifies SLH-DSA-SHA2-192s signatures (FIPS 205, pure
// variant, empty context). It holds no key generation or signing code.
//
// Section and algorithm numbers in comments refer to FIPS 205.
package slhdsa

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
)

// SLH-DSA-SHA2-192s parameters (table 2).
const (
	n    = 24
	h    = 63
	d    = 7
	hp   = 9 // h'
	a    = 14
	k    = 17
	lgw  = 4
	w    = 1 << lgw
	m    = 39
	len1 = 8 * n / lgw // 48
	len2 = 3
	wlen = len1 + len2 // len = 51

	forsSigSize = k * (1 + a) * n
	xmssSigSize = (hp + wlen) * n

	// PublicKeySize is PK.seed || PK.root.
	PublicKeySize = 2 * n
	// SignatureSize is R || SIG_FORS || SIG_HT (16,224 bytes).
	SignatureSize = n + forsSigSize + d*xmssSigSize
)

// Address types (section 4.2).
const (
	wotsHash  = 0
	wotsPK    = 1
	tree      = 2
	forsTree  = 3
	forsRoots = 4
)

// adrs is the 22-byte compressed address ADRSc of section 11.2: layer (1),
// tree (8), type (1), key pair (4), chain or tree height (4), hash or tree
// index (4). The SHA2 functions only ever see this form.
type adrs [22]byte

func (x *adrs) setLayer(l uint32)      { x[0] = byte(l) }
func (x *adrs) setTree(t uint64)       { binary.BigEndian.PutUint64(x[1:9], t) }
func (x *adrs) setKeyPair(i uint32)    { binary.BigEndian.PutUint32(x[10:14], i) }
func (x *adrs) keyPair() uint32        { return binary.BigEndian.Uint32(x[10:14]) }
func (x *adrs) setChain(i uint32)      { binary.BigEndian.PutUint32(x[14:18], i) }
func (x *adrs) setHeight(i uint32)     { binary.BigEndian.PutUint32(x[14:18], i) }
func (x *adrs) setHash(i uint32)       { binary.BigEndian.PutUint32(x[18:22], i) }
func (x *adrs) setIndex(i uint32)      { binary.BigEndian.PutUint32(x[18:22], i) }
func (x *adrs) index() uint32          { return binary.BigEndian.Uint32(x[18:22]) }
func (x *adrs) setTypeAndClear(t byte) { x[9] = t; clear(x[10:]) }

// hasher holds PK.seed and the scratch buffers of F, H and T_l.
type hasher struct {
	f [64 + 22 + n]byte    // PK.seed || 0^(64-n) || ADRSc || M1
	h [128 + 22 + 2*n]byte // PK.seed || 0^(128-n) || ADRSc || M2
}

func newHasher(seed []byte) *hasher {
	var s hasher
	copy(s.f[:], seed)
	copy(s.h[:], seed)
	return &s
}

// F is Trunc_n(SHA-256(PK.seed || toByte(0, 64-n) || ADRSc || M1)).
func (s *hasher) F(x *adrs, m1, out []byte) {
	copy(s.f[64:], x[:])
	copy(s.f[64+22:], m1)
	sum := sha256.Sum256(s.f[:])
	copy(out, sum[:n])
}

// H is Trunc_n(SHA-512(PK.seed || toByte(0, 128-n) || ADRSc || l || r)).
func (s *hasher) H(x *adrs, l, r, out []byte) {
	copy(s.h[128:], x[:])
	copy(s.h[128+22:], l)
	copy(s.h[128+22+n:], r)
	sum := sha512.Sum512(s.h[:])
	copy(out, sum[:n])
}

// T is T_l: Trunc_n(SHA-512(PK.seed || toByte(0, 128-n) || ADRSc || M_l)).
func (s *hasher) T(x *adrs, ml, out []byte) {
	d := sha512.New()
	d.Write(s.h[:128])
	d.Write(x[:])
	d.Write(ml)
	copy(out, d.Sum(nil)[:n])
}

// hmsg is H_msg: MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M), m).
func hmsg(r, seed, root []byte, msg ...[]byte) [m]byte {
	d := sha512.New()
	d.Write(r)
	d.Write(seed)
	d.Write(root)
	for _, p := range msg {
		d.Write(p)
	}
	var mgfSeed []byte
	mgfSeed = append(append(append(mgfSeed, r...), seed...), d.Sum(nil)...)
	// m <= 64, so MGF1 needs only counter 0.
	sum := sha512.Sum512(append(mgfSeed, 0, 0, 0, 0))
	var out [m]byte
	copy(out[:], sum[:])
	return out
}

// base2b is algorithm 4: out base-2^b digits of x, most significant first.
func base2b(x []byte, b uint, out []uint32) {
	var in, bits int
	var total uint32
	for i := range out {
		for bits < int(b) {
			total = total<<8 | uint32(x[in])
			in++
			bits += 8
		}
		bits -= int(b)
		out[i] = (total >> uint(bits)) & (1<<b - 1)
		total &= 1<<uint(bits) - 1
	}
}

// chain is algorithm 5.
func (s *hasher) chain(x []byte, i, steps uint32, ad *adrs, out []byte) {
	copy(out, x)
	for j := i; j < i+steps; j++ {
		ad.setHash(j)
		s.F(ad, out, out)
	}
}

// wotsPKFromSig is algorithm 8.
func (s *hasher) wotsPKFromSig(sig, msg []byte, ad *adrs, out []byte) {
	var digits [wlen]uint32
	base2b(msg, lgw, digits[:len1])
	var csum uint32
	for _, v := range digits[:len1] {
		csum += w - 1 - v
	}
	csum <<= (8 - (len2*lgw)%8) % 8
	base2b([]byte{byte(csum >> 8), byte(csum)}, lgw, digits[len1:])
	var tmp [wlen * n]byte
	for i := range wlen {
		ad.setChain(uint32(i))
		s.chain(sig[i*n:(i+1)*n], digits[i], w-1-digits[i], ad, tmp[i*n:(i+1)*n])
	}
	pkAd := *ad
	pkAd.setTypeAndClear(wotsPK)
	pkAd.setKeyPair(ad.keyPair())
	s.T(&pkAd, tmp[:], out)
}

// climb walks an authentication path from leaf node (height 0, index idx at
// ad's current tree index) up height levels. Shared by algorithms 11 and 17.
func (s *hasher) climb(node []byte, idx uint32, auth []byte, height int, ad *adrs) {
	for j := range height {
		ad.setHeight(uint32(j + 1))
		if (idx>>uint(j))&1 == 0 {
			ad.setIndex(ad.index() / 2)
			s.H(ad, node, auth[j*n:(j+1)*n], node)
		} else {
			ad.setIndex((ad.index() - 1) / 2)
			s.H(ad, auth[j*n:(j+1)*n], node, node)
		}
	}
}

// xmssPKFromSig is algorithm 11.
func (s *hasher) xmssPKFromSig(idx uint32, sig, msg []byte, ad *adrs, out []byte) {
	ad.setTypeAndClear(wotsHash)
	ad.setKeyPair(idx)
	var node [n]byte
	s.wotsPKFromSig(sig[:wlen*n], msg, ad, node[:])
	ad.setTypeAndClear(tree)
	ad.setIndex(idx)
	s.climb(node[:], idx, sig[wlen*n:], hp, ad)
	copy(out, node[:])
}

// htVerify is algorithm 13.
func (s *hasher) htVerify(msg, sig []byte, idxTree uint64, idxLeaf uint32, root []byte) bool {
	var ad adrs
	ad.setTree(idxTree)
	var node [n]byte
	s.xmssPKFromSig(idxLeaf, sig[:xmssSigSize], msg, &ad, node[:])
	for j := 1; j < d; j++ {
		idxLeaf = uint32(idxTree & (1<<hp - 1))
		idxTree >>= hp
		ad.setLayer(uint32(j))
		ad.setTree(idxTree)
		s.xmssPKFromSig(idxLeaf, sig[j*xmssSigSize:(j+1)*xmssSigSize], node[:], &ad, node[:])
	}
	return bytes.Equal(node[:], root)
}

// forsPKFromSig is algorithm 17.
func (s *hasher) forsPKFromSig(sig, md []byte, ad *adrs, out []byte) {
	var indices [k]uint32
	base2b(md, a, indices[:])
	var roots [k * n]byte
	for i := range k {
		part := sig[i*(a+1)*n : (i+1)*(a+1)*n]
		node := roots[i*n : (i+1)*n]
		ad.setHeight(0)
		ad.setIndex(uint32(i)<<a + indices[i])
		s.F(ad, part[:n], node)
		s.climb(node, indices[i], part[n:], a, ad)
	}
	pkAd := *ad
	pkAd.setTypeAndClear(forsRoots)
	pkAd.setKeyPair(ad.keyPair())
	s.T(&pkAd, roots[:], out)
}

// verifyInternal is algorithm 20 over the already-formatted message parts.
func verifyInternal(pk, sig []byte, msg ...[]byte) bool {
	if len(pk) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	seed, root := pk[:n], pk[n:]
	r := sig[:n]
	sigFors := sig[n : n+forsSigSize]
	sigHT := sig[n+forsSigSize:]
	digest := hmsg(r, seed, root, msg...)
	const mdLen = (k*a + 7) / 8       // 30
	const treeLen = (h - h/d + 7) / 8 // 7
	const leafLen = (h/d + 7) / 8     // 2
	md := digest[:mdLen]
	var t [8]byte
	copy(t[8-treeLen:], digest[mdLen:mdLen+treeLen])
	idxTree := binary.BigEndian.Uint64(t[:]) & (1<<(h-h/d) - 1)
	idxLeaf := uint32(binary.BigEndian.Uint16(digest[mdLen+treeLen:mdLen+treeLen+leafLen])) & (1<<(h/d) - 1)

	s := newHasher(seed)
	var ad adrs
	ad.setTree(idxTree)
	ad.setTypeAndClear(forsTree)
	ad.setKeyPair(idxLeaf)
	var forsPK [n]byte
	s.forsPKFromSig(sigFors, md, &ad, forsPK[:])
	return s.htVerify(forsPK[:], sigHT, idxTree, idxLeaf, root)
}

// Verify reports whether sig is a valid SLH-DSA-SHA2-192s signature of msg
// under the public key pk, with an empty context (algorithm 24). Wrong key or
// signature sizes return false.
func Verify(pk, msg, sig []byte) bool {
	return verifyInternal(pk, sig, []byte{0, 0}, msg)
}

// verifyContext is algorithm 24 with a context string (tests only).
func verifyContext(pk, msg, ctx, sig []byte) bool {
	if len(ctx) > 255 {
		return false
	}
	return verifyInternal(pk, sig, []byte{0, byte(len(ctx))}, ctx, msg)
}
