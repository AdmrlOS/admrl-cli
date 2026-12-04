package session

import "crypto/subtle"

// GF(256), primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d).
var gfExp [510]byte
var gfLog [256]int

// gfMulTable is the full GF(256) product table (64 KiB). One indexed load per
// byte replaces the branch and two log/exp lookups of the scalar form.
var gfMulTable [256][256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = i
		x <<= 1
		if x&256 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < len(gfExp); i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			gfMulTable[a][b] = gfExp[gfLog[a]+gfLog[b]]
		}
	}
}
func gfMul(a, b byte) byte { return gfMulTable[a][b] }

// gfMulAdd sets dst[i] ^= c*src[i]; dst must be at least len(src).
func gfMulAdd(dst, src []byte, c byte) {
	dst = dst[:len(src)]
	switch c {
	case 0:
		return
	case 1:
		subtle.XORBytes(dst, dst, src)
		return
	}
	t := &gfMulTable[c]
	for i, b := range src {
		dst[i] ^= t[b]
	}
}

// gfScale sets v[i] = c*v[i].
func gfScale(v []byte, c byte) {
	if c == 1 {
		return
	}
	t := &gfMulTable[c]
	for i, b := range v {
		v[i] = t[b]
	}
}
func gfInv(a byte) byte {
	if a == 0 {
		panic("inverse of zero")
	}
	return gfExp[255-gfLog[a]]
}

// gfSolve reduces an augmented coefficient/symbol matrix. Inputs are owned by
// the caller. Rank deficiency is not corruption: wait for another repair.
func gfSolve(a, b [][]byte, n int) ([][]byte, error) {
	row := 0
	for col := 0; col < n; col++ {
		pivot := row
		for pivot < len(a) && a[pivot][col] == 0 {
			pivot++
		}
		if pivot == len(a) {
			return nil, ErrUnrecoverable
		}
		a[row], a[pivot] = a[pivot], a[row]
		b[row], b[pivot] = b[pivot], b[row]
		inv := gfInv(a[row][col])
		gfScale(a[row][col:n], inv)
		gfScale(b[row], inv)
		for i := range a {
			if i == row {
				continue
			}
			f := a[i][col]
			if f == 0 {
				continue
			}
			gfMulAdd(a[i][col:n], a[row][col:n], f)
			gfMulAdd(b[i], b[row], f)
		}
		row++
	}
	return b[:n], nil
}
