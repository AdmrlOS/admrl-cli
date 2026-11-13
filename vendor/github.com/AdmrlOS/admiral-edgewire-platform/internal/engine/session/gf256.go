package session

// GF(256), primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d).
var gfExp [510]byte
var gfLog [256]int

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
}
func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[gfLog[a]+gfLog[b]]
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
		for j := col; j < n; j++ {
			a[row][j] = gfMul(a[row][j], inv)
		}
		for j := range b[row] {
			b[row][j] = gfMul(b[row][j], inv)
		}
		for i := range a {
			if i == row {
				continue
			}
			f := a[i][col]
			if f == 0 {
				continue
			}
			for j := col; j < n; j++ {
				a[i][j] ^= gfMul(f, a[row][j])
			}
			for j := range b[i] {
				b[i][j] ^= gfMul(f, b[row][j])
			}
		}
		row++
	}
	return b[:n], nil
}
