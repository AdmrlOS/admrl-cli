package session

import "fmt"

// cauchyCoder is systematic: identity source rows and disjoint Cauchy parity
// rows. Every square submatrix is invertible, so any k of k+m shards suffice.
type cauchyCoder struct {
	k, m int
	rows [][]byte
}

func newCauchy(k, m int) (*cauchyCoder, error) {
	if k < 1 || k > 64 || m < 1 || m > 64 {
		return nil, fmt.Errorf("session: cauchy k,m outside 1..64")
	}
	c := &cauchyCoder{k: k, m: m, rows: make([][]byte, m)}
	for r := range c.rows {
		c.rows[r] = make([]byte, k)
		for j := range c.rows[r] {
			c.rows[r][j] = gfInv(byte(r) ^ byte(64+j))
		}
	}
	return c, nil
}
func (c *cauchyCoder) Parity() int { return c.m }
func (c *cauchyCoder) Encode(data [][]byte) ([][]byte, error) {
	if len(data) != c.k {
		return nil, fmt.Errorf("session: cauchy shard count")
	}
	n := len(data[0])
	for _, d := range data {
		if len(d) != n {
			return nil, fmt.Errorf("session: cauchy unequal shards")
		}
	}
	p := make([][]byte, c.m)
	for r := range p {
		p[r] = make([]byte, n)
		for i, d := range data {
			for j, b := range d {
				p[r][j] ^= gfMul(c.rows[r][i], b)
			}
		}
	}
	return p, nil
}
func (c *cauchyCoder) Reconstruct(data, parity [][]byte) error {
	if len(data) != c.k || len(parity) != c.m {
		return fmt.Errorf("session: cauchy shard count")
	}
	var missing []int
	n := -1
	for i, d := range data {
		if d == nil {
			missing = append(missing, i)
		} else if n < 0 {
			n = len(d)
		} else if n != len(d) {
			return fmt.Errorf("session: cauchy unequal shards")
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var a, b [][]byte
	for r, p := range parity {
		if p == nil {
			continue
		}
		if n < 0 {
			n = len(p)
		}
		if len(p) != n {
			return fmt.Errorf("session: cauchy unequal shards")
		}
		row := make([]byte, len(missing))
		for j, i := range missing {
			row[j] = c.rows[r][i]
		}
		rhs := append([]byte(nil), p...)
		for i, d := range data {
			if d != nil {
				for j, v := range d {
					rhs[j] ^= gfMul(c.rows[r][i], v)
				}
			}
		}
		a = append(a, row)
		b = append(b, rhs)
		if len(a) == len(missing) {
			break
		}
	}
	if len(a) < len(missing) {
		return ErrUnrecoverable
	}
	solved, err := gfSolve(a, b, len(missing))
	if err != nil {
		return err
	}
	for j, i := range missing {
		data[i] = solved[j]
	}
	return nil
}
