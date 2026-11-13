package session

func burstResidualTable(p, meanBurst float64, k, maxM int) []float64 {
	type state struct{ prob, mass float64 }
	n := k + maxM
	cur := make([][2]state, n+1)
	next := make([][2]state, n+1)
	cur[0][0].prob = 1 - p
	cur[0][1].prob = p
	enter := min(1, p/((1-p)*meanBurst))
	leave := 1 / meanBurst
	result := make([]float64, maxM+1)
	for pos := 0; pos < n; pos++ {
		clear(next)
		for count := 0; count <= pos; count++ {
			for bad := 0; bad < 2; bad++ {
				s := cur[count][bad]
				lost := count + bad
				mass := s.mass
				if pos < k && bad == 1 {
					mass += s.prob
				}
				good := 1 - enter
				if bad == 1 {
					good = leave
				}
				next[lost][0].prob += s.prob * good
				next[lost][0].mass += mass * good
				next[lost][1].prob += s.prob * (1 - good)
				next[lost][1].mass += mass * (1 - good)
			}
		}
		cur, next = next, cur
		m := pos + 1 - k
		if m >= 0 {
			for count := m + 1; count <= pos+1; count++ {
				result[m] += (cur[count][0].mass + cur[count][1].mass) / float64(k)
			}
		}
	}
	return result
}
