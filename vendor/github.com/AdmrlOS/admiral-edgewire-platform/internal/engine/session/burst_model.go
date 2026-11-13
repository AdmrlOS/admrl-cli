package session

// burstResidual evaluates the expected missing-source fraction for a
// systematic block over a stationary two-state Gilbert-Elliott channel.
// State probability carries both total erasures and erased-source mass.
func burstResidual(p, meanBurst float64, k, m int) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	if meanBurst <= 1 {
		return mdsResidual(p, k, m)
	}
	enter := min(1, p/((1-p)*meanBurst))
	leave := 1 / meanBurst
	type state struct{ prob, mass float64 }
	n := k + m
	cur := make([][2]state, n+1)
	cur[0][0].prob = 1 - p
	cur[0][1].prob = p
	for pos := 0; pos < n; pos++ {
		next := make([][2]state, n+1)
		for count := 0; count <= pos; count++ {
			for bad := 0; bad < 2; bad++ {
				s := cur[count][bad]
				lost := count + bad
				mass := s.mass
				if pos < k && bad == 1 {
					mass += s.prob
				}
				stay := 1 - enter
				if bad == 1 {
					stay = leave
				}
				next[lost][0].prob += s.prob * stay
				next[lost][0].mass += mass * stay
				next[lost][1].prob += s.prob * (1 - stay)
				next[lost][1].mass += mass * (1 - stay)
			}
		}
		cur = next
	}
	residual := 0.0
	for i := m + 1; i <= n; i++ {
		residual += cur[i][0].mass + cur[i][1].mass
	}
	return residual / float64(k)
}
