package session

func (r *fecRx) rawLoss() {
	if r.rawRun == 0 {
		r.stats.LossRuns++
	}
	r.rawRun++
	r.stats.MaxBurst = max(r.stats.MaxBurst, r.rawRun)
}
