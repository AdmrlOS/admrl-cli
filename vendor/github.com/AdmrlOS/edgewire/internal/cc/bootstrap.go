package cc

// AdmissionEstablished distinguishes a full-pipe measurement from an
// application-limited delivery rate. The latter must never gate startup video.
func (e *Estimate) AdmissionEstablished() bool { return e.established.Load() }

// BootstrapRate permits four initial windows per initial RTT, ahead of bulk.
// It is a bounded acquisition allowance, not a claimed link capacity.
func (e *Estimate) BootstrapRate() int64 { return max(1, e.bootstrap.Load()) }
