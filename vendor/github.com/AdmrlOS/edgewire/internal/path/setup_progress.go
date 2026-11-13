package path

import "github.com/pion/ice/v4"

// SetupProgress observes gathering and validity without changing selection.
func (p *ICEPath) SetupProgress() (gathered, valid bool) {
	state, err := p.agent.GetGatheringState()
	gathered = err == nil && state == ice.GatheringStateComplete
	for _, pair := range p.agent.GetCandidatePairsStats() {
		if pair.State == ice.CandidatePairStateSucceeded {
			valid = true
			break
		}
	}
	return
}
