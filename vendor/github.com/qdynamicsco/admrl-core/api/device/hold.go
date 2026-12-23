package device

import "encoding/json"

// ReasonWorkloadHold is the refusal reason while a service holds updates
// (container.Service.UpdateHold): of a reboot or shutdown (ControlRefusal)
// and of a rollback (RollbackReply). A forced request is not refused.
const ReasonWorkloadHold = "workload_hold"

// ControlRefused is ControlRefusal.Status.
const ControlRefused = "refused"

// ControlRefusal is the device's JSON reply, in place of "ok", to a reboot or
// shutdown it did not run.
type ControlRefusal struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
	// Detail names the service and what it said it is doing.
	Detail string `json:"detail,omitempty"`
}

// ParseControlRefusal reads a device.control reply; ok is false for every
// reply that is not a refusal ("ok", empty, an approval refusal's text).
func ParseControlRefusal(reply []byte) (r ControlRefusal, ok bool) {
	if json.Unmarshal(reply, &r) != nil || r.Status != ControlRefused || r.Reason == "" {
		return ControlRefusal{}, false
	}
	return r, true
}
