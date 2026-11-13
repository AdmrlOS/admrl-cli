// Package signal is private Admiral inter-repository plumbing.
package signal

import impl "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"

type ICEInfo = impl.ICEInfo
type OpenReply = impl.OpenReply
type Service = impl.Service
type Frame = impl.Frame
type Signaler = impl.Signaler
type Side = impl.Side
type NATS = impl.NATS

var NewNATS = impl.NewNATS
var NewMemPair = impl.NewMemPair
var Subjects = impl.Subjects

const (
	SideClient = impl.SideClient
	SideDevice = impl.SideDevice
	TCand      = impl.TCand
	TRestart   = impl.TRestart
	TEOF       = impl.TEOF
)
