// Rescue contracts are intentionally distinct from customer grant and signal.
package rescue

import (
	s "github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue/signal"
	g "github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
)

type Grant = g.Grant
type SignedGrant = g.SignedGrant
type Issuer = g.Issuer
type TrustStore = g.TrustStore
type Paths = g.Paths
type Limits = g.Limits
type ICEServer = g.ICEServer
type TransportParams = g.TransportParams
type ICEInfo = s.ICEInfo
type Signaler = s.Signaler
type Frame = s.Frame
type Side = s.Side

const (
	ScopeRescue = g.ScopeRescue
	SideClient  = s.SideClient
	SideDevice  = s.SideDevice
	TPkt        = s.TPkt
)

var (
	NewIssuer       = g.NewIssuer
	NewTrustStore   = g.NewTrustStore
	NewNATS         = s.NewNATS
	NewMemPair      = s.NewMemPair
	Marshal         = g.Marshal
	Unmarshal       = g.Unmarshal
	UnmarshalStrict = g.UnmarshalStrict
)
