package rescue

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/transportcfg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
)

func EngineKey(k *identity.Keypair) (*identity.Keypair, error) { return k, nil }
func Servers(in []grant.ICEServer) []transportcfg.ICEServer {
	out := make([]transportcfg.ICEServer, len(in))
	for i, v := range in {
		out[i] = transportcfg.ICEServer{URLs: v.URLs, Username: v.Username, Credential: v.Credential}
	}
	return out
}
func Credential(s grant.SignedGrant) sessionpolicy.Credential {
	return sessionpolicy.Credential{KID: s.KID, Grant: s.Grant, SigEd: s.SigEd, SigMLDSA: s.SigMLDSA}
}
