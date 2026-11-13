// Package sessionpolicy defines the internal boundary between session mechanics and authorization.
package sessionpolicy

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"time"
)

// Credential preserves the original wire envelope; the engine never decodes its payload.
type Credential struct {
	KID      string `cbor:"kid" json:"kid"`
	Grant    []byte `cbor:"grant" json:"grant"`
	SigEd    []byte `cbor:"sig_ed25519" json:"sig_ed25519"`
	SigMLDSA []byte `cbor:"sig_mldsa65" json:"sig_mldsa65"`
}
type Params struct {
	MaxIdleTimeout     time.Duration
	KeepAlive          time.Duration
	StreamWindowInit   uint64
	StreamWindowMax    uint64
	ConnWindowMax      uint64
	MaxIncomingStreams int64
	Mbps               int
}

// Snapshot contains only authenticated engine inputs, not tenancy or application policy.
type Snapshot struct {
	IssuerKID            string
	IssuerPub            identity.PublicKey
	SID                  string
	Rev                  uint64
	ClientPub, DevicePub identity.PublicKey
	Transcript           []byte
	Targets              []string
	NBF, EXP             int64
	Params               Params
}
type Change string

const (
	Renewal Change = "renewal"
	Upgrade Change = "upgrade"
	Shrink  Change = "shrink"
)

func (c Change) String() string { return string(c) }

// Authority owns credential verification and successor state. Check never commits;
// Accept commits only after verification and acceptance by the remote endpoint.
type Authority interface {
	Initial() (Snapshot, error)
	Check(Credential, time.Time) (Snapshot, error)
	Accept(Credential, time.Time) (Snapshot, Change, []string, error)
}
