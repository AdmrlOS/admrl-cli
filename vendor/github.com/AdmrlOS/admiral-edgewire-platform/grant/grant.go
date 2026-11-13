// Package grant is private Admiral inter-repository plumbing.
package grant

import impl "github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"

type Grant = impl.Grant
type SignedGrant = impl.SignedGrant
type Issuer = impl.Issuer
type TrustStore = impl.TrustStore
type TrustedKey = impl.TrustedKey
type TrustEntry = impl.TrustEntry
type TrustConfig = impl.TrustConfig
type ICEServer = impl.ICEServer
type Paths = impl.Paths
type Limits = impl.Limits
type Liveness = impl.Liveness
type TransportParams = impl.TransportParams
type Params = impl.Params
type Tracker = impl.Tracker
type Change = impl.Change

var NewIssuer = impl.NewIssuer
var NewTrustStore = impl.NewTrustStore
var NewTrustEntry = impl.NewTrustEntry
var ParseTrustJSON = impl.ParseTrustJSON
var ParseTrustConfig = impl.ParseTrustConfig
var LoadTrustFile = impl.LoadTrustFile
var Marshal = impl.Marshal
var Unmarshal = impl.Unmarshal
var UnmarshalStrict = impl.UnmarshalStrict
var KID = impl.KID
var NewSID = impl.NewSID
var ValidSID = impl.ValidSID
var ValidUUID = impl.ValidUUID
var ValidPrincipal = impl.ValidPrincipal
var ValidTargetName = impl.ValidTargetName
var NewTracker = impl.NewTracker
var RestoreTracker = impl.RestoreTracker
var Resolve = impl.Resolve
var ResolveWith = impl.ResolveWith
var DecodeSigned = impl.DecodeSigned
var DecodeStructure = impl.DecodeStructure
var PeekVersion = impl.PeekVersion
var SignedBytes = impl.SignedBytes
var SortTargets = impl.SortTargets

const (
	Domain                     = impl.Domain
	Version                    = impl.Version
	ApplicationWorkloadForward = impl.ApplicationWorkloadForward
	ScopeStandard              = impl.ScopeStandard
	MaxLifetime                = impl.MaxLifetime
	MaxSkew                    = impl.MaxSkew
	MaxTargets                 = impl.MaxTargets
	MaxUpgrades                = impl.MaxUpgrades
	MaxICEServers              = impl.MaxICEServers
	MaxStreams                 = impl.MaxStreams
	DefaultStreams             = impl.DefaultStreams
	PresetDefault              = impl.PresetDefault
	PresetBulk                 = impl.PresetBulk
	RoleRoot                   = impl.RoleRoot
	RoleIssuer                 = impl.RoleIssuer
	MaxRootsPerScope           = impl.MaxRootsPerScope
)

var (
	ErrInvalid       = impl.ErrInvalid
	ErrExpired       = impl.ErrExpired
	ErrUnknown       = impl.ErrUnknown
	ErrTargetDenied  = impl.ErrTargetDenied
	ErrLimitExceeded = impl.ErrLimitExceeded
	LivenessFast     = impl.LivenessFast
	LivenessEconomy  = impl.LivenessEconomy
)
