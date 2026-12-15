// Package localmode is the contract of local mode (standalone-build Addendum
// C and D): the build's local root on the media, the signed request that
// authorises build-board calls, and the local control channel operations
// between `admrl` and an unclaimed device over the LAN (private ALPN
// admrl-local, implemented in admiral-edgewire-platform).
//
// Nothing here is a secret: the root private key never leaves the builder's
// CLI config directory.
package localmode

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ---- media: the local root ----

// RootFileName is the local root's file name next to seed.json in the
// preload directory of the media; the installer copies it to
// /admrl/edgewire/local-root.json.
const RootFileName = "local-root.json"

// RootVersion is Root.Version.
const RootVersion = 1

// Root is local-root.json: the public half of the build's root key and the
// build discovery secret. Ed25519 and MLDSA65 are the raw public keys
// (identity.PublicKey layout).
type Root struct {
	Version   int    `json:"version"`
	KID       string `json:"kid"` // KIDOf(Ed25519, MLDSA65)
	Ed25519   []byte `json:"ed25519"`
	MLDSA65   []byte `json:"mldsa65"`
	DiscBuild []byte `json:"disc_build"` // 16 random bytes
}

var kidRe = regexp.MustCompile(`^lr_[0-9a-f]{16}$`)

// KIDOf is "lr_" + the first 8 bytes of sha256(ed25519 || mldsa65) in hex.
func KIDOf(ed25519, mldsa65 []byte) string {
	h := sha256.New()
	h.Write(ed25519)
	h.Write(mldsa65)
	return "lr_" + hex.EncodeToString(h.Sum(nil)[:8])
}

// ValidKID reports whether s is a local root kid.
func ValidKID(s string) bool { return kidRe.MatchString(s) }

// Validate checks the shape and that KID matches the key.
func (r *Root) Validate() error {
	switch {
	case r == nil:
		return errors.New("local root: empty")
	case r.Version != RootVersion:
		return fmt.Errorf("local root: version %d", r.Version)
	case len(r.Ed25519) != 32 || len(r.MLDSA65) != 1952:
		return errors.New("local root: bad public key")
	case len(r.DiscBuild) != 16:
		return errors.New("local root: disc_build must be 16 bytes")
	case r.KID != KIDOf(r.Ed25519, r.MLDSA65):
		return errors.New("local root: kid does not match the key")
	}
	return nil
}

// ---- signed build requests (build boards, claim proof) ----

// RequestDomain prefixes the bytes a build-key request signature covers.
const RequestDomain = "admrl-build-request-v1"

// Request signature headers.
const (
	HeaderKID       = "Admrl-Build-Kid"
	HeaderTimestamp = "Admrl-Build-Ts"   // Unix seconds
	HeaderSigEd     = "Admrl-Build-Sig"  // base64url, Ed25519
	HeaderSigML     = "Admrl-Build-Sig2" // base64url, ML-DSA-65
	// HeaderRootPub carries the root public key (base64url of
	// ed25519 || mldsa65) on POST /build-boards only; later calls name the
	// kid the backend stored.
	HeaderRootPub = "Admrl-Build-Root"
)

// RequestSkew is the accepted |now - ts|; the backend keeps a replay cache
// of (kid, signature) for 2*RequestSkew.
const RequestSkew = 300 * time.Second

// RequestBytes is what both signatures cover:
// RequestDomain \n METHOD \n path \n hex(sha256(body)) \n ts.
// path is the URL path without the API version prefix (e.g. /build-boards).
func RequestBytes(method, path string, body []byte, ts int64) []byte {
	h := sha256.Sum256(body)
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%d", RequestDomain, strings.ToUpper(method), path, hex.EncodeToString(h[:]), ts))
}

// ClaimProof is the body of POST /devices/claim-build: the builder claims
// devices of its build without a pairing key. Signed as a build request.
type ClaimProof struct {
	DeviceID string `json:"device_id"`
	// OrgID is the organisation the device is claimed into (signed, so a
	// captured proof cannot claim into another organisation).
	OrgID    string `json:"org_id"`
	Name     string `json:"name,omitempty"`
	Workload string `json:"workload"` // "keep" (only value in v1)
}

// ---- build boards ----

// Build-board routes (public API, build-key signed).
const (
	PathBuildBoards   = "/build-boards"                              // POST
	PathBuildRevision = "/build-boards/{id}/revisions"               // POST (multipart: meta JSON + source tar)
	PathBuildRevGet   = "/build-boards/{id}/revisions/{rev}"         // GET  ?base_version=
	PathBuildPromote  = "/build-boards/{id}/revisions/{rev}/promote" // POST
	PathClaimBuild    = "/devices/claim-build"                       // POST ClaimProof
)

// CreateBuildBoard is the body of POST /build-boards.
type CreateBuildBoard struct {
	// Base is the Admiral board whose boot firmware family and DT SDK the
	// board uses (admiral.yaml board.base).
	Base string `json:"base"`
	// Name is the board's display name (default: the compose name).
	Name string `json:"name"`
}

// BuildBoard is the answer of POST /build-boards (idempotent per kid, base
// and name).
type BuildBoard struct {
	BoardID string `json:"board_id"` // c-<uuid>
	Base    string `json:"base"`
	Name    string `json:"name"`
}

// SourceFile is one DTS/DTSI file of a revision (the custom board upload
// shape: path relative to the folder, text content).
type SourceFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// RevisionMeta is the body of POST .../revisions: the source, as the custom
// board revision upload takes it (mode dts, same size and path rules).
type RevisionMeta struct {
	// Dev marks a dev revision bound to Devices (Addendum D3.4).
	Dev     bool     `json:"dev"`
	Devices []string `json:"devices,omitempty"`
	// TopLevel is the top-level DTS among Files.
	TopLevel     string       `json:"top_level"`
	Files        []SourceFile `json:"files"`
	ExtraModules []string     `json:"extra_modules,omitempty"`
}

// Revision states.
const (
	RevisionValidating = "validating"
	RevisionReady      = "ready"
	RevisionFailed     = "failed"
)

// Revision is the answer of GET .../revisions/{rev}. Artifact is set when
// State is ready and base_version was given (or the current release).
type Revision struct {
	BoardID  string          `json:"board_id"`
	Revision uint32          `json:"revision"`
	Dev      bool            `json:"dev"`
	Devices  []string        `json:"devices,omitempty"`
	State    string          `json:"state"`
	Report   json.RawMessage `json:"report,omitempty" swaggertype:"object"` // the validator report (V1..V11), as the dashboard shows it
	Expires  *time.Time      `json:"expires,omitempty"`
	// Artifact is updates.BoardArtifact JSON; BootSignatureB64 / DTBB64 are
	// never inlined (URLs inside Artifact).
	Artifact json.RawMessage `json:"artifact,omitempty" swaggertype:"object"`
}

// DevRevisionTTL is the install window of a dev revision.
const DevRevisionTTL = 30 * 24 * time.Hour

// ---- local control channel ----

// ALPN is the private local mode ALPN on the shared LAN UDP port.
const ALPN = "admrl-local"

// Signing domains (never prefixes of any other EdgeWire domain).
const (
	DomainCredential  = "admrl-local-cred"
	DomainAuth        = "admrl-local-auth"
	DomainDevice      = "admrl-local-device"
	DomainMinNBF      = "admrl-local-minnbf"
	BuildLabelDomain  = "admrl-local-build-v1"
	DeviceLabelDomain = "admrl-local-device-v1"
	SIDPrefix         = "ll_"
)

// Credential bounds.
const (
	DefaultCredentialTTL = 30 * 24 * time.Hour
	MaxCredentialTTL     = 365 * 24 * time.Hour
	MaxCredentialDevs    = 256
)

// Channel operations (Op of Request). One op per stream; streams for exec,
// files, dev and forward use the rescue stdio/devsync framing with App.
const (
	OpStatus    = "status"     // -> Status
	OpDocument  = "document"   // -> rendered device document (JSON)
	OpApply     = "apply"      // Apply -> ApplyResult
	OpLogs      = "logs"       // Logs -> stream of LogLine (CBOR seq)
	OpEvents    = "events"     // -> []Event since boot
	OpRestart   = "restart"    // Restart -> Result
	OpBoardTry  = "board.try"  // BoardTry -> Result (device then trial-boots)
	OpBoardDiff = "board.diff" // -> BoardDiff of the last try
	OpRevokeAll = "revoke_all" // MinNBF -> Result
	OpTrust     = "trust"      // -> Trust (fingerprint, root kid)
	// OpExit drives device exit (api/deviceexit) over the LAN: the body is a
	// deviceexit.Request, the answer's body a deviceexit.Reply (both CBOR).
	// The device sets RequestedBy to the local holder and assigns RequestID
	// on arm; Reply.Code carries the exit's own refusals. An agent that
	// predates it answers "unknown op exit" (code invalid).
	OpExit = "exit"
)

// Stream applications (App of a stream header).
const (
	AppExec    = "workload-exec"
	AppFiles   = "workload-files"
	AppDev     = "workload-dev"
	AppForward = "forward"
)

// Request is the first CBOR item of an op stream.
type Request struct {
	Op   string `cbor:"op"`
	Body []byte `cbor:"body,omitempty"` // CBOR of the op's request type
}

// Response is the reply of a non-streaming op.
type Response struct {
	OK    bool   `cbor:"ok"`
	Error string `cbor:"error,omitempty"`
	Code  string `cbor:"code,omitempty"` // invalid | denied | busy | failed
	Body  []byte `cbor:"body,omitempty"`
}

// Apply is the body of OpApply. The CLI translates the compose file exactly
// like admrl build (includes, env and file binds inlined, compose module
// translate): Services is the resulting container.ServiceSet JSON the
// device validates and runs (ServiceSet.Validate, host-access checks), and
// Compose its resolved text, kept as the seed compose so a claim with keep
// imports what runs. Network/Hostname optional; an empty Services keeps the
// running set. DryRun returns the diff without applying.
type Apply struct {
	Services []byte `cbor:"services,omitempty"`
	Compose  string `cbor:"compose,omitempty"`
	Network  []byte `cbor:"network,omitempty"` // network.NetworkConfiguration JSON
	Hostname string `cbor:"hostname,omitempty"`
	DryRun   bool   `cbor:"dry_run,omitempty"`
}

// ApplyResult reports the diff and, when applied, the new local version.
type ApplyResult struct {
	Diff     string   `cbor:"diff"`
	Applied  bool     `cbor:"applied"`
	Version  int      `cbor:"version,omitempty"` // local version, +1 per applied change
	Warnings []string `cbor:"warnings,omitempty"`
}

// Logs is the body of OpLogs.
type Logs struct {
	Service string `cbor:"service,omitempty"`
	Follow  bool   `cbor:"follow,omitempty"`
	Tail    int    `cbor:"tail,omitempty"`
}

// LogLine is one streamed log line.
type LogLine struct {
	Time    time.Time `cbor:"t"`
	Service string    `cbor:"s,omitempty"`
	Stream  string    `cbor:"o,omitempty"` // stdout | stderr
	Line    string    `cbor:"l"`
}

// Restart is the body of OpRestart ("" = the whole workload).
type Restart struct {
	Service string `cbor:"service,omitempty"`
}

// BoardTry is the body of OpBoardTry: a dev board artifact naming this
// device, with the DTB and boot signature bytes (the device is offline).
type BoardTry struct {
	Artifact      []byte `cbor:"artifact"` // updates.BoardArtifact JSON
	DTB           []byte `cbor:"dtb"`
	BootSignature []byte `cbor:"boot_signature,omitempty"`
}

// BoardDiff is the hardware diff of the last board try (Addendum D3.3).
type BoardDiff struct {
	Revision uint32   `cbor:"revision" json:"revision"`
	Outcome  string   `cbor:"outcome" json:"outcome"` // pending | committed | rolled_back
	Reason   string   `cbor:"reason,omitempty" json:"reason,omitempty"`
	Added    []string `cbor:"added,omitempty" json:"added,omitempty"`
	Removed  []string `cbor:"removed,omitempty" json:"removed,omitempty"`
	Probe    []string `cbor:"probe,omitempty" json:"probe,omitempty"` // failed/deferred probes of the trial boot
}

// Trust is the answer of OpTrust.
type Trust struct {
	DeviceID    string `cbor:"device_id"`
	Fingerprint string `cbor:"fingerprint"`
	RootKID     string `cbor:"root_kid"`
}

// Fingerprint renders the first 16 bytes of sha256(ed25519 || mldsa65) as
// four groups of 8 hex digits, as the console Details screen shows it.
func Fingerprint(ed25519, mldsa65 []byte) string {
	h := sha256.New()
	h.Write(ed25519)
	h.Write(mldsa65)
	s := hex.EncodeToString(h.Sum(nil)[:16])
	return s[0:8] + "-" + s[8:16] + "-" + s[16:24] + "-" + s[24:32]
}

// LocalDeviceID is the LAN-only id of a device that has no backend id yet
// (it has never been online; standalone-build Addendum D5.1): a UUID derived
// from its identity key, version nibble 8 (never a backend v4 id). It labels
// the device in local mode only; a claim needs the backend id.
func LocalDeviceID(ed25519, mldsa65 []byte) string {
	h := sha256.New()
	h.Write([]byte("admrl-local-dev/v1"))
	h.Write(ed25519)
	h.Write(mldsa65)
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

// IsLocalDeviceID reports whether id has the LocalDeviceID shape (version 8).
func IsLocalDeviceID(id string) bool { return len(id) == 36 && id[14] == '8' }

// ---- registration and cloud board try ----

// Registration fields a seeded agent adds to /device-auth/v2/onboard while
// it holds a local root (CBOR keys of the onboard request, unsigned hints
// like board_id: the claim proof is verified against them, and a device
// that lies can only make its own build-key claim fail).
const (
	RegistrationRootKID = "local_root_kid" // tstr, Root.KID
	RegistrationRootPub = "local_root_pub" // bstr, ed25519 || mldsa65
)

// BoardTrySubject is the cloud path of a board try (Addendum D3.2): the
// backend sends a CloudBoardTry (CBOR) to a claimed device; the device
// downloads the DTB and boot signature from the artifact URLs, then behaves
// exactly as for OpBoardTry. The outcome is reported in the state report
// (state.Report.BoardTry).
func BoardTrySubject(deviceID string) string { return "cmd." + deviceID + ".board.try" }

// CloudBoardTry is the body of BoardTrySubject.
type CloudBoardTry struct {
	Artifact []byte `cbor:"1,keyasint"` // updates.BoardArtifact JSON (Dev set, naming this device)
}
