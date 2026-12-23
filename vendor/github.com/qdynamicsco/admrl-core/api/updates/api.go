package updates

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/qdynamicsco/admrl-core/api/envelope"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Message is the top-level envelope for all update protocol interactions.
type Message struct {
	CheckRequest     *UpdateCheckRequest     `json:"check_req,omitempty" cbor:"1,keyasint,omitempty"`
	ManifestResponse *UpdateManifestResponse `json:"manifest_resp,omitempty" cbor:"2,keyasint,omitempty"`
	StateRequest     *StateRequest           `json:"state_req,omitempty" cbor:"3,keyasint,omitempty"`
	StateResponse    *StateResponse          `json:"state_resp,omitempty" cbor:"4,keyasint,omitempty"`
}

// UpdateCheckRequest is sent by the device to the manager/cloud.
type UpdateCheckRequest struct {
	Header SystemHeader `json:"header" cbor:"1,keyasint"`
	State  SystemState  `json:"state" cbor:"2,keyasint"`
}

// UpdateManifestResponse is returned by the manager or pushed to the device.
type UpdateManifestResponse struct {
	Available bool            `json:"available" cbor:"1,keyasint,omitzero"`
	Manifest  *UpdateManifest `json:"manifest" cbor:"2,keyasint,omitempty"`
	// CryptoPolicy is the control plane's signed crypto policy, sent only
	// when one is configured; devices apply it through their policy store.
	// Readers without the field ignore it.
	CryptoPolicy *CryptoPolicyDelivery `json:"crypto_policy,omitempty" cbor:"3,keyasint,omitempty"`
	// EnvelopeIssuer is the root-signed envelope issuer certificate, sent
	// only to agents that advertise desired.FeatureEnvelope. Absent: no
	// change. Readers without the field ignore it.
	EnvelopeIssuer *envelope.IssuerDelivery `json:"envelope_issuer,omitempty" cbor:"4,keyasint,omitempty"`
	// OrgControl is the CBOR of an orgcontrol.Chain (customer-held control),
	// sent only for a fleet with an organisation key set. The device takes
	// it on its own signatures (orgcontrol.Advance). Absent: no change.
	// Readers without the field ignore it.
	OrgControl []byte `json:"org_control,omitempty" cbor:"5,keyasint,omitempty"`
}

type StateRequest struct {
	RequestID string `json:"request_id" cbor:"1,keyasint"`
}

type StateResponse struct {
	RequestID string       `json:"request_id" cbor:"1,keyasint"`
	Header    SystemHeader `json:"header" cbor:"2,keyasint"`
	State     SystemState  `json:"state" cbor:"3,keyasint"`
}

type SystemHeader struct {
	Architecture string `json:"architecture" cbor:"1,keyasint"`
	DeviceID     string `json:"device_id,omitempty" cbor:"2,keyasint,omitempty"`
	Board        string `json:"board" cbor:"3,keyasint"`
	Model        string `json:"model,omitempty" cbor:"4,keyasint,omitempty"`
	HardwareRev  string `json:"hardware_rev,omitempty" cbor:"5,keyasint,omitempty"`
	Target       string `json:"target,omitempty" cbor:"6,keyasint,omitempty"`
	TargetAware  bool   `json:"target_aware,omitempty" cbor:"7,keyasint,omitempty"`
	// BoardID/BoardRevision are the effective board: the assignment in
	// /app/board.json when present, else the booted device tree's
	// admiral,board-id/revision, else empty. The assignment is what the device
	// must be; the device tree is what it is and is only compared after boot.
	// Board above (DT model / DMI) is unchanged.
	BoardID       string `json:"board_id,omitempty" cbor:"8,keyasint,omitempty"`
	BoardRevision uint32 `json:"board_revision,omitempty" cbor:"9,keyasint,omitempty"`
	// BoardAware: the agent verifies and installs UpdateOperation.Board and
	// accepts UpdateManifest.Migration. A backend never sends either to an
	// agent that does not report it.
	BoardAware bool `json:"board_aware,omitempty" cbor:"10,keyasint,omitempty"`
	// ReleaseAware: the agent verifies UpdateOperation.Releases. A backend
	// never sends Releases to an agent that does not report it.
	ReleaseAware bool `json:"release_aware,omitempty" cbor:"11,keyasint,omitempty"`
	// LoaderSignatureAware: the agent stores an UpdateFile of kind
	// FileKindAuthenticode whose Target is FileTargetAdmiralBoot. Only an
	// org-enrolled agent whose ESP holds the admiral-boot loader reports it. A
	// backend never sends that file to an agent that does not report it: an
	// agent that cannot take it refuses the whole operation.
	LoaderSignatureAware bool `json:"loader_signature_aware,omitempty" cbor:"12,keyasint,omitempty"`
}

type SystemState struct {
	InitVersion    string `json:"init_version" cbor:"1,keyasint"`
	RootfsVersion  string `json:"rootfs_version" cbor:"2,keyasint"`
	ModulesVersion string `json:"modules_version" cbor:"3,keyasint"`
	PendingAction  string `json:"pending_action,omitempty" cbor:"4,keyasint,omitempty"`
	// Layers maps active-slot image_base names to dm-verity root hashes.
	Layers map[string]string `json:"layers,omitempty" cbor:"5,keyasint,omitempty"`

	// SlotManifestSHA256 is the sha256 of the exact signed manifest bytes of the
	// slot the device is booted from. Empty for slots installed before the agent
	// recorded it. Layers cannot see kernel/initramfs/DTB/boot.scr-only changes.
	SlotManifestSHA256 string `json:"slot_manifest_sha256,omitempty" cbor:"6,keyasint,omitempty"`

	// BoardDTBSHA256 is the sha256 of board.dtb the booted slot was installed
	// with (slot-identity.txt); empty on slots installed without one.
	BoardDTBSHA256  string         `json:"board_dtb_sha256,omitempty" cbor:"7,keyasint,omitempty"`
	BoardDispatch   *BoardDispatch `json:"board_dispatch,omitempty" cbor:"8,keyasint,omitempty"`
	BoardActiveSlot string         `json:"board_active_slot,omitempty" cbor:"9,keyasint,omitempty"`

	// UpdateHold names the service and its reason ("nav: mission in progress")
	// while an installed update waits to restart because a service holds
	// updates. Empty when nothing waits.
	UpdateHold string `json:"update_hold,omitempty" cbor:"10,keyasint,omitempty"`
}

type UpdateManifest struct {
	Operations  []UpdateOperation `json:"operations" cbor:"1,keyasint,omitempty"`
	FinalAction string            `json:"final_action" cbor:"2,keyasint"`
	TargetArch  string            `json:"target_arch" cbor:"3,keyasint"`
	TargetBoard string            `json:"target_board" cbor:"4,keyasint"`
	Target      string            `json:"target,omitempty" cbor:"5,keyasint,omitempty"`
	// Migration authorises this device to install Target although its running
	// VARIANT_ID differs. Only set by a backend acting on a staff migration.
	Migration *MigrationGrant `json:"migration,omitempty" cbor:"6,keyasint,omitempty"`
}

type UpdateFile struct {
	Path   string        `json:"path" cbor:"1,keyasint"`
	URL    string        `json:"url" cbor:"2,keyasint"`
	SHA256 string        `json:"sha256" cbor:"3,keyasint"`
	Verity *VerityTarget `json:"verity,omitempty" cbor:"4,keyasint,omitempty"`
	// Deltas are optional binary patches producing this file from an older
	// version of it. The device uses one only when its active slot holds the
	// exact base; otherwise, or on any failure, it downloads URL in full.
	Deltas []FileDelta `json:"deltas,omitempty" cbor:"5,keyasint,omitempty" bson:"deltas,omitempty"`
	// Kind is empty for a slot file. FileKindAuthenticode marks an org
	// Authenticode signature: URL/SHA256 serve a DER PKCS#7 ContentInfo that
	// the device attaches to the PE file named by Target. It is never written
	// to the slot as a file. Target FileTargetAdmiralBoot names the
	// admiral-boot loader carried in the rootfs of the same operation (not a
	// Path). An agent that does not handle the kind refuses the whole
	// operation, so the backend sends it only to an agent that reports the
	// matching capability (SystemHeader.LoaderSignatureAware).
	Kind   string `json:"kind,omitempty" cbor:"6,keyasint,omitempty" bson:"kind,omitempty"`
	Target string `json:"target,omitempty" cbor:"7,keyasint,omitempty" bson:"target,omitempty"`
}

// FileKindAuthenticode is UpdateFile.Kind for an org Authenticode signature.
const FileKindAuthenticode = "authenticode"

// FileTargetAdmiralBoot is UpdateFile.Target for the org signature of the
// admiral-boot loader in the rootfs of the operation's release.
const FileTargetAdmiralBoot = "admiral-boot/admiral-boot.efi"

// ComponentMCUFirmware is UpdateOperation.Component for a microcontroller
// agent's signed MCUboot application image (URL/SHA256/Version). The device
// writes it into the inactive slot, test-boots it and confirms it only after
// it reconnects; MCUboot verifies the image signature itself.
const ComponentMCUFirmware = "mcu-firmware"

// FileDelta is a zstd --patch-from patch from BaseSHA256 to the enclosing
// UpdateFile's SHA256. Signature is a DER CMS signature over
// DeltaStatement(...), made by the release builder's verity signing key.
type FileDelta struct {
	BaseSHA256 string `json:"base_sha256" cbor:"1,keyasint" bson:"base_sha256"`
	URL        string `json:"url" cbor:"2,keyasint" bson:"url"`
	SHA256     string `json:"sha256" cbor:"3,keyasint" bson:"sha256"`
	Size       int64  `json:"size" cbor:"4,keyasint" bson:"size"`
	TargetSize int64  `json:"target_size" cbor:"5,keyasint" bson:"target_size"`
	Signature  []byte `json:"signature" cbor:"6,keyasint" bson:"signature"`
}

// DeltaStatement is the exact byte string a FileDelta signature covers. It
// binds the patch to its base, its output and the slot path it is for.
func DeltaStatement(path, baseSHA256, targetSHA256 string, targetSize int64, patchSHA256 string, patchSize int64) []byte {
	return []byte(fmt.Sprintf("admiral-delta/v1\npath=%s\nbase=%s\ntarget=%s\ntarget_size=%d\npatch=%s\npatch_size=%d\n",
		path, baseSHA256, targetSHA256, targetSize, patchSHA256, patchSize))
}

type VerityTarget struct {
	ImageBase string `json:"image_base" cbor:"1,keyasint"`
	RootHash  string `json:"root_hash" cbor:"2,keyasint"`
	DataSize  int64  `json:"data_size" cbor:"3,keyasint"`
}

type UpdateOperation struct {
	Component string            `json:"component" cbor:"1,keyasint"`
	Version   string            `json:"version" cbor:"2,keyasint"`
	URL       string            `json:"url,omitempty" cbor:"3,keyasint,omitempty"`
	SHA256    string            `json:"sha256,omitempty" cbor:"4,keyasint,omitempty"`
	Force     bool              `json:"force,omitempty" cbor:"5,keyasint,omitempty"`
	Requires  map[string]string `json:"requires,omitempty" cbor:"6,keyasint,omitempty"`
	Files     []UpdateFile      `json:"files,omitempty" cbor:"7,keyasint,omitempty"`

	// SlotManifestSHA256 is the sha256 of the signed manifest Files came from;
	// the device records it with the installed slot and reports it back.
	SlotManifestSHA256 string `json:"slot_manifest_sha256,omitempty" cbor:"8,keyasint,omitempty"`
	// RootfsLayerVersion is the version carried by the manifest's rootfs layer
	// (the installed rootfs VERSION_ID), which differs from Version when a
	// composed slot reuses a base rootfs. Trial judgement compares against it.
	RootfsLayerVersion string `json:"rootfs_layer_version,omitempty" cbor:"9,keyasint,omitempty"`
	// CompressedURL, when set, is a zstd-compressed copy of URL. SHA256 still
	// covers the decompressed bytes. Agents that do not know it ignore it and
	// download URL.
	CompressedURL string `json:"compressed_url,omitempty" cbor:"10,keyasint,omitempty"`
	// Deltas are optional zstd --patch-from patches producing the binary at
	// URL from an older binary (initram only). The device uses one only when
	// it holds the exact base; otherwise, or on any failure, it downloads as
	// before. Signature is unused: the patch SHA256 and the output SHA256 are
	// both checked. Agents that do not know the field ignore it.
	Deltas []FileDelta `json:"deltas,omitempty" cbor:"11,keyasint,omitempty"`

	// Board is the signed device tree for this device's board, installed
	// beside Files as BoardFile. rootfs component only.
	Board              *BoardArtifact      `json:"board,omitempty" cbor:"12,keyasint,omitempty"`
	BoardDispatch      *BoardDispatch      `json:"board_dispatch,omitempty" cbor:"13,keyasint,omitempty"`
	HistoricalOriginal *HistoricalOriginal `json:"historical_original,omitempty" cbor:"14,keyasint,omitempty"`

	// Releases are the signed manifests that cover this operation's content.
	// An agent that knows the field refuses content no verified manifest lists.
	Releases []SignedRelease `json:"releases,omitempty" cbor:"15,keyasint,omitempty"`
}

// BoardFile is the fixed slot path of the board-supplied device tree.
const BoardFile = "board.dtb"

// BoardBootSignatureFile is the fixed slot path of the detached DTB signature.
const BoardBootSignatureFile = "board.dtb.sig"

// MaxBoardBootSignatureSize matches BSP board_statement.py's 65536-byte bound.
const MaxBoardBootSignatureSize = 65536

// MaxBoardDTBSize is the largest accepted board.dtb, in bytes.
const MaxBoardDTBSize = 4 << 20

// BoardArtifact is one signed DTB for (board, revision, base build). Signature
// is Ed25519 over Statement() by KeyID: a release signing key (Admiral boards,
// CI) or a board signer key (custom boards, later).
type BoardArtifact struct {
	BoardID     string `json:"board_id" cbor:"1,keyasint" bson:"board_id"`
	Revision    uint32 `json:"revision" cbor:"2,keyasint" bson:"revision"`
	BaseTarget  string `json:"base_target" cbor:"3,keyasint" bson:"base_target"`   // VARIANT_ID of the base image
	BaseVersion string `json:"base_version" cbor:"4,keyasint" bson:"base_version"` // VERSION_ID of the build that compiled it
	BaseRelease string `json:"base_release" cbor:"5,keyasint" bson:"base_release"` // BUILD_ID == DTB admiral,base-release
	URL         string `json:"url" cbor:"6,keyasint" bson:"url"`
	SHA256      string `json:"sha256" cbor:"7,keyasint" bson:"sha256"`
	Size        int64  `json:"size" cbor:"8,keyasint" bson:"size"`
	KeyID       string `json:"key_id" cbor:"9,keyasint" bson:"key_id"`
	Signature   []byte `json:"signature" cbor:"10,keyasint" bson:"signature"`
	// BootSignature selects v2, binding the detached boot signature's hash/size.
	// Nil preserves v1. URLs and KeyID are not part of either signed statement.
	BootSignature *BoardBootSignature `json:"boot_signature,omitempty" cbor:"11,keyasint,omitempty" bson:"boot_signature,omitempty"`
	Dispatch      *BoardDispatchTuple `json:"dispatch,omitempty" cbor:"12,keyasint,omitempty" bson:"dispatch,omitempty"`
	// Dev marks a dev revision (standalone-build Addendum D3.4): installable
	// only on Dev.Devices and only before Dev.Expires. It is part of the
	// signed statement (BoardDevStatement), so an agent that does not know
	// the field computes a different statement and refuses the artifact.
	Dev *BoardDev `json:"dev,omitempty" cbor:"13,keyasint,omitempty" bson:"dev,omitempty"`
	// Signatures is the algorithm-tagged list over Statement() (sigverify).
	Signatures []sigverify.Sig `json:"signatures,omitempty" cbor:"14,keyasint,omitempty" bson:"signatures,omitempty"`
	// LoaderStatement is the boot statement the admiral-boot loader starts
	// this board with (admiral-boot wave 4, W4-D11). Nil for a board that only
	// GRUB boots. The two blobs authenticate themselves (release signatures
	// the loader and the agent verify), so, like the URLs, the descriptor is
	// not part of Statement(): an agent that does not know the field installs
	// the board as before.
	LoaderStatement *BoardLoaderStatement `json:"loader_statement,omitempty" cbor:"15,keyasint,omitempty" bson:"loader_statement,omitempty"`
}

// BoardLoaderStatement describes the two slot files of a board's boot
// statement: the statement (kernel, initrd and board.dtb of one base release)
// and its signatures. They are written into each slot as
// BoardLoaderStatementFile and BoardLoaderSignaturesFile, the names the loader
// reads; the shared board image has no boot statement of its own.
type BoardLoaderStatement struct {
	Statement  BoardDispatchBlob `json:"statement" cbor:"1,keyasint" bson:"statement"`
	Signatures BoardDispatchBlob `json:"signatures" cbor:"2,keyasint" bson:"signatures"`
}

const (
	// BoardLoaderStatementFile and BoardLoaderSignaturesFile are the fixed
	// slot paths of a board's boot statement and its signatures.
	BoardLoaderStatementFile  = "boot.stmt"
	BoardLoaderSignaturesFile = "boot.sigs"
	// MaxBoardLoaderStatementSize and MaxBoardLoaderSignaturesSize are the
	// loader's own bounds for the two files (BSP boot_statement.py).
	MaxBoardLoaderStatementSize  = 4104
	MaxBoardLoaderSignaturesSize = 98304
)

// Validate checks the two descriptors' shape, not the statement.
func (b *BoardLoaderStatement) Validate() error {
	if b == nil {
		return badField("loader_statement")
	}
	if b.Statement.Validate(MaxBoardLoaderStatementSize) != nil {
		return badField("loader_statement.statement")
	}
	if b.Signatures.Validate(MaxBoardLoaderSignaturesSize) != nil {
		return badField("loader_statement.signatures")
	}
	return nil
}

// BoardDev restricts a dev board artifact to named devices and a window.
type BoardDev struct {
	Devices []string `json:"devices" cbor:"1,keyasint" bson:"devices"` // sorted, unique, lower-case UUIDs
	Expires int64    `json:"expires" cbor:"2,keyasint" bson:"expires"` // Unix seconds
}

// MaxBoardDevDevices bounds BoardDev.Devices.
const MaxBoardDevDevices = 16

// BoardDevStatement wraps the v1/v2 statement of a dev artifact:
// "admiral-board-dev/v1\n" + base + "devices=<comma-joined>\nexpires=<n>\n".
func BoardDevStatement(base []byte, d *BoardDev) []byte {
	return []byte("admiral-board-dev/v1\n" + string(base) + "devices=" + strings.Join(d.Devices, ",") + "\nexpires=" + strconv.FormatInt(d.Expires, 10) + "\n")
}

// Covers reports whether the dev artifact may be installed on device at now.
func (d *BoardDev) Covers(device string, now int64) bool {
	if d == nil || now >= d.Expires {
		return false
	}
	for _, x := range d.Devices {
		if x == device {
			return true
		}
	}
	return false
}

// Validate checks the dev restriction's shape.
func (d *BoardDev) Validate() error {
	if len(d.Devices) == 0 || len(d.Devices) > MaxBoardDevDevices || d.Expires <= 0 {
		return badField("dev")
	}
	for i, x := range d.Devices {
		if !boardDevUUID.MatchString(x) || (i > 0 && d.Devices[i-1] >= x) {
			return badField("dev.devices")
		}
	}
	return nil
}

// BoardBootSignature describes binary OpenPGP RSA/SHA256 over the exact final
// padded DTB bytes. It is not the artifact's Ed25519 signature. Consumers must
// verify it against an independently admitted boot anchor, never a payload key.
// The output path is BoardBootSignatureFile; callers cannot choose a filename.
type BoardBootSignature struct {
	URL    string `json:"url" cbor:"1,keyasint" bson:"url"`
	SHA256 string `json:"sha256" cbor:"2,keyasint" bson:"sha256"`
	Size   int64  `json:"size" cbor:"3,keyasint" bson:"size"`
}

// BoardStatement is the exact byte string a BoardArtifact signature covers.
func BoardStatement(boardID string, revision uint32, baseTarget, baseVersion, baseRelease, dtbSHA256 string, dtbSize int64) []byte {
	return []byte(fmt.Sprintf("admiral-board/v1\nboard=%s\nrevision=%d\ntarget=%s\nversion=%s\nbase_release=%s\ndtb=%s\ndtb_size=%d\n",
		boardID, revision, baseTarget, baseVersion, baseRelease, dtbSHA256, dtbSize))
}

// BoardStatementV2 is the v2 statement binding both the DTB and its boot signature.
// Like BoardStatement it only renders bytes; Validate must precede verification.
func BoardStatementV2(boardID string, revision uint32, baseTarget, baseVersion, baseRelease, dtbSHA256 string, dtbSize int64, bootSignatureSHA256 string, bootSignatureSize int64) []byte {
	return []byte(fmt.Sprintf("admiral-board/v2\nboard=%s\nrevision=%d\ntarget=%s\nversion=%s\nbase_release=%s\ndtb=%s\ndtb_size=%d\nboot_sig=%s\nboot_sig_size=%d\n",
		boardID, revision, baseTarget, baseVersion, baseRelease, dtbSHA256, dtbSize, bootSignatureSHA256, bootSignatureSize))
}

// Statement selects v2 when BootSignature is present, otherwise exact legacy v1.
// A dev artifact wraps it in BoardDevStatement.
func (a *BoardArtifact) Statement() []byte {
	var s []byte
	if b := a.BootSignature; b != nil {
		s = BoardStatementV2(a.BoardID, a.Revision, a.BaseTarget, a.BaseVersion, a.BaseRelease, a.SHA256, a.Size, b.SHA256, b.Size)
	} else {
		s = BoardStatement(a.BoardID, a.Revision, a.BaseTarget, a.BaseVersion, a.BaseRelease, a.SHA256, a.Size)
	}
	if a.Dev != nil {
		return BoardDevStatement(s, a.Dev)
	}
	return s
}

// BoardBlacklistKey is the blacklist entry of a rootfs version installed with
// the board.dtb of the given sha256: a corrected artifact (new sha) is not
// blocked, the same bad pair is never retried.
func BoardBlacklistKey(version, dtbSHA256 string) string {
	return "rootfs:" + version + "@board:" + dtbSHA256
}

// MigrationGrant lets one device install ToTarget while running FromTarget.
// Signature is Ed25519 over MigrationStatement(...) by the backend's device
// access key KeyID (the access_keys trust set). Expires is unix seconds.
type MigrationGrant struct {
	DeviceID   string `json:"device_id" cbor:"1,keyasint"`
	FromTarget string `json:"from_target" cbor:"2,keyasint"`
	ToTarget   string `json:"to_target" cbor:"3,keyasint"`
	BoardID    string `json:"board_id" cbor:"4,keyasint"`
	Expires    int64  `json:"expires" cbor:"5,keyasint"`
	KeyID      string `json:"key_id" cbor:"6,keyasint"`
	Signature  []byte `json:"signature" cbor:"7,keyasint"`
	// Signatures is the algorithm-tagged list over Statement() (sigverify).
	Signatures []sigverify.Sig `json:"signatures,omitempty" cbor:"8,keyasint,omitempty"`
}

// MigrationStatement is the exact byte string a MigrationGrant signature covers.
func MigrationStatement(deviceID, fromTarget, toTarget, boardID string, expires int64) []byte {
	return []byte(fmt.Sprintf("admiral-migrate/v1\ndevice=%s\nfrom=%s\nto=%s\nboard=%s\nexpires=%d\n",
		deviceID, fromTarget, toTarget, boardID, expires))
}

// Statement is MigrationStatement over the grant's own fields.
func (g *MigrationGrant) Statement() []byte {
	return MigrationStatement(g.DeviceID, g.FromTarget, g.ToTarget, g.BoardID, g.Expires)
}

var (
	boardIDRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	boardDevUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	lowerHex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errBadField  = errors.New("invalid field")
)

// ValidBoardID reports whether s is a board id (admiral,board-id).
func ValidBoardID(s string) bool { return boardIDRE.MatchString(s) }

// plainToken: non-empty, no whitespace, control character or '=' that could
// forge or split a statement line.
func plainToken(s string) bool {
	if s == "" || strings.ContainsRune(s, '=') {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func badField(name string) error { return fmt.Errorf("%w: %s", errBadField, name) }

// boardStatementToken matches the BSP's printable ASCII token grammar. Keep the
// legacy plainToken path unchanged for v1 artifacts and migration grants.
func boardStatementToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == '=' {
			return false
		}
	}
	return true
}

// boardDeliveryURL permits presigned queries and noncanonical delivery paths.
// Backend ingest must separately enforce its canonical content-addressed URL.
func boardDeliveryURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && !strings.Contains(s, "#")
}

// Validate checks the downloadable descriptor's shape, not GPG authentication.
func (b *BoardBootSignature) Validate() error {
	switch {
	case b == nil:
		return badField("boot_signature")
	case !boardDeliveryURL(b.URL):
		return badField("boot_signature.url")
	case !lowerHex64.MatchString(b.SHA256):
		return badField("boot_signature.sha256")
	case b.Size <= 0 || b.Size > MaxBoardBootSignatureSize:
		return badField("boot_signature.size")
	}
	return nil
}

// Validate checks the artifact's shape; it does not verify the signature.
func (a *BoardArtifact) Validate() error {
	switch {
	case a == nil:
		return badField("board_artifact")
	case !ValidBoardID(a.BoardID):
		return badField("board_id")
	case a.Revision == 0:
		return badField("revision")
	case !plainToken(a.BaseTarget):
		return badField("base_target")
	case !plainToken(a.BaseVersion):
		return badField("base_version")
	case !plainToken(a.BaseRelease):
		return badField("base_release")
	case !lowerHex64.MatchString(a.SHA256):
		return badField("sha256")
	case a.Size <= 0 || a.Size > MaxBoardDTBSize:
		return badField("size")
	case len(a.Signature) != 64:
		return badField("signature")
	case a.KeyID == "":
		return badField("key_id")
	}
	if a.Dev != nil {
		if err := a.Dev.Validate(); err != nil {
			return err
		}
	}
	if a.LoaderStatement != nil {
		if a.BootSignature == nil {
			return badField("loader_statement")
		}
		if err := a.LoaderStatement.Validate(); err != nil {
			return err
		}
	}
	if a.BootSignature != nil {
		for _, field := range []struct{ name, value string }{
			{"base_target", a.BaseTarget}, {"base_version", a.BaseVersion}, {"base_release", a.BaseRelease},
		} {
			if !boardStatementToken(field.value) {
				return badField(field.name)
			}
		}
		if !boardDeliveryURL(a.URL) {
			return badField("url")
		}
		return a.BootSignature.Validate()
	}
	return nil
}

// Validate checks the grant's shape; it does not verify the signature.
func (g *MigrationGrant) Validate() error {
	switch {
	case !plainToken(g.DeviceID):
		return badField("device_id")
	case !plainToken(g.FromTarget):
		return badField("from_target")
	case !plainToken(g.ToTarget):
		return badField("to_target")
	case !plainToken(g.BoardID):
		return badField("board_id")
	case g.FromTarget == g.ToTarget:
		return badField("to_target equals from_target")
	case g.Expires <= 0:
		return badField("expires")
	case g.KeyID == "":
		return badField("key_id")
	case len(g.Signature) != 64:
		return badField("signature")
	}
	return nil
}
