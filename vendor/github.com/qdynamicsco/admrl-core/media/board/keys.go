package board

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Error codes of a refused board (media.CodedError), reported by the build
// worker to the backend.
const (
	CodeKeysMissing     = "board_keys_missing"
	CodeArtifactInvalid = "board_artifact_invalid"
)

// CustomKidPrefix names the custom-board signer's keys; CustomBoardID is
// the id grammar of the boards they may sign (c-<uuid>).
const CustomKidPrefix = "board-custom-"

// CustomBoardID matches a custom board id.
var CustomBoardID = regexp.MustCompile(`^c-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ParseKeys reads "id=base64,id=base64" (std base64 of the raw 32-byte
// Ed25519 key), the format of the backend's RELEASE_SIGNING_KEYS.
func ParseKeys(config string) (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	if strings.TrimSpace(config) == "" {
		return keys, nil
	}
	for _, entry := range strings.Split(config, ",") {
		id, encoded, ok := strings.Cut(strings.TrimSpace(entry), "=")
		key, err := base64.StdEncoding.DecodeString(encoded)
		if !ok || id == "" || err != nil || len(key) != ed25519.PublicKeySize || keys[id] != nil {
			return nil, errors.New("invalid board signing key list")
		}
		keys[id] = ed25519.PublicKey(key)
	}
	return keys, nil
}

// VerifyTagged is the signature contract's common rule for one signed
// object: its tagged list sigs, plus its legacy Ed25519 signature by its own
// kid when the list holds none by that kid, verified by sigverify under
// purpose with keys as {kid,pub} trust entries. A legacy signature that
// differs from the tagged Ed25519 signature of the same kid is refused, and
// the object's own kid must complete (backend D12, D13): the legacy signature
// is all that agents predating the list check on media written from it.
func VerifyTagged(keys map[string]ed25519.PublicKey, purpose sigverify.Purpose, msg []byte, kid string, legacy []byte, sigs []sigverify.Sig) bool {
	_, ok := VerifyTaggedEntries(LegacyTrust(keys), purpose, msg, kid, legacy, sigs)
	return ok
}

// LegacyTrust is keys as {kid,pub} trust entries (Ed25519 alone).
func LegacyTrust(keys map[string]ed25519.PublicKey) []sigverify.Entry {
	trust := make([]sigverify.Entry, 0, len(keys))
	for id, k := range keys {
		trust = append(trust, sigverify.Entry{KeyID: id, Pub: sigverify.Base64URL(k)})
	}
	return trust
}

// VerifyTaggedEntries is VerifyTagged over a trust set of any entries (an
// entry with post-quantum keys completes only with all its signatures). It
// returns the signer sets that completed.
func VerifyTaggedEntries(trust []sigverify.Entry, purpose sigverify.Purpose, msg []byte, kid string, legacy []byte, sigs []sigverify.Sig) (sigverify.Result, bool) {
	all := sigs
	tagged := false
	for _, s := range sigs {
		if s.Alg == sigverify.AlgEd25519 && s.KeyID == kid {
			if len(legacy) != 0 && !bytes.Equal(legacy, s.Sig) {
				return sigverify.Result{}, false
			}
			tagged = true
		}
	}
	if !tagged && len(legacy) != 0 {
		all = append(slices.Clone(sigs), sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: kid, Sig: legacy})
	}
	res, err := sigverify.Verify(trust, nil, purpose, msg, all)
	return res, err == nil && slices.ContainsFunc(res.Signers, func(s sigverify.Signer) bool { return s.KeyID == kid })
}

// KeyInScope is the contract's scope rule: a board-custom- kid verifies
// only c-<uuid> boards, and a release kid never verifies a c- board.
func KeyInScope(kid, boardID string) bool {
	return strings.HasPrefix(kid, CustomKidPrefix) == CustomBoardID.MatchString(boardID)
}

// VerifyArtifact checks shape, binding and signature; nothing is fetched.
// mediaTarget and mediaBaseRelease describe the base media (a released
// base_media record, or ProducerRelease of the image), never the artifact:
// the DTB must belong to that media's target and to the base release the
// media's slot resolves to. The media version is not compared: a composed
// release's media version legitimately differs from the artifact's
// base_version. keyConfig is ParseKeys input.
func VerifyArtifact(b *updates.BoardArtifact, mediaTarget, mediaBaseRelease, keyConfig string) error {
	keys, err := ParseKeys(keyConfig)
	if err != nil {
		return media.Coded(CodeKeysMissing, err)
	}
	if len(keys) == 0 {
		return media.Coded(CodeKeysMissing, errors.New("no board signing keys; a board artifact cannot be verified"))
	}
	invalid := func(msg string) error { return media.Coded(CodeArtifactInvalid, errors.New(msg)) }
	if err := b.Validate(); err != nil {
		return media.Coded(CodeArtifactInvalid, err)
	}
	if b.BaseTarget != mediaTarget {
		return invalid("board base_target does not match the build target")
	}
	if mediaBaseRelease == "" || b.BaseRelease != mediaBaseRelease {
		return invalid("board base_release does not match the base media's board_base_release")
	}
	if _, ok := keys[b.KeyID]; !ok {
		return invalid("unknown board signing key")
	}
	if !KeyInScope(b.KeyID, b.BoardID) {
		return invalid("board signing key is out of scope for this board")
	}
	if !VerifyTagged(keys, sigverify.PurposeBoard, b.Statement(), b.KeyID, b.Signature, b.Signatures) {
		return invalid("invalid board signature")
	}
	return nil
}
