package board

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Slot file names next to board.dtb and board.dtb.sig, and their bounds.
const (
	PairRecordFile        = "board-artifact-v2.json"
	DispatchRecordFile    = "board-dispatch-v1.json"
	SelectorFile          = "admrl-dtb.path"
	SelectorSignatureFile = "admrl-dtb.path.sig"
	recordLimit           = 32768
	SelectorLimit         = 255
)

// source is board.json's "source" on fresh media.
const source = "provisioning"

var selectorPathRE = regexp.MustCompile(`^(boot/)?[A-Za-z0-9][A-Za-z0-9_.-]*\.dtb$`)

// SelectorBytes is the admrl-dtb.path content that selects path.
func SelectorBytes(path string) ([]byte, error) {
	data := []byte("admiral-dtb-path/v1\n" + path + "\n")
	if !selectorPathRE.MatchString(path) || strings.Contains(path, "..") || len(data) > SelectorLimit {
		return nil, errors.New("invalid BSP selector path")
	}
	return data, nil
}

// AssignmentJSON is the compact /app/board.json shape the agent reads.
func AssignmentJSON(b *updates.BoardArtifact) ([]byte, error) {
	return json.Marshal(struct {
		BoardID  string `json:"board_id"`
		Revision uint32 `json:"revision"`
		Source   string `json:"source"`
	}{b.BoardID, b.Revision, source})
}

// ArtifactRecordJSON is board-artifact-v2.json: the exact
// installer.BoardInstall wire of the artifact, not a reduced descriptor, with
// offline URLs and without the dispatch tuple. The loader statement is left
// out too: its two files sit in the slot themselves, and every record on
// media written so far carries none (the bytes stay what devices have).
func ArtifactRecordJSON(b *updates.BoardArtifact) ([]byte, error) {
	if b == nil || b.BootSignature == nil {
		return nil, errors.New("pair record requires v2 artifact")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	a := *b
	a.Dispatch = nil
	a.LoaderStatement = nil
	sig := *b.BootSignature
	a.BootSignature = &sig
	a.Signature = append([]byte(nil), b.Signature...)
	a.URL = "https://offline.invalid/board.dtb"
	sig.URL = "https://offline.invalid/board.dtb.sig"
	return boundedJSON(struct {
		Artifact     *updates.BoardArtifact
		AgentVersion string
		LegacyName   string
	}{Artifact: &a})
}

// DispatchRecordJSON is board-dispatch-v1.json for one slot's tuple.
func DispatchRecordJSON(t updates.BoardDispatchTuple) ([]byte, error) {
	t.Signature = append([]byte(nil), t.Signature...)
	t.Selector.URL = "https://offline.invalid/admrl-dtb.path"
	t.SelectorSignature.URL = "https://offline.invalid/admrl-dtb.path.sig"
	return boundedJSON(t)
}

func boundedJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err == nil && len(data) > recordLimit {
		err = errors.New("oversize board record")
	}
	return data, err
}

// BindDispatchTuple checks that t names exactly b's fresh-media pair and a
// valid selector, without checking a signature.
func BindDispatchTuple(t *updates.BoardDispatchTuple, b *updates.BoardArtifact) error {
	if b == nil || b.BootSignature == nil {
		return errors.New("dispatch requires signed board pair")
	}
	if err := b.Validate(); err != nil {
		return err
	}
	if t == nil {
		return errors.New("missing dispatch tuple")
	}
	if t.BoardID != b.BoardID || t.Revision != b.Revision || t.BaseTarget != b.BaseTarget || t.BaseVersion != b.BaseVersion || t.BaseRelease != b.BaseRelease || t.RelativeDTBPath != updates.BoardFile || t.DTBSHA256 != b.SHA256 || t.DTBSize != b.Size || t.DTBSignatureSHA256 != b.BootSignature.SHA256 || t.DTBSignatureSize != b.BootSignature.Size {
		return errors.New("dispatch does not bind fresh-media board artifact")
	}
	if _, err := SelectorBytes(t.RelativeDTBPath); err != nil {
		return err
	}
	if err := t.Selector.Validate(SelectorLimit); err != nil {
		return err
	}
	return t.SelectorSignature.Validate(updates.MaxBoardBootSignatureSize)
}

func verifyDispatchTuple(t *updates.BoardDispatchTuple, b *updates.BoardArtifact, keys map[string]ed25519.PublicKey) error {
	if err := BindDispatchTuple(t, b); err != nil {
		return err
	}
	if !KeyInScope(t.KeyID, t.BoardID) {
		return errors.New("dispatch signing key is out of scope for this board")
	}
	if !VerifyTagged(keys, sigverify.PurposeBoard, t.Statement(), t.KeyID, t.Signature, t.Signatures) {
		return errors.New("invalid dispatch application signature")
	}
	return nil
}

// VerifyDispatchMetadata authenticates both slot tuples of dispatch for b
// with keys (ParseKeys input).
func VerifyDispatchMetadata(dispatch *updates.BoardDispatch, b *updates.BoardArtifact, keys string) error {
	if dispatch == nil {
		return errors.New("missing both-slot board dispatch")
	}
	appKeys, err := ParseKeys(keys)
	if err != nil {
		return err
	}
	for _, tuple := range []*updates.BoardDispatchTuple{&dispatch.A, &dispatch.B} {
		if err := verifyDispatchTuple(tuple, b, appKeys); err != nil {
			return err
		}
	}
	return nil
}

// VerifiedDispatchSlot is one authenticated tuple with its downloaded
// selector and selector signature (paths the caller owns).
type VerifiedDispatchSlot struct {
	Tuple               updates.BoardDispatchTuple
	Selector, Signature string
}

// VerifiedDispatch is both slots.
type VerifiedDispatch struct{ A, B VerifiedDispatchSlot }

// VerifiedDispatchFiles verifies b against the base media (target and board
// base release), authenticates both tuples, then downloads each selector and
// its signature into dir by signed sha256/size. GRUB verifies the selector
// signature at boot; this only binds bytes. A failure removes every download.
func VerifiedDispatchFiles(ctx context.Context, client *http.Client, dir string, dispatch *updates.BoardDispatch, b *updates.BoardArtifact, target, baseRelease, keys string) (out *VerifiedDispatch, err error) {
	if dispatch == nil {
		return nil, errors.New("missing board dispatch")
	}
	if err = VerifyArtifact(b, target, baseRelease, keys); err != nil {
		return nil, err
	}
	if err = VerifyDispatchMetadata(dispatch, b, keys); err != nil {
		return nil, err
	}
	out = &VerifiedDispatch{}
	var created []string
	defer func() {
		if err != nil {
			for _, p := range created {
				os.Remove(p)
			}
			out = nil
		}
	}()
	for i, t := range []updates.BoardDispatchTuple{dispatch.A, dispatch.B} {
		slot := &out.A
		if i == 1 {
			slot = &out.B
		}
		slot.Tuple = t
		slot.Tuple.Signature = append([]byte(nil), t.Signature...)
		if slot.Selector, err = Download(ctx, client, dir, t.Selector.URL, t.Selector.SHA256, t.Selector.Size, SelectorLimit); err != nil {
			return out, err
		}
		created = append(created, slot.Selector)
		if slot.Signature, err = Download(ctx, client, dir, t.SelectorSignature.URL, t.SelectorSignature.SHA256, t.SelectorSignature.Size, updates.MaxBoardBootSignatureSize); err != nil {
			return out, err
		}
		created = append(created, slot.Signature)
		data, e := BoundedRegular(slot.Selector, SelectorLimit)
		if e != nil {
			return out, e
		}
		want, _ := SelectorBytes(t.RelativeDTBPath)
		if !bytes.Equal(data, want) {
			return out, errors.New("selector bytes do not match signed path")
		}
	}
	return out, nil
}
