package updates

// BoardDispatch is the adopted existing admiral-board-dispatch/v1 catalog DTO.
// It authenticates installation expectations, not boot-time freshness. Only the
// existing independently configured release/application signer is authority.
import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"regexp"
	"strings"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

type BoardDispatchBlob struct {
	URL    string `json:"url" bson:"url" cbor:"1,keyasint"`
	SHA256 string `json:"sha256" bson:"sha256" cbor:"2,keyasint"`
	Size   int64  `json:"size" bson:"size" cbor:"3,keyasint"`
}
type BoardDispatchTuple struct {
	BoardID            string            `json:"board_id" bson:"board_id" cbor:"1,keyasint"`
	Revision           uint32            `json:"revision" bson:"revision" cbor:"2,keyasint"`
	BaseTarget         string            `json:"base_target" bson:"base_target" cbor:"3,keyasint"`
	BaseVersion        string            `json:"base_version" bson:"base_version" cbor:"4,keyasint"`
	BaseRelease        string            `json:"base_release" bson:"base_release" cbor:"5,keyasint"`
	RelativeDTBPath    string            `json:"relative_dtb_path" bson:"relative_dtb_path" cbor:"6,keyasint"`
	DTBSHA256          string            `json:"dtb_sha256" bson:"dtb_sha256" cbor:"7,keyasint"`
	DTBSize            int64             `json:"dtb_size" bson:"dtb_size" cbor:"8,keyasint"`
	DTBSignatureSHA256 string            `json:"dtb_signature_sha256" bson:"dtb_signature_sha256" cbor:"9,keyasint"`
	DTBSignatureSize   int64             `json:"dtb_signature_size" bson:"dtb_signature_size" cbor:"10,keyasint"`
	Selector           BoardDispatchBlob `json:"selector" bson:"selector" cbor:"11,keyasint"`
	SelectorSignature  BoardDispatchBlob `json:"selector_signature" bson:"selector_signature" cbor:"12,keyasint"`
	KeyID              string            `json:"key_id" bson:"key_id" cbor:"13,keyasint"`
	Signature          []byte            `json:"signature" bson:"signature" cbor:"14,keyasint"`
	// Signatures is the algorithm-tagged list over Statement() (sigverify).
	Signatures []sigverify.Sig `json:"signatures,omitempty" bson:"signatures,omitempty" cbor:"15,keyasint,omitempty"`
}
type BoardDispatch struct {
	A BoardDispatchTuple `json:"a" bson:"a" cbor:"1,keyasint"`
	B BoardDispatchTuple `json:"b" bson:"b" cbor:"2,keyasint"`
}

// Check exact spelling, duplicates and required keys before encoding/json can
// merge duplicate objects or match case-insensitive field aliases. A key
// ending in "?" is optional.
func exactBoardObject(data []byte, nullable string, keys ...string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("expected board JSON object")
	}
	required := map[string]bool{} // allowed key -> required
	nreq := 0
	for _, k := range keys {
		name, optional := strings.CutSuffix(k, "?")
		required[name] = !optional
		if !optional {
			nreq++
		}
	}
	out := map[string]json.RawMessage{}
	present := 0
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		k, ok := t.(string)
		req, known := required[k]
		if !ok || !known || out[k] != nil {
			return nil, errors.New("unknown or duplicate board JSON field")
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return nil, err
		}
		if k != nullable && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, errors.New("null board JSON field")
		}
		out[k] = raw
		if req {
			present++
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing board JSON")
	}
	if present != nreq {
		return nil, errors.New("missing board JSON field")
	}
	return out, nil
}
func (b *BoardDispatch) UnmarshalJSON(data []byte) error {
	if _, err := exactBoardObject(data, "", "a", "b"); err != nil {
		return err
	}
	type plain BoardDispatch
	return json.Unmarshal(data, (*plain)(b))
}
func (b *BoardDispatchTuple) UnmarshalJSON(data []byte) error {
	fields, err := exactBoardObject(data, "signature", "board_id", "revision", "base_target", "base_version", "base_release", "relative_dtb_path", "dtb_sha256", "dtb_size", "dtb_signature_sha256", "dtb_signature_size", "selector", "selector_signature", "key_id", "signature", "signatures?")
	if err != nil {
		return err
	}
	// A legacy v1 slot reports the zero tuple (nil signature marshals as null);
	// accept exactly that, like CBOR, and nothing partial.
	if bytes.Equal(bytes.TrimSpace(fields["signature"]), []byte("null")) {
		type plain BoardDispatchTuple
		var z plain
		if err := json.Unmarshal(data, &z); err != nil {
			return err
		}
		if !reflect.DeepEqual(z, plain{}) {
			return errors.New("null board JSON field")
		}
		*b = BoardDispatchTuple{}
		return nil
	}
	var signature string
	if err := json.Unmarshal(fields["signature"], &signature); err != nil {
		return err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(raw) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(raw) != signature {
		return errors.New("dispatch signature must be canonical base64 Ed25519")
	}
	type plain BoardDispatchTuple
	return json.Unmarshal(data, (*plain)(b))
}
func (b *BoardDispatchBlob) UnmarshalJSON(data []byte) error {
	if _, err := exactBoardObject(data, "", "url", "sha256", "size"); err != nil {
		return err
	}
	type plain BoardDispatchBlob
	return json.Unmarshal(data, (*plain)(b))
}
func (b *BoardDispatchTuple) Statement() []byte {
	return []byte(fmt.Sprintf("admiral-board-dispatch/v1\nboard=%s\nrevision=%d\ntarget=%s\nversion=%s\nbase_release=%s\npath=%s\ndtb=%s\ndtb_size=%d\ndtb_sig=%s\ndtb_sig_size=%d\nselector=%s\nselector_size=%d\nselector_sig=%s\nselector_sig_size=%d\n", b.BoardID, b.Revision, b.BaseTarget, b.BaseVersion, b.BaseRelease, b.RelativeDTBPath, b.DTBSHA256, b.DTBSize, b.DTBSignatureSHA256, b.DTBSignatureSize, b.Selector.SHA256, b.Selector.Size, b.SelectorSignature.SHA256, b.SelectorSignature.Size))
}

const BoardSelectorFile = "admrl-dtb.path"
const BoardSelectorSignatureFile = "admrl-dtb.path.sig"
const BoardDispatchRecordFile = "board-dispatch-v1.json"
const MaxBoardSelectorSize = 255

var boardDispatchPath = regexp.MustCompile(`^(boot/)?[A-Za-z0-9][A-Za-z0-9_.-]*\.dtb$`)

func BoardSelectorBytes(path string) ([]byte, error) {
	data := []byte("admiral-dtb-path/v1\n" + path + "\n")
	if !boardDispatchPath.MatchString(path) || strings.Contains(path, "..") || len(data) > MaxBoardSelectorSize {
		return nil, errors.New("invalid signed selector path")
	}
	return data, nil
}
func (b BoardDispatchBlob) Validate(max int64) error {
	u, e := url.Parse(b.URL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(b.URL, "#") || b.Size <= 0 || b.Size > max || !boardDigest(b.SHA256) {
		return errors.New("invalid dispatch blob")
	}
	return nil
}
func boardDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (t *BoardDispatchTuple) Validate() error {
	if t == nil {
		return errors.New("missing signed dispatch tuple")
	}
	// Reuse EXACT v2 identity and digest rules without changing either statement.
	a := BoardArtifact{BoardID: t.BoardID, Revision: t.Revision, BaseTarget: t.BaseTarget, BaseVersion: t.BaseVersion, BaseRelease: t.BaseRelease, URL: t.Selector.URL, SHA256: t.DTBSHA256, Size: t.DTBSize, KeyID: t.KeyID, Signature: t.Signature, BootSignature: &BoardBootSignature{URL: t.SelectorSignature.URL, SHA256: t.DTBSignatureSHA256, Size: t.DTBSignatureSize}}
	if e := a.Validate(); e != nil {
		return e
	}
	expected, e := BoardSelectorBytes(t.RelativeDTBPath)
	if e != nil {
		return e
	}
	if e = t.Selector.Validate(MaxBoardSelectorSize); e != nil {
		return e
	}
	if int64(len(expected)) != t.Selector.Size {
		return errors.New("selector size does not match exact path grammar")
	}
	return t.SelectorSignature.Validate(MaxBoardBootSignatureSize)
}

// Bind authenticates identity equality only. The caller must verify BOTH signed
// statements under independently configured channel release keys.
func (t *BoardDispatchTuple) Bind(a *BoardArtifact) error {
	if e := t.Validate(); e != nil {
		return e
	}
	if a == nil || a.BootSignature == nil {
		return errors.New("dispatch requires signed board pair")
	}
	if e := a.Validate(); e != nil {
		return e
	}
	if t.BoardID != a.BoardID || t.Revision != a.Revision || t.BaseTarget != a.BaseTarget || t.BaseVersion != a.BaseVersion || t.BaseRelease != a.BaseRelease || t.DTBSHA256 != a.SHA256 || t.DTBSize != a.Size || t.DTBSignatureSHA256 != a.BootSignature.SHA256 || t.DTBSignatureSize != a.BootSignature.Size {
		return errors.New("dispatch/catalog pair mismatch")
	}
	return nil
}
func (t *BoardDispatchTuple) Verify(keys map[string]ed25519.PublicKey) error {
	if e := t.Validate(); e != nil {
		return e
	}
	k := keys[t.KeyID]
	if len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, t.Statement(), t.Signature) {
		return errors.New("invalid dispatch application signature")
	}
	return nil
}
func (t *BoardDispatchTuple) Clone() *BoardDispatchTuple {
	if t == nil {
		return nil
	}
	c := *t
	c.Signature = append([]byte(nil), t.Signature...)
	c.Signatures = cloneSigs(t.Signatures)
	return &c
}
