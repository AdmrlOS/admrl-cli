package updates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// HistoricalOriginal transports an independently signed complete admission.
// URLs are coordinates only: AdmissionStatement signs exact identities, paths
// and all companion digests/sizes, not network authority or downloaded keys.
// No key material is carried; trust comes from running-channel configuration.
type HistoricalOriginal struct {
	CatalogID          string             `json:"catalog_id" bson:"_id" cbor:"1,keyasint"`
	Schema             string             `json:"schema" bson:"schema" cbor:"2,keyasint"`
	Dispatch           BoardDispatchTuple `json:"dispatch" bson:"dispatch" cbor:"3,keyasint"`
	DTBSignature       BoardDispatchBlob  `json:"dtb_signature" bson:"dtb_signature" cbor:"4,keyasint"`
	ArchivePath        string             `json:"archive_path" bson:"archive_path" cbor:"5,keyasint"`
	Archive            BoardDispatchBlob  `json:"archive" bson:"archive" cbor:"6,keyasint"`
	ArchiveSignature   BoardDispatchBlob  `json:"archive_signature" bson:"archive_signature" cbor:"7,keyasint"`
	SelectorPath       string             `json:"selector_path" bson:"selector_path" cbor:"8,keyasint"`
	EvidenceSHA256     string             `json:"evidence_sha256" bson:"evidence_sha256" cbor:"9,keyasint"`
	Evidence           BoardDispatchBlob  `json:"evidence" bson:"evidence" cbor:"10,keyasint"`
	EvidenceSignature  BoardDispatchBlob  `json:"evidence_signature" bson:"evidence_signature" cbor:"11,keyasint"`
	Compatible         string             `json:"compatible" bson:"compatible" cbor:"12,keyasint"`
	AdmissionKeyID     string             `json:"admission_key_id" bson:"admission_key_id" cbor:"13,keyasint"`
	AdmissionSignature []byte             `json:"admission_signature" bson:"admission_signature" cbor:"14,keyasint"`
	// Signatures is the algorithm-tagged list over AdmissionStatement() (sigverify).
	Signatures []sigverify.Sig `json:"signatures,omitempty" bson:"signatures,omitempty" cbor:"15,keyasint,omitempty"`
}

func HistoricalCatalogID(d *BoardDispatchTuple) string {
	h := sha256.New()
	h.Write(d.Statement())
	h.Write(d.Signature)
	return hex.EncodeToString(h.Sum(nil))
}
func (h *HistoricalOriginal) AdmissionStatement() []byte {
	return []byte(fmt.Sprintf("admiral-historical-admission/v1\ncatalog=%s\ncompatible=%s\narchive_path=%s\narchive=%s\narchive_size=%d\narchive_sig=%s\narchive_sig_size=%d\nselector_path=%s\nevidence=%s\nevidence_size=%d\nevidence_sig=%s\nevidence_sig_size=%d\n", h.CatalogID, h.Compatible, h.ArchivePath, h.Archive.SHA256, h.Archive.Size, h.ArchiveSignature.SHA256, h.ArchiveSignature.Size, h.SelectorPath, h.Evidence.SHA256, h.Evidence.Size, h.EvidenceSignature.SHA256, h.EvidenceSignature.Size))
}
func (h *HistoricalOriginal) ValidateShape() error {
	if h == nil {
		return errors.New("historical original missing")
	}
	if e := h.Dispatch.Validate(); e != nil {
		return e
	}
	if h.Schema != "admiral.historical-original/v1" || h.CatalogID != HistoricalCatalogID(&h.Dispatch) || h.Dispatch.RelativeDTBPath == BoardFile {
		return errors.New("historical identity mismatch")
	}
	if h.ArchivePath != "rootfs.cpio" && h.ArchivePath != "boot/rootfs.cpio" {
		return errors.New("invalid historical archive path")
	}
	if h.SelectorPath != "admrl-dtb.path" && h.SelectorPath != "boot/admrl-dtb.path" {
		return errors.New("invalid historical selector path")
	}
	if len(h.Compatible) < 1 || len(h.Compatible) > 255 {
		return errors.New("historical compatible missing")
	}
	for _, c := range h.Compatible {
		if c < 33 || c > 126 {
			return errors.New("invalid historical compatible")
		}
	}
	if h.DTBSignature.SHA256 != h.Dispatch.DTBSignatureSHA256 || h.DTBSignature.Size != h.Dispatch.DTBSignatureSize || h.EvidenceSHA256 != h.Evidence.SHA256 {
		return errors.New("historical evidence mismatch")
	}
	for i, b := range h.Blobs() {
		max := int64(65536)
		if i == 1 {
			max = 256 << 20
		}
		if i == 3 {
			max = 255
		}
		if i == 5 {
			max = 4 << 20
		}
		if i == 6 {
			max = 64
		}
		if e := b.Validate(max); e != nil {
			return e
		}
	}
	if len(h.AdmissionSignature) != ed25519.SignatureSize || h.AdmissionKeyID == "" {
		return errors.New("historical admission signature missing")
	}
	return nil
}
func (h *HistoricalOriginal) Verify(keys map[string]ed25519.PublicKey) error {
	if e := h.ValidateShape(); e != nil {
		return e
	}
	if e := h.Dispatch.Verify(keys); e != nil {
		return e
	}
	key := keys[h.AdmissionKeyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, h.AdmissionStatement(), h.AdmissionSignature) {
		return errors.New("historical admission unauthorized")
	}
	return nil
}
func (h *HistoricalOriginal) Clone() *HistoricalOriginal {
	if h == nil {
		return nil
	}
	c := *h
	c.Dispatch = *h.Dispatch.Clone()
	c.AdmissionSignature = append([]byte(nil), h.AdmissionSignature...)
	c.Signatures = cloneSigs(h.Signatures)
	return &c
}
func (h *HistoricalOriginal) Blobs() []BoardDispatchBlob {
	return []BoardDispatchBlob{h.DTBSignature, h.Archive, h.ArchiveSignature, h.Dispatch.Selector, h.Dispatch.SelectorSignature, h.Evidence, h.EvidenceSignature}
}
func (h *HistoricalOriginal) ArtifactURLs() []string {
	var out []string
	for _, b := range h.Blobs() {
		out = append(out, b.URL)
	}
	return out
}

// MaxHistoricalOriginalJSON bounds the JSON of one HistoricalOriginal: room
// for tagged triples on both the admission and its dispatch tuple.
const MaxHistoricalOriginalJSON = 96 << 10

// Strict decode bounds the envelope and rejects unknown/duplicate/missing fields.
func (h *HistoricalOriginal) UnmarshalJSON(data []byte) error {
	if len(data) > MaxHistoricalOriginalJSON {
		return errors.New("historical envelope too large")
	}
	type plain HistoricalOriginal
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	allowed := []string{"catalog_id", "schema", "dispatch", "dtb_signature", "archive_path", "archive", "archive_signature", "selector_path", "evidence_sha256", "evidence", "evidence_signature", "compatible", "admission_key_id", "admission_signature"}
	optional := 0
	if v, ok := raw["signatures"]; ok {
		if string(v) == "null" {
			return errors.New("historical envelope null signatures")
		}
		optional = 1
	}
	if len(raw) != len(allowed)+optional {
		return errors.New("historical envelope fields")
	}
	for _, k := range allowed {
		if v, ok := raw[k]; !ok || string(v) == "null" {
			return errors.New("historical envelope missing field")
		}
	}
	// Existing tuple strict decoder closes nested signed DTO. Require a unique
	// top-level object using the same token walk, not map overwrite semantics.
	dec := json.NewDecoder(bytes.NewReader(data))
	seen := map[string]bool{}
	tok, e := dec.Token()
	if e != nil || tok != json.Delim('{') {
		return errors.New("historical envelope object required")
	}
	for dec.More() {
		k, e := dec.Token()
		if e != nil {
			return e
		}
		s, ok := k.(string)
		if !ok || seen[s] {
			return errors.New("duplicate historical field")
		}
		seen[s] = true
		var v json.RawMessage
		if e = dec.Decode(&v); e != nil {
			return e
		}
	}
	for _, k := range []string{"dtb_signature", "archive", "archive_signature", "evidence", "evidence_signature"} {
		var b map[string]json.RawMessage
		if e = json.Unmarshal(raw[k], &b); e != nil {
			return e
		}
		if len(b) != 3 || b["url"] == nil || b["sha256"] == nil || b["size"] == nil {
			return errors.New("invalid historical blob fields")
		}
		dd := json.NewDecoder(bytes.NewReader(raw[k]))
		dd.Token()
		seen := map[string]bool{}
		for dd.More() {
			k, e := dd.Token()
			if e != nil {
				return e
			}
			key := k.(string)
			if seen[key] {
				return errors.New("duplicate historical blob field")
			}
			seen[key] = true
			var v json.RawMessage
			if e = dd.Decode(&v); e != nil {
				return e
			}
			if string(v) == "null" {
				return errors.New("null historical blob field")
			}
		}
	}
	var p plain
	if e = json.Unmarshal(data, &p); e != nil {
		return e
	}
	*h = HistoricalOriginal(p)
	return nil
}
