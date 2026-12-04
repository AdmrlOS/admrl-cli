// Package meter produces per-session usage records for billing (spec/wire.md
// section 11): application payload bytes only, counted per direction and path
// class, signed under the domain admrl-edgewire-usage.
package meter

import (
	"encoding/json"
	"errors"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/fxamacker/cbor/v2"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/sigform"
)

// Domain separates usage signatures from every other signature the device
// identity makes. edgewire-usage-v1 (QUIC packet bytes) is retired: a record
// signed under it never verifies.
const Domain = "admrl-edgewire-usage"

// Version is the record version `v`.
const Version = 2

// Path classes of a counted byte. KindNATS belongs to the internal rescue
// application and never appears in a customer record.
const (
	KindDirect   = "direct"
	KindRelayUDP = "relay_udp"
	KindRelayTLS = "relay_tls"
	KindNATS     = "nats" // internal (rescue)
)

var encMode, _ = cbor.CoreDetEncOptions().EncMode()

// Count is bytes for one path kind and direction ("tx"/"rx" from the
// emitting side's view).
type Count struct {
	Kind string `cbor:"kind" json:"kind"`
	Dir  string `cbor:"dir" json:"dir"`
	N    uint64 `cbor:"n" json:"n"`
}

// UsageRecord is published to edge.<dev>.ew.usage with
// Nats-Msg-Id "<sid>:<seq>".
type UsageRecord struct {
	V           int     `cbor:"v" json:"v"` // MUST be 2
	SID         string  `cbor:"sid" json:"sid"`
	Org         string  `cbor:"org" json:"org"`
	Dev         string  `cbor:"dev" json:"dev"`
	Seq         uint64  `cbor:"seq" json:"seq"`
	WindowStart int64   `cbor:"window_start" json:"window_start"` // unix seconds
	WindowEnd   int64   `cbor:"window_end" json:"window_end"`
	Bytes       []Count `cbor:"bytes" json:"bytes"`
	Final       bool    `cbor:"final" json:"final"`
	// Sig is the device's hybrid signature over Domain || deterministic CBOR
	// of the record without Sig (see SigningBytes). JSON carries the halves
	// as sig_ed25519 / sig_mldsa65, standard base64 as encoding/json does
	// for byte strings. A device whose key is not ML-DSA-65 signs into
	// sig_pq {alg, kid, sig} instead of sig_mldsa65.
	Sig *identity.Signature `cbor:"sig,omitempty" json:"sig,omitempty"`
}

// SigningBytes is the message the device signs: Domain followed by the
// deterministic CBOR (RFC 8949 4.2 core) of the record with Sig removed.
// bytes is always encoded as an array, never null.
func (r UsageRecord) SigningBytes() ([]byte, error) {
	if r.V != Version {
		return nil, errors.New("meter: usage record version is not 2")
	}
	r.Sig = nil
	if r.Bytes == nil {
		r.Bytes = []Count{}
	}
	b, err := encMode.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(Domain), b...), nil
}

// Sign signs the record with the device identity.
func Sign(k *identity.Keypair, r *UsageRecord) error {
	if r.V == 0 {
		r.V = Version
	}
	if r.Bytes == nil {
		r.Bytes = []Count{}
	}
	msg, err := r.SigningBytes()
	if err != nil {
		return err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return err
	}
	r.Sig = &sig
	return nil
}

// Verify checks the record's signature against the device's public key (both
// halves must verify, in the form the key calls for: sig_mldsa65 for an
// ML-DSA-65 key, sig_pq for any other). An unsigned record never verifies.
func Verify(pub identity.PublicKey, r UsageRecord) error {
	if r.Sig == nil {
		return errors.New("meter: record is not signed")
	}
	if err := sigform.Check(pub, *r.Sig); err != nil {
		return err
	}
	msg, err := r.SigningBytes()
	if err != nil {
		return err
	}
	return identity.Verify(pub, msg, *r.Sig)
}

// pqSig is a sig_pq signature without the sig_mldsa65 member.
type pqSig struct {
	Ed25519 []byte      `json:"sig_ed25519"`
	PQ      *sigalg.Sig `json:"sig_pq"`
}

// MarshalJSON is the default encoding, except that a sig_pq signature has no
// sig_mldsa65 member (spec/wire.md 11.2: sig_pq in place of sig_mldsa65;
// strict decoders refuse null).
func (r UsageRecord) MarshalJSON() ([]byte, error) {
	type plain UsageRecord
	if r.Sig == nil || r.Sig.PQ == nil || r.Sig.MLDSA65 != nil {
		return json.Marshal(plain(r))
	}
	return json.Marshal(struct {
		plain
		Sig pqSig `json:"sig"`
	}{plain(r), pqSig{r.Sig.Ed25519, r.Sig.PQ}})
}

// MsgID is the JetStream de-duplication id.
func (r UsageRecord) MsgID() string { return r.SID + ":" + itoa(r.Seq) }

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}
