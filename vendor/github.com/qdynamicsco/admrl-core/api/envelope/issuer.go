package envelope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// IssuerSchema is the schema string of an issuer certificate.
const IssuerSchema = "admiral.envelope-issuer/v1"

// MaxIssuerSize bounds an issuer certificate document.
const MaxIssuerSize = 16 << 10

// MaxIssuerLifetime bounds NotAfter - NotBefore.
const MaxIssuerLifetime = 35 * 24 * time.Hour

// Issuer is the root-class certificate of the envelope issuer: strict JSON,
// signed as the bytes delivered (sigverify.PurposeEnvelopeIssuer).
type Issuer struct {
	Schema    string    `json:"schema"` // IssuerSchema
	KID       string    `json:"kid"`
	Serial    uint64    `json:"serial"` // >= 1; a device never goes back to a lower one
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// Enforce: devices refuse unsigned acting messages while they hold this
	// certificate (and after it expires, until a valid one arrives).
	Enforce bool `json:"enforce"`
	// Keys holds exactly one Ed25519 and one ML-DSA-87 key.
	Keys []sigverify.Key `json:"keys"`
}

// IssuerDelivery carries a signed issuer certificate: the document as signed
// and its tagged signatures. In JSON (the backend's ENVELOPE_ISSUER_CERT)
// Cert is unpadded base64url.
type IssuerDelivery struct {
	Cert       sigverify.Base64URL `json:"cert" cbor:"1,keyasint"`
	Signatures []sigverify.Sig     `json:"signatures" cbor:"2,keyasint"`
}

// Validate checks the delivery's shape: a certificate of 1..MaxIssuerSize
// bytes and 1..sigverify.MaxSigs signatures. It verifies nothing.
func (d *IssuerDelivery) Validate() error {
	switch {
	case len(d.Cert) == 0 || len(d.Cert) > MaxIssuerSize:
		return fmt.Errorf("%w: issuer delivery certificate size", ErrMalformed)
	case len(d.Signatures) == 0 || len(d.Signatures) > sigverify.MaxSigs:
		return fmt.Errorf("%w: issuer delivery signature count", ErrMalformed)
	}
	return nil
}

var issuerFields = []string{"schema", "kid", "serial", "not_before", "not_after", "enforce", "keys"}

// ParseIssuer decodes an issuer certificate whose signature the caller has
// verified (or use VerifyIssuer). It refuses inputs over MaxIssuerSize,
// unknown, missing or duplicate members, trailing data, another schema, a kid
// that is not 1..MaxKID printable ASCII bytes, serial 0, a lifetime that is
// not positive or over MaxIssuerLifetime, and keys other than exactly one
// Ed25519 and one ML-DSA-87 of the right sizes. It does not check the time.
func ParseIssuer(data []byte) (*Issuer, error) {
	if len(data) > MaxIssuerSize {
		return nil, errors.New("envelope: issuer certificate too large")
	}
	if err := uniqueNames(data); err != nil {
		return nil, fmt.Errorf("envelope: issuer certificate: %w", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, fmt.Errorf("envelope: issuer certificate: %w", err)
	}
	for _, f := range issuerFields {
		if _, ok := members[f]; !ok {
			return nil, fmt.Errorf("envelope: issuer certificate: missing %q", f)
		}
	}
	var c Issuer
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("envelope: issuer certificate: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("envelope: issuer certificate: trailing data")
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("envelope: issuer certificate: %w", err)
	}
	return &c, nil
}

func (c *Issuer) validate() error {
	life := c.NotAfter.Sub(c.NotBefore)
	switch {
	case c.Schema != IssuerSchema:
		return fmt.Errorf("unknown schema %q", c.Schema)
	case !plain(c.KID, MaxKID):
		return errors.New("bad kid")
	case c.Serial == 0:
		return errors.New("serial 0")
	case life <= 0 || life > MaxIssuerLifetime:
		return fmt.Errorf("lifetime %s", life)
	case len(c.Keys) != 2:
		return errors.New("want one Ed25519 and one ML-DSA-87 key")
	}
	have := map[string]bool{}
	for _, k := range c.Keys {
		a, ok := sigverify.Lookup(k.Alg)
		switch {
		case k.Alg != sigverify.AlgEd25519 && k.Alg != sigverify.AlgMLDSA87:
			return fmt.Errorf("alg %q not allowed", k.Alg)
		case have[k.Alg]:
			return fmt.Errorf("duplicate alg %q", k.Alg)
		case !ok || len(k.Key) != a.PubSize:
			return fmt.Errorf("%s key is %d bytes", k.Alg, len(k.Key))
		}
		have[k.Alg] = true
	}
	return nil
}

// VerifyIssuer verifies a delivered certificate against the release trust
// set under pol (sigverify.PurposeEnvelopeIssuer), then parses it. It does
// not check the time or the serial: see Current.
func VerifyIssuer(releaseTrust []sigverify.Entry, pol *sigverify.Policy, d *IssuerDelivery) (*Issuer, error) {
	if d == nil {
		return nil, errors.New("envelope: no issuer delivery")
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if _, err := sigverify.Verify(releaseTrust, pol, sigverify.PurposeEnvelopeIssuer, d.Cert, d.Signatures); err != nil {
		return nil, fmt.Errorf("envelope: issuer certificate: %w", err)
	}
	return ParseIssuer(d.Cert)
}

// Current reports whether now is within [NotBefore, NotAfter).
func (c *Issuer) Current(now time.Time) bool {
	return !now.Before(c.NotBefore) && now.Before(c.NotAfter)
}

// Entry is the trust entry envelopes verify against: role
// sigverify.RoleEnvelope, the Ed25519 key in Pub and ML-DSA-87 in Keys.
func (c *Issuer) Entry() sigverify.Entry {
	e := sigverify.Entry{KeyID: c.KID, Role: sigverify.RoleEnvelope}
	for _, k := range c.Keys {
		if k.Alg == sigverify.AlgEd25519 {
			e.Pub = k.Key
		} else {
			e.Keys = append(e.Keys, k)
		}
	}
	return e
}

// uniqueNames refuses a JSON document in which any object names a member
// twice (encoding/json keeps the last one silently).
func uniqueNames(data []byte) error {
	type frame struct {
		obj   bool
		names map[string]bool
		key   bool // the next token of this object is a member name
	}
	var stack []*frame
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				stack = append(stack, &frame{obj: v == '{', names: map[string]bool{}, key: true})
				continue
			}
			stack = stack[:len(stack)-1]
			if n := len(stack); n > 0 && stack[n-1].obj {
				stack[n-1].key = true
			}
			continue
		case string:
			if top != nil && top.obj && top.key {
				if top.names[v] {
					return fmt.Errorf("duplicate member %q", v)
				}
				top.names[v] = true
				top.key = false
				continue
			}
		}
		if top != nil && top.obj {
			top.key = true
		}
	}
}
