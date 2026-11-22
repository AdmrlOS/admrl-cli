package imagesig

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
)

const (
	notationArtifactType = "application/vnd.cncf.notary.signature"
	notationJWSMediaType = "application/jose+json"
	notationPayloadCty   = "application/vnd.cncf.notary.payload.v1+json"

	hdrScheme   = "io.cncf.notary.signingScheme"
	hdrSigTime  = "io.cncf.notary.signingTime"
	hdrAuthTime = "io.cncf.notary.authenticSigningTime"
	hdrExpiry   = "io.cncf.notary.expiry"

	schemeX509      = "notary.x509"
	schemeAuthority = "notary.x509.signingAuthority"

	// A device with an unset RTC reports 1970 or similar; certificate and
	// expiry checks are meaningless then, so fail closed with a clear error.
	minSaneYear = 2024
)

type jwsEnvelope struct {
	Payload   string `json:"payload"`
	Protected string `json:"protected"`
	Header    struct {
		X5C []string `json:"x5c"`
	} `json:"header"`
	Signature string `json:"signature"`
}

type notationPayload struct {
	TargetArtifact struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"targetArtifact"`
}

// ParseCertsPEM parses all CERTIFICATE blocks in the given PEM strings.
func ParseCertsPEM(pems []string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, p := range pems {
		rest := []byte(p)
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%w: ca cert: %v", ErrPolicy, err)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func verifyNotation(ctx context.Context, reg Registry, repo, digest string, tr *container.NotationTrust, now time.Time) (*Result, error) {
	if now.Year() < minSaneYear {
		return nil, fmt.Errorf("system clock is not set (%s); cannot check certificate validity", now.UTC().Format(time.RFC3339))
	}
	cas, err := ParseCertsPEM(tr.CACerts)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	for _, c := range cas {
		roots.AddCert(c)
	}

	refs, err := reg.Referrers(ctx, repo, digest, notationArtifactType)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNoSignature
		}
		return nil, err
	}
	var candidates []Descriptor
	for _, r := range refs {
		if r.ArtifactType == notationArtifactType {
			candidates = append(candidates, r)
		}
	}
	if len(candidates) == 0 {
		return nil, ErrNoSignature
	}

	var last error = ErrUntrusted
	for _, c := range candidates {
		res, err := verifyNotationEnvelope(ctx, reg, repo, digest, c, roots, tr.TrustedIdentities, now)
		if err == nil {
			return res, nil
		}
		last = err
	}
	return nil, last
}

func verifyNotationEnvelope(ctx context.Context, reg Registry, repo, digest string, d Descriptor, roots *x509.CertPool, identities []string, now time.Time) (*Result, error) {
	m, err := reg.Manifest(ctx, repo, d.Digest)
	if err != nil {
		return nil, err
	}
	var man ociManifest
	if err := json.Unmarshal(m.Body, &man); err != nil {
		return nil, fmt.Errorf("signature manifest: %w", err)
	}
	if len(man.Layers) != 1 {
		return nil, fmt.Errorf("signature manifest has %d layers, want 1", len(man.Layers))
	}
	layer := man.Layers[0]
	if layer.MediaType != notationJWSMediaType {
		return nil, fmt.Errorf("unsupported signature envelope %q (only JWS is supported)", layer.MediaType)
	}
	raw, err := reg.Blob(ctx, repo, layer.Digest, maxBlobBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if "sha256:"+fmt.Sprintf("%x", sum) != layer.Digest {
		return nil, fmt.Errorf("signature envelope does not match its descriptor")
	}
	var env jwsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("signature envelope: %w", err)
	}

	protRaw, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, fmt.Errorf("protected header: %w", err)
	}
	var prot map[string]json.RawMessage
	if err := json.Unmarshal(protRaw, &prot); err != nil {
		return nil, fmt.Errorf("protected header: %w", err)
	}
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(prot[k], &s)
		return s
	}
	if str("cty") != notationPayloadCty {
		return nil, fmt.Errorf("unexpected payload content type %q", str("cty"))
	}
	// Reject unknown critical headers rather than skip checks we do not know.
	var crit []string
	_ = json.Unmarshal(prot["crit"], &crit)
	known := map[string]bool{hdrScheme: true, hdrExpiry: true, hdrAuthTime: true, hdrSigTime: true}
	for _, c := range crit {
		if !known[c] {
			return nil, fmt.Errorf("unsupported critical header %q", c)
		}
	}

	// Certificate chain, leaf first.
	if len(env.Header.X5C) == 0 {
		return nil, fmt.Errorf("signature carries no certificate chain")
	}
	if len(env.Header.X5C) > 8 {
		return nil, fmt.Errorf("certificate chain too long")
	}
	var chain []*x509.Certificate
	for _, b := range env.Header.X5C {
		der, err := base64.StdEncoding.DecodeString(b)
		if err != nil {
			return nil, fmt.Errorf("x5c: %w", err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x5c: %w", err)
		}
		chain = append(chain, c)
	}
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}

	// notary.x509 certificates must be valid now; signingAuthority ones were
	// valid at the authentic signing time.
	verifyAt := now
	switch str(hdrScheme) {
	case schemeX509:
	case schemeAuthority:
		t, err := time.Parse(time.RFC3339, str(hdrAuthTime))
		if err != nil {
			return nil, fmt.Errorf("authenticSigningTime: %w", err)
		}
		verifyAt = t
	default:
		return nil, fmt.Errorf("unsupported signing scheme %q", str(hdrScheme))
	}
	if exp := str(hdrExpiry); exp != "" {
		t, err := time.Parse(time.RFC3339, exp)
		if err != nil {
			return nil, fmt.Errorf("expiry: %w", err)
		}
		if now.After(t) {
			return nil, fmt.Errorf("signature expired at %s", t.UTC().Format(time.RFC3339))
		}
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("signing certificate lacks the digitalSignature key usage")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   verifyAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("%w: certificate chain: %v", ErrUntrusted, err)
	}

	subject := leaf.Subject.String()
	if !identityAllowed(identities, subject) {
		return nil, fmt.Errorf("%w: signer %q is not a trusted identity", ErrUntrusted, subject)
	}

	// Signature over "<protected>.<payload>".
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if err := verifyJWS(str("alg"), leaf.PublicKey, []byte(env.Protected+"."+env.Payload), sig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrusted, err)
	}

	// The signed payload must name exactly this digest.
	pl, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	var np notationPayload
	if err := json.Unmarshal(pl, &np); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if np.TargetArtifact.Digest != digest {
		return nil, fmt.Errorf("signature is for %s, not %s", np.TargetArtifact.Digest, digest)
	}
	return &Result{Format: FormatNotation, Signer: subject, Digest: digest}, nil
}

func identityAllowed(allowed []string, subject string) bool {
	for _, a := range allowed {
		a = strings.TrimSpace(a)
		if a == "*" || a == subject {
			return true
		}
	}
	return false
}

func verifyJWS(alg string, pk crypto.PublicKey, signed, sig []byte) error {
	var h crypto.Hash
	switch alg {
	case "ES256", "PS256":
		h = crypto.SHA256
	case "ES384", "PS384":
		h = crypto.SHA384
	case "ES512", "PS512":
		h = crypto.SHA512
	default:
		return fmt.Errorf("unsupported signature algorithm %q", alg)
	}
	var digest []byte
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(signed)
		digest = s[:]
	case crypto.SHA384:
		s := sha512.Sum384(signed)
		digest = s[:]
	default:
		s := sha512.Sum512(signed)
		digest = s[:]
	}
	switch k := pk.(type) {
	case *ecdsa.PublicKey:
		if !strings.HasPrefix(alg, "ES") {
			return fmt.Errorf("algorithm %s does not match an ECDSA key", alg)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return fmt.Errorf("bad ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, digest, r, s) {
			return fmt.Errorf("signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		if !strings.HasPrefix(alg, "PS") {
			return fmt.Errorf("algorithm %s does not match an RSA key", alg)
		}
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("RSA key too small")
		}
		return rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	return fmt.Errorf("unsupported signing key type %T", pk)
}
