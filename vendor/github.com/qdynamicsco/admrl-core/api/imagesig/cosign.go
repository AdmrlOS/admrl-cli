package imagesig

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

const (
	cosignSigAnnotation = "dev.cosignproject.cosign/signature"
	cosignPayloadType   = "cosign container image signature"
)

type ociManifest struct {
	Layers []Descriptor `json:"layers"`
}

type simpleSigning struct {
	Critical struct {
		Identity struct {
			DockerReference string `json:"docker-reference"`
		} `json:"identity"`
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
}

// ParseCosignKey parses a PKIX PEM public key (ECDSA, Ed25519 or RSA).
func ParseCosignKey(pemText string) (crypto.PublicKey, error) {
	blk, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%w: cosign key is not a PEM \"PUBLIC KEY\"", ErrPolicy)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: cosign key: %v", ErrPolicy, err)
	}
	switch k.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey, *rsa.PublicKey:
		return k, nil
	}
	return nil, fmt.Errorf("%w: unsupported cosign key type %T", ErrPolicy, k)
}

func verifyCosign(ctx context.Context, reg Registry, repo, digest string, keys []container.CosignKey) (*Result, error) {
	tag := strings.Replace(digest, ":", "-", 1) + ".sig"
	m, err := reg.Manifest(ctx, repo, tag)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNoSignature
		}
		return nil, err
	}
	var man ociManifest
	if err := json.Unmarshal(m.Body, &man); err != nil {
		return nil, fmt.Errorf("signature manifest: %w", err)
	}
	if len(man.Layers) == 0 {
		return nil, ErrNoSignature
	}

	parsed := make([]crypto.PublicKey, len(keys))
	for i, k := range keys {
		pk, err := ParseCosignKey(k.PublicKey)
		if err != nil {
			return nil, err
		}
		parsed[i] = pk
	}

	var last error = ErrUntrusted
	for _, layer := range man.Layers {
		sigB64 := layer.Annotations[cosignSigAnnotation]
		if sigB64 == "" {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil {
			last = fmt.Errorf("bad signature encoding: %w", err)
			continue
		}
		if layer.Size > maxBlobBytes {
			last = fmt.Errorf("signature payload too large")
			continue
		}
		payload, err := reg.Blob(ctx, repo, layer.Digest, maxBlobBytes)
		if err != nil {
			last = err
			continue
		}
		// The payload must be the content the layer descriptor names.
		sum := sha256.Sum256(payload)
		if "sha256:"+fmt.Sprintf("%x", sum) != layer.Digest {
			last = fmt.Errorf("signature payload does not match its descriptor")
			continue
		}
		var ss simpleSigning
		if err := json.Unmarshal(payload, &ss); err != nil {
			last = fmt.Errorf("signature payload: %w", err)
			continue
		}
		if ss.Critical.Type != cosignPayloadType {
			last = fmt.Errorf("unexpected signature payload type %q", ss.Critical.Type)
			continue
		}
		if ss.Critical.Image.DockerManifestDigest != digest {
			last = fmt.Errorf("signature is for %s, not %s", ss.Critical.Image.DockerManifestDigest, digest)
			continue
		}
		for i, pk := range parsed {
			if verifyRaw(pk, payload, sig) {
				name := keys[i].Name
				if name == "" {
					name = fmt.Sprintf("key-%d", i+1)
				}
				return &Result{Format: FormatCosign, Signer: name, Digest: digest}, nil
			}
		}
		last = ErrUntrusted
	}
	return nil, last
}

// verifyRaw checks sig over payload the way cosign signs: ECDSA/RSA-PKCS1v15
// over SHA-256 of the payload, Ed25519 over the payload itself.
func verifyRaw(pk crypto.PublicKey, payload, sig []byte) bool {
	switch k := pk.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(payload)
		return ecdsa.VerifyASN1(k, h[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, payload, sig)
	case *rsa.PublicKey:
		h := sha256.Sum256(payload)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	return false
}
