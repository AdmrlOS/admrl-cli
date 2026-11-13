package cli

import (
	"bytes"
	"github.com/AdmrlOS/edgewire"
	"strings"
	"testing"
)

func TestSDKIdentityDiagnosticsOnlyPublicAndOptIn(t *testing.T) {
	var out bytes.Buffer
	key := edgewire.PublicIdentity{SHA256: "hybrid-fingerprint", Ed25519: edgewire.PublicKeyInfo{Algorithm: "Ed25519", Bytes: []byte("public-ed"), SHA256: "ed-fingerprint"}, MLDSA65: edgewire.PublicKeyInfo{Algorithm: "ML-DSA-65", Bytes: []byte("public-pq"), SHA256: "pq-fingerprint"}}
	info := edgewire.IdentityInfo{Verified: true, IssuerKID: "issuer-kid", Client: key, Device: key, Issuer: key}
	writeSDKIdentity(&out, info, false)
	for _, label := range []string{"local client", "authenticated device", "verified issuer", "Ed25519", "ML-DSA-65", "ed-fingerprint"} {
		if !strings.Contains(out.String(), label) {
			t.Errorf("missing %s", label)
		}
	}
	if strings.Contains(out.String(), "cHVibGljLWVk") {
		t.Fatal("public bytes printed without opt-in")
	}
	out.Reset()
	writeSDKIdentity(&out, info, true)
	if !strings.Contains(out.String(), "cHVibGljLWVk") {
		t.Fatal("explicit public key display missing")
	}
	out.Reset()
	writeSDKIdentity(&out, edgewire.IdentityInfo{}, true)
	if out.Len() != 0 {
		t.Fatal("unverified identity printed")
	}
}
