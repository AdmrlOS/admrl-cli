package cli

import (
	"encoding/base64"
	"fmt"
	"github.com/AdmrlOS/edgewire"
	"io"
)

// Accept only the SDK's public, authenticated snapshot; never transport credentials.
func writeSDKIdentity(w io.Writer, info edgewire.IdentityInfo, showKeys bool) {
	if !info.Verified {
		return
	}
	for _, item := range []struct {
		label    string
		identity edgewire.PublicIdentity
	}{{"local client", info.Client}, {"authenticated device", info.Device}, {"verified issuer " + info.IssuerKID, info.Issuer}} {
		fmt.Fprintf(w, "admrl: %s hybrid SHA256:%s\n", item.label, item.identity.SHA256)
		// PQ is the post-quantum half of any algorithm (the SDK repeats it in
		// MLDSA65 for an ML-DSA-65 key; a value built without PQ has only that).
		pq := item.identity.PQ
		if pq.Algorithm == "" {
			pq = item.identity.MLDSA65
		}
		for _, key := range []edgewire.PublicKeyInfo{item.identity.Ed25519, pq} {
			fmt.Fprintf(w, "admrl:   %s SHA256:%s", key.Algorithm, key.SHA256)
			if showKeys {
				fmt.Fprintf(w, " public=%s", base64.URLEncoding.EncodeToString(key.Bytes))
			}
			fmt.Fprintln(w)
		}
	}
}
