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
		for _, key := range []edgewire.PublicKeyInfo{item.identity.Ed25519, item.identity.MLDSA65} {
			fmt.Fprintf(w, "admrl:   %s SHA256:%s", key.Algorithm, key.SHA256)
			if showKeys {
				fmt.Fprintf(w, " public=%s", base64.URLEncoding.EncodeToString(key.Bytes))
			}
			fmt.Fprintln(w)
		}
	}
}
