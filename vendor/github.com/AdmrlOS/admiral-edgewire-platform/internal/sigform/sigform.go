// Package sigform checks that a hybrid identity signature is in the form its
// key calls for, for the platform's own signed records and auth messages
// (usage records, LAN bindings, rescue LAN and local mode). identity.Verify
// checks the halves a key needs; this also refuses an extra one.
package sigform

import (
	"errors"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
)

// ErrForm is returned for a signature in the wrong form for its key.
var ErrForm = errors.New("signature form does not match the key")

// Check requires sig_mldsa65 and no sig_pq for an ML-DSA-65 key (either key
// form), and sig_pq with an empty sig_mldsa65 for any other key.
func Check(pub identity.PublicKey, sig identity.Signature) error {
	if pub.Alg() == sigalg.MLDSA65 {
		if sig.PQ != nil {
			return ErrForm
		}
		return nil
	}
	if sig.PQ == nil || len(sig.MLDSA65) != 0 {
		return ErrForm
	}
	return nil
}

// Verify is Check followed by identity.Verify.
func Verify(pub identity.PublicKey, msg []byte, sig identity.Signature) error {
	if err := Check(pub, sig); err != nil {
		return err
	}
	return identity.Verify(pub, msg, sig)
}
