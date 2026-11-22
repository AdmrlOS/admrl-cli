package imagesig

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

const (
	maxCosignKeys  = 16
	maxCACerts     = 16
	maxIdentities  = 32
	maxPEMBytes    = 16 << 10
	maxNameLen     = 128
	maxIdentityLen = 512
)

// ValidatePolicy checks that pol is usable: keys and certificates parse, sizes
// are bounded, and a Required policy has at least one trust root. A nil policy
// is valid (not enforced). Errors wrap ErrPolicy.
func ValidatePolicy(pol *container.SignaturePolicy) error {
	if pol == nil {
		return nil
	}
	if len(pol.CosignKeys) > maxCosignKeys {
		return fmt.Errorf("%w: at most %d cosign keys", ErrPolicy, maxCosignKeys)
	}
	for i, k := range pol.CosignKeys {
		if len(k.Name) > maxNameLen {
			return fmt.Errorf("%w: cosign key %d name too long", ErrPolicy, i+1)
		}
		if len(k.PublicKey) > maxPEMBytes {
			return fmt.Errorf("%w: cosign key %d too large", ErrPolicy, i+1)
		}
		if _, err := ParseCosignKey(k.PublicKey); err != nil {
			return fmt.Errorf("cosign key %d: %w", i+1, err)
		}
	}
	hasNotation := false
	if n := pol.Notation; n != nil {
		if len(n.Name) > maxNameLen {
			return fmt.Errorf("%w: notation trust store name too long", ErrPolicy)
		}
		if len(n.CACerts) > maxCACerts {
			return fmt.Errorf("%w: at most %d notation CA certificates", ErrPolicy, maxCACerts)
		}
		for _, c := range n.CACerts {
			if len(c) > maxPEMBytes {
				return fmt.Errorf("%w: notation CA certificate too large", ErrPolicy)
			}
		}
		certs, err := ParseCertsPEM(n.CACerts)
		if err != nil {
			return err
		}
		if len(certs) == 0 && (len(n.CACerts) > 0 || len(n.TrustedIdentities) > 0) {
			return fmt.Errorf("%w: notation trust store has no certificates", ErrPolicy)
		}
		if len(certs) > 0 {
			if len(n.TrustedIdentities) == 0 {
				return fmt.Errorf("%w: notation trust store needs trustedIdentities (use \"*\" to allow any signer)", ErrPolicy)
			}
			if len(n.TrustedIdentities) > maxIdentities {
				return fmt.Errorf("%w: at most %d trusted identities", ErrPolicy, maxIdentities)
			}
			for _, id := range n.TrustedIdentities {
				if strings.TrimSpace(id) == "" || len(id) > maxIdentityLen {
					return fmt.Errorf("%w: invalid trusted identity", ErrPolicy)
				}
			}
			hasNotation = true
		}
	}
	if pol.Required && len(pol.CosignKeys) == 0 && !hasNotation {
		return fmt.Errorf("%w: signatures are required but no trusted key or certificate is configured", ErrPolicy)
	}
	return nil
}

// Merge combines policies ordered least to most specific (org, fleet,
// configuration); nil entries are skipped. Required is the OR of all levels
// ("strictest wins"). Trust roots come from the MOST SPECIFIC level that
// defines any, so a configuration can pin its own signer while inheriting the
// requirement. Returns nil when no level has a policy.
func Merge(levels ...*container.SignaturePolicy) *container.SignaturePolicy {
	var out container.SignaturePolicy
	any := false
	for _, l := range levels {
		if l == nil {
			continue
		}
		any = true
		if l.Required {
			out.Required = true
		}
		if len(l.CosignKeys) > 0 || (l.Notation != nil && len(l.Notation.CACerts) > 0) {
			out.CosignKeys = append([]container.CosignKey(nil), l.CosignKeys...)
			if l.Notation != nil {
				n := *l.Notation
				n.CACerts = append([]string(nil), n.CACerts...)
				n.TrustedIdentities = append([]string(nil), n.TrustedIdentities...)
				out.Notation = &n
			} else {
				out.Notation = nil
			}
		}
	}
	if !any {
		return nil
	}
	return &out
}

// Fingerprint is a stable hash of the trust-relevant parts of pol. The device
// stores it next to a verification record so a changed policy re-verifies.
func Fingerprint(pol *container.SignaturePolicy) string {
	if pol == nil {
		return ""
	}
	h := sha256.New()
	var parts []string
	for _, k := range pol.CosignKeys {
		parts = append(parts, "c:"+strings.TrimSpace(k.PublicKey))
	}
	if n := pol.Notation; n != nil {
		for _, c := range n.CACerts {
			parts = append(parts, "n:"+strings.TrimSpace(c))
		}
		for _, id := range n.TrustedIdentities {
			parts = append(parts, "i:"+strings.TrimSpace(id))
		}
	}
	sort.Strings(parts)
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
