package ewtrust

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
)

// trustEnv names a file that replaces the embedded trust file (development
// against a non-production backend). It is deliberately a file, not a flag:
// a ProxyCommand line written into ~/.ssh/config should not be able to swap
// the keys the CLI trusts.
const trustEnv = "ADMRL_EDGEWIRE_TRUST"

// ErrNoTrust is returned when no issuer keys are available. The CLI must not
// dial on an unverified grant: a compromised or spoofed API could otherwise
// point the client at any device key and read the session.
var ErrNoTrust = errors.New("EdgeWire issuer keys are not embedded in this build")

// ErrAuthFailed means an in-band issuer certificate failed verification; the
// whole response is refused (spec/trust.md section 7).
var ErrAuthFailed = errors.New("EdgeWire issuer certificate rejected")

// override, if set by SetOverride, replaces the embedded trust file.
var override []byte

// SetOverride makes the program trust b (a trust file) instead of the
// embedded production file, for a binary built for another environment.
// $ADMRL_EDGEWIRE_TRUST still wins. Call it before any session is opened;
// nil restores the embedded file.
func SetOverride(b []byte) { override = b }

// trustJSON is the production trust file (spec/trust.md section 5.3): two
// roots per scope plus the legacy issuer entries, each bounded by not_after.
// Public keys only. An override replaces it entirely.
//
//go:embed trust.json
var trustJSON []byte

// ParseConfig strictly parses a trust file. An entry without role is a
// legacy issuer entry, so files written before the trust chain still load.
// An empty list is ErrNoTrust; any malformed entry fails the whole file.
func ParseConfig(b []byte) (grant.TrustConfig, error) {
	var entries []json.RawMessage
	if json.Unmarshal(b, &entries) == nil && len(entries) == 0 {
		return grant.TrustConfig{}, ErrNoTrust
	}
	cfg, err := grant.ParseTrustConfig(b)
	if err != nil {
		return grant.TrustConfig{}, fmt.Errorf("EdgeWire issuer keys: %w", err)
	}
	return cfg, nil
}

// ParseTrust builds the rescue trust chain from a trust file. A file that
// trusts nothing in the rescue scope is an error.
func ParseTrust(b []byte) (*rescue.Chain, error) {
	cfg, err := ParseConfig(b)
	if err != nil {
		return nil, err
	}
	ch, err := rescue.NewChainConfig(cfg, rescue.ChainOptions{})
	if err != nil {
		return nil, fmt.Errorf("EdgeWire rescue issuer keys: %w", err)
	}
	return ch, nil
}

// LoadTrust returns a fresh rescue chain from JSON(). Customer sessions hand
// JSON() to the SDK, which builds the standard chain itself.
func LoadTrust() (*rescue.Chain, error) {
	b, err := JSON()
	if err != nil {
		return nil, err
	}
	return ParseTrust(b)
}

// JSON returns the trust file: the file named by $ADMRL_EDGEWIRE_TRUST if
// set, else the SetOverride bytes, else the embedded production file.
func JSON() ([]byte, error) {
	if p := os.Getenv(trustEnv); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 -- operator-chosen trust override file (development only)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", trustEnv, err)
		}
		return b, nil
	}
	if override != nil {
		return override, nil
	}
	return trustJSON, nil
}

// VerifyRescue verifies the issuer certificate sent with a rescue grant, then
// the grant (the SDK's rules, spec/trust.md section 7). The certificate must
// be for the grant's kid. One signed by no root this chain holds adds no
// trust and is ignored: the grant must then verify through a legacy entry.
// Every other certificate failure is ErrAuthFailed. An accepted certificate
// stays installed in ch for later renewals.
func VerifyRescue(ch *rescue.Chain, cert *trust.SignedObject, sg rescue.SignedGrant) (*rescue.Grant, error) {
	if cert != nil {
		c, err := trust.DecodeCert(cert.Body)
		if err != nil || c.KID != sg.KID {
			return nil, ErrAuthFailed
		}
		if _, err := ch.InstallCert(*cert, time.Now()); err != nil &&
			!errors.Is(err, trust.ErrUnknownSigner) && !errors.Is(err, trust.ErrScopeExcluded) {
			return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
		}
	}
	return rescue.Verify(ch.Store(), sg)
}

// StandardChain builds the standard-scope chain from the trust file (JSON()):
// rescue LAN dials verify device certificates, which are standard-scope
// objects, against it.
func StandardChain() (*trust.Chain, error) {
	b, err := JSON()
	if err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(b)
	if err != nil {
		return nil, err
	}
	ch, err := trust.New(cfg, trust.Options{Scopes: []string{grant.ScopeStandard}})
	if err != nil {
		return nil, fmt.Errorf("EdgeWire standard issuer keys: %w", err)
	}
	return ch, nil
}
