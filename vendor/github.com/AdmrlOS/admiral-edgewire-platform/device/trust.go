package device

import (
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
)

// Trust is the device's customer (standard scope) issuer trust chain
// (spec/trust.md). Its Store is what Config.Trust takes. Bundles arrive over
// the agent's authenticated TLS renew channel, so bundle legacy entries are
// trusted directly (trustchain.Options.BundleLegacy). The agent persists
// State with its trust cache and calls Restore before installing anything
// after a restart (spec/trust.md section 4.2). Rescue grants are verified
// with the separate rescue chain (platform rescue.NewChain with
// ChainOptions.BundleLegacy); feed it the same bundle.
type Trust struct{ ch *trustchain.Chain }

// NewTrust builds the chain from a trust file (roots and legacy issuer
// entries, parsed strictly; rescue-scope entries are ignored). now is the
// store clock (nil: time.Now).
func NewTrust(trustJSON []byte, now func() time.Time) (*Trust, error) {
	cfg, err := grant.ParseTrustConfig(trustJSON)
	if err != nil {
		return nil, err
	}
	return NewTrustConfig(cfg, now)
}

// NewTrustConfig is NewTrust over an already parsed configuration.
func NewTrustConfig(cfg grant.TrustConfig, now func() time.Time) (*Trust, error) {
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: []string{grant.ScopeStandard}, Now: now, BundleLegacy: true})
	if err != nil {
		return nil, err
	}
	return &Trust{ch: ch}, nil
}

// Store is the issuer trust set for Config.Trust.
func (t *Trust) Store() *grant.TrustStore { return t.ch.Store() }

// InstallBundle applies a bundle; every valid object is applied and the
// error joins the rejections.
func (t *Trust) InstallBundle(b trustchain.TrustBundle, now time.Time) error {
	return t.ch.InstallBundle(b, now)
}

// InstallCert verifies and installs one issuer certificate.
func (t *Trust) InstallCert(o trustchain.SignedObject, now time.Time) (*trustchain.IssuerCert, error) {
	return t.ch.InstallCert(o, now)
}

// AcceptList verifies and applies one revocation list.
func (t *Trust) AcceptList(o trustchain.SignedObject, now time.Time) error {
	return t.ch.AcceptList(o, now)
}

// State is the revocation state to persist (JSON-serialisable).
func (t *Trust) State() trustchain.State { return t.ch.State() }

// Restore applies a persisted state; it never lowers an accepted seq.
func (t *Trust) Restore(s trustchain.State) { t.ch.Restore(s) }

// Chain is the underlying standard chain, for verifiers of LAN objects
// (device certificates) outside this package.
func (t *Trust) Chain() *trustchain.Chain { return t.ch }

// Roots returns the usable standard roots by kid.
func (t *Trust) Roots() map[string]trustchain.Root { return t.ch.Roots() }
