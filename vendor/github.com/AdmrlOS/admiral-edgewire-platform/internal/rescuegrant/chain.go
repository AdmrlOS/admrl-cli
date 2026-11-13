package grant

import (
	"sync"
	"time"

	customer "github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
)

// Chain is the rescue-scope trust chain (spec/trust.md). It reuses the
// mirrored, scope-generic trustchain.Chain restricted to the rescue scope and
// keeps a rescue TrustStore in step with the chain's issuer set, so rescue
// verification (Verify, rescue.Verify) keeps its own store type and never
// consults customer entries. The store returned by Store is owned by the
// chain: do not Add to it directly, every chain mutation replaces its keys.
type Chain struct {
	mu    sync.Mutex
	chain *trustchain.Chain
	store *TrustStore
}

// ChainOptions configures NewChain.
type ChainOptions struct {
	// Now is the rescue TrustStore clock; nil uses time.Now.
	Now func() time.Time
	// BundleLegacy trusts a bundle's legacy rescue entries directly. Set it
	// only where the bundle arrives over an authenticated issuer channel
	// (devices); see trustchain.Options.
	BundleLegacy bool
	// MaxCertified bounds certified entries; 0 = trustchain default.
	MaxCertified int
}

// NewChain builds the rescue chain from a trust file (roots and legacy
// issuer entries; spec/trust.md section 5.3, parsed strictly). Entries of
// other scopes are ignored; a file without any rescue root or legacy rescue
// entry is an error.
func NewChain(trustJSON []byte, o ChainOptions) (*Chain, error) {
	cfg, err := customer.ParseTrustConfig(trustJSON)
	if err != nil {
		return nil, err
	}
	return NewChainConfig(cfg, o)
}

// NewChainConfig is NewChain over an already parsed configuration.
func NewChainConfig(cfg customer.TrustConfig, o ChainOptions) (*Chain, error) {
	ch, err := trustchain.New(cfg, trustchain.Options{Scopes: []string{ScopeRescue}, Now: o.Now, MaxCertified: o.MaxCertified, BundleLegacy: o.BundleLegacy})
	if err != nil {
		return nil, err
	}
	c := &Chain{chain: ch, store: NewTrustStore()}
	c.store.Now = o.Now
	c.sync()
	return c, nil
}

// sync copies the chain's rescue issuer entries into the rescue store.
func (c *Chain) sync() {
	keys := map[string]TrustedKey{}
	for kid, e := range c.chain.Store().Entries() {
		if e.Scope != ScopeRescue {
			continue // unreachable with Scopes=[rescue]; fail closed anyway
		}
		keys[kid] = TrustedKey{Scope: e.Scope, Pub: e.Pub, NotBefore: e.NotBefore, NotAfter: e.NotAfter, Certified: e.Certified}
	}
	c.store.replace(keys)
}

func (c *Chain) do(f func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := f()
	c.sync()
	return err
}

// Store is the rescue issuer trust set for rescue.Verify and the rescue
// client/server options.
func (c *Chain) Store() *TrustStore { return c.store }

// Roots returns the usable rescue roots by kid.
func (c *Chain) Roots() map[string]trustchain.Root { return c.chain.Roots() }

// State returns the revocation state to persist (spec/trust.md 4.2).
func (c *Chain) State() trustchain.State { return c.chain.State() }

// Restore applies a persisted revocation state.
func (c *Chain) Restore(s trustchain.State) {
	_ = c.do(func() error { c.chain.Restore(s); return nil })
}

// VerifyCert verifies a rescue issuer certificate without installing it.
func (c *Chain) VerifyCert(o trustchain.SignedObject, now time.Time) (*trustchain.IssuerCert, error) {
	return c.chain.VerifyCert(o, now)
}

// InstallCert verifies and installs a rescue issuer certificate.
func (c *Chain) InstallCert(o trustchain.SignedObject, now time.Time) (cert *trustchain.IssuerCert, err error) {
	err = c.do(func() error { cert, err = c.chain.InstallCert(o, now); return err })
	return cert, err
}

// AcceptList verifies and applies a rescue revocation list.
func (c *Chain) AcceptList(o trustchain.SignedObject, now time.Time) error {
	return c.do(func() error { return c.chain.AcceptList(o, now) })
}

// InstallBundle applies the rescue part of a trust bundle.
func (c *Chain) InstallBundle(b trustchain.TrustBundle, now time.Time) error {
	return c.do(func() error { return c.chain.InstallBundle(b, now) })
}
