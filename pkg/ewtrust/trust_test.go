package ewtrust

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
)

// embeddedSHA256 pins pkg/ewtrust/trust.json, the production trust file from
// the root ceremony. Changing the embedded keys must change this line.
const embeddedSHA256 = "abeb4df81c965805f450289cdedecd6cc48bb2f85da2fab13de856e328fbd702"

// legacyNotAfter is the retirement date R of the legacy issuer entries.
const legacyNotAfter = 1825027200 // 2027-11-01T00:00:00Z

const (
	testOrg = "11111111-1111-4111-8111-111111111111"
	testDev = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func entry(scope, role string, k *identity.Keypair) map[string]any {
	ed, ml := k.Public().B64()
	e := map[string]any{"kid": grant.KID(k.Public()), "scope": scope, "ed25519": ed, "mldsa65": ml}
	if role != "" {
		e["role"] = role
	}
	return e
}

func file(entries ...map[string]any) []byte { return must(json.Marshal(entries)) }

func TestEmbeddedProductionTrust(t *testing.T) {
	t.Setenv(TrustEnv, "")
	sum := sha256.Sum256(trustJSON)
	if got := hex.EncodeToString(sum[:]); got != embeddedSHA256 {
		t.Fatalf("embedded trust.json sha256 = %s, want %s", got, embeddedSHA256)
	}
	if !bytes.HasSuffix(trustJSON, []byte("]\n")) {
		t.Fatal("embedded trust.json must end with a newline")
	}
	cfg, err := ParseConfig(trustJSON)
	if err != nil {
		t.Fatal(err)
	}
	wantRoots := map[string]string{
		"b93a33be883fc07c": grant.ScopeStandard, "f0e4a8dfc487ede5": grant.ScopeStandard,
		"5152bfc5be83b2c9": rescue.ScopeRescue, "76efa9a9bf091dd0": rescue.ScopeRescue,
	}
	wantLegacy := map[string]string{"caf357dec4f8ad36": grant.ScopeStandard, "b839f7eea346fa81": rescue.ScopeRescue}
	if len(cfg.Roots) != len(wantRoots) || len(cfg.Legacy) != len(wantLegacy) {
		t.Fatalf("roots %d legacy %d", len(cfg.Roots), len(cfg.Legacy))
	}
	for _, e := range cfg.Roots {
		if wantRoots[e.KID] != e.Scope || e.Role != grant.RoleRoot || e.NotAfter != 0 {
			t.Errorf("unexpected root %+v", e)
		}
	}
	for _, e := range cfg.Legacy {
		if wantLegacy[e.KID] != e.Scope || e.Role != grant.RoleIssuer || e.NotAfter != legacyNotAfter {
			t.Errorf("legacy entry %s must be bounded by %d: %+v", e.KID, legacyNotAfter, e)
		}
	}
	ch, err := LoadTrust()
	if err != nil {
		t.Fatalf("normal builds must load the embedded trust without an override: %v", err)
	}
	if r := ch.Roots(); len(r) != 2 || r["5152bfc5be83b2c9"].Scope != rescue.ScopeRescue || r["76efa9a9bf091dd0"].Scope != rescue.ScopeRescue {
		t.Fatalf("rescue roots %v", r)
	}
	if e := ch.Store().Entries(); len(e) != 1 || e["b839f7eea346fa81"].NotAfter != legacyNotAfter {
		t.Fatalf("rescue issuer set %v", e)
	}
	// The customer context (what the SDK builds from JSON()) sees only the
	// standard part.
	cust := must(trust.New(cfg, trust.Options{Scopes: []string{grant.ScopeStandard}}))
	if r := cust.Roots(); len(r) != 2 || r["b93a33be883fc07c"].Scope != grant.ScopeStandard || r["f0e4a8dfc487ede5"].Scope != grant.ScopeStandard {
		t.Fatalf("standard roots %v", r)
	}
}

// The real ceremony certificates (public, serial 1) verify against the
// embedded roots, each only in its own scope's context.
func TestEmbeddedRootsVerifyCeremonyCertificates(t *testing.T) {
	load := func(name string) trust.SignedObject {
		var o trust.SignedObject
		if err := json.Unmarshal(must(os.ReadFile(filepath.Join("testdata", name))), &o); err != nil {
			t.Fatal(err)
		}
		return o
	}
	std, res := load("cert-prod-standard.json"), load("cert-prod-rescue.json")
	at := time.Unix(must(trust.DecodeCert(std.Body)).NBF, 0).Add(time.Hour) // fixed clock: the certificates expire
	cfg := must(ParseConfig(trustJSON))
	cust := must(trust.New(cfg, trust.Options{Scopes: []string{grant.ScopeStandard}}))
	if c, err := cust.InstallCert(std, at); err != nil || c.KID != "caf357dec4f8ad36" {
		t.Fatalf("standard certificate: %v", err)
	}
	if _, err := cust.InstallCert(res, at); !errors.Is(err, trust.ErrScopeExcluded) {
		t.Fatalf("rescue certificate in a customer context: %v", err)
	}
	ch := must(ParseTrust(trustJSON))
	if c, err := ch.InstallCert(res, at); err != nil || c.KID != "b839f7eea346fa81" {
		t.Fatalf("rescue certificate: %v", err)
	}
	if _, err := ch.InstallCert(std, at); !errors.Is(err, trust.ErrScopeExcluded) {
		t.Fatalf("standard certificate in the rescue context: %v", err)
	}
	if _, err := ch.InstallCert(res, at.Add(32*24*time.Hour)); !errors.Is(err, trust.ErrExpired) {
		t.Fatalf("expired certificate: %v", err)
	}
}

func TestParseTrust(t *testing.T) {
	if _, err := ParseTrust([]byte(`[]`)); !errors.Is(err, ErrNoTrust) {
		t.Errorf("empty list: %v", err)
	}
	if _, err := ParseTrust([]byte(`nope`)); err == nil {
		t.Error("garbage accepted")
	}
	k := must(identity.Generate())
	ed, ml := k.Public().B64()
	kid := grant.KID(k.Public())
	// A file in the pre-chain format (no role, no not_after) still loads:
	// its entries are legacy issuer entries.
	old := fmt.Sprintf(`[{"kid":%q,"scope":"rescue","ed25519":%q,"mldsa65":%q}]`, kid, ed, ml)
	ch, err := ParseTrust([]byte(old))
	if err != nil {
		t.Fatalf("old format: %v", err)
	}
	sg, _ := mint(t, k, 10*time.Minute)
	if _, err := VerifyRescue(ch, nil, sg); err != nil {
		t.Fatalf("old-format legacy key: %v", err)
	}
	r1, r2, r3 := must(identity.Generate()), must(identity.Generate()), must(identity.Generate())
	for name, bad := range map[string]string{
		"kid not derived from key": fmt.Sprintf(`[{"kid":"x","scope":"rescue","ed25519":%q,"mldsa65":%q}]`, ed, ml),
		"bad scope":                fmt.Sprintf(`[{"kid":%q,"scope":"root","ed25519":%q,"mldsa65":%q}]`, kid, ed, ml),
		"bad key":                  fmt.Sprintf(`[{"kid":%q,"scope":"rescue","ed25519":"AA==","mldsa65":%q}]`, kid, ml),
		"unknown role":             fmt.Sprintf(`[{"kid":%q,"scope":"rescue","role":"admin","ed25519":%q,"mldsa65":%q}]`, kid, ed, ml),
		"unknown member":           fmt.Sprintf(`[{"kid":%q,"scope":"rescue","x":1,"ed25519":%q,"mldsa65":%q}]`, kid, ed, ml),
		"three roots":              string(file(entry("rescue", "root", r1), entry("rescue", "root", r2), entry("rescue", "root", r3))),
		"nothing for rescue":       string(file(entry("standard", "root", r1), entry("standard", "", k))),
	} {
		if _, err := ParseTrust([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestJSONOverrideReplacesEmbedded(t *testing.T) {
	name := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(name, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(TrustEnv, name)
	raw, err := JSON()
	if err != nil || !bytes.Equal(raw, []byte("[]")) {
		t.Fatalf("%s %v", raw, err)
	}
	if _, err = LoadTrust(); !errors.Is(err, ErrNoTrust) {
		t.Fatal(err)
	}
}

func TestSetOverride(t *testing.T) {
	t.Setenv(TrustEnv, "")
	k := must(identity.Generate())
	keys := file(entry(rescue.ScopeRescue, "", k)) // old format
	SetOverride(keys)
	t.Cleanup(func() { SetOverride(nil) })
	if b, err := JSON(); err != nil || !bytes.Equal(b, keys) {
		t.Fatalf("override not used: %v", err)
	}
	ch, err := LoadTrust()
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.Roots()) != 0 || len(ch.Store().Entries()) != 1 {
		t.Fatal("an override must replace the embedded roots and keys entirely")
	}
	p := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(p, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(TrustEnv, p)
	if _, err := LoadTrust(); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("the file must win over the override: %v", err)
	}
	SetOverride(nil)
	t.Setenv(TrustEnv, "")
	if b, _ := JSON(); !bytes.Equal(b, trustJSON) {
		t.Fatal("nil did not restore the embedded keys")
	}
}

func mint(t *testing.T, k *identity.Keypair, ttl time.Duration) (rescue.SignedGrant, *rescue.Grant) {
	t.Helper()
	sg, g, err := rescue.MintGrant(rescue.NewIssuer(k), rescue.MintParams{Application: rescue.ApplicationWorkloadExec, Org: testOrg, Dev: testDev,
		Principal: "user:test", ClientPub: must(identity.Generate()).Public(), DevicePub: must(identity.Generate()).Public(), TTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	return sg, g
}

func certify(t *testing.T, root, issuer *identity.Keypair, scope string, nbf, exp time.Time) *trust.SignedObject {
	t.Helper()
	o, err := trust.SignCert(root, trust.IssuerCert{V: 1, KID: grant.KID(issuer.Public()), Scope: scope, Pub: issuer.Public(), Serial: 1, NBF: nbf.Unix(), EXP: exp.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return &o
}

// errAny marks a case that must be refused by grant verification (no trust
// for the key) rather than by the certificate check.
var errAny = errors.New("any grant refusal")

func TestVerifyRescueIssuerCert(t *testing.T) {
	root, other, stdRoot := must(identity.Generate()), must(identity.Generate()), must(identity.Generate())
	legacy, certified := must(identity.Generate()), must(identity.Generate())
	now := time.Now()
	day := now.Add(24 * time.Hour)
	withLegacy := file(entry("rescue", "root", root), entry("standard", "root", stdRoot), entry("rescue", "issuer", legacy))
	rootsOnly := file(entry("rescue", "root", root))
	legacyGrant, _ := mint(t, legacy, 10*time.Minute)
	certGrant, _ := mint(t, certified, 10*time.Minute)
	badSig := certify(t, root, certified, "rescue", now.Add(-time.Hour), day)
	badSig.SigEd25519 = append([]byte(nil), badSig.SigEd25519...)
	badSig.SigEd25519[0] ^= 1

	for _, c := range []struct {
		name  string
		trust []byte
		cert  *trust.SignedObject
		sg    rescue.SignedGrant
		want  error // nil = verifies
	}{
		{"legacy grant without certificate", withLegacy, nil, legacyGrant, nil},
		{"certified key, only roots trusted", rootsOnly, certify(t, root, certified, "rescue", now.Add(-time.Hour), day), certGrant, nil},
		{"certificate from an unknown root is ignored, legacy verifies", withLegacy, certify(t, other, legacy, "rescue", now.Add(-time.Hour), day), legacyGrant, nil},
		{"certificate from an unknown root gives no trust", withLegacy, certify(t, other, certified, "rescue", now.Add(-time.Hour), day), certGrant, errAny},
		{"standard certificate in the rescue context gives no trust", withLegacy, certify(t, stdRoot, certified, "standard", now.Add(-time.Hour), day), certGrant, errAny},
		{"certified key without certificate", rootsOnly, nil, certGrant, errAny},
		{"bad signature", withLegacy, badSig, certGrant, ErrAuthFailed},
		{"expired certificate", withLegacy, certify(t, root, certified, "rescue", now.Add(-2*time.Hour), now.Add(-time.Hour)), certGrant, ErrAuthFailed},
		{"not yet valid certificate", withLegacy, certify(t, root, certified, "rescue", now.Add(time.Hour), day), certGrant, ErrAuthFailed},
		{"certificate kid differs from grant kid", withLegacy, certify(t, root, certified, "rescue", now.Add(-time.Hour), day), legacyGrant, ErrAuthFailed},
		{"malformed certificate", withLegacy, &trust.SignedObject{KID: rescue.KID(root.Public()), Body: []byte{0xa0}}, legacyGrant, ErrAuthFailed},
		{"grant exp past certificate exp", rootsOnly, certify(t, root, certified, "rescue", now.Add(-time.Hour), now.Add(5*time.Minute)), certGrant, errAny},
	} {
		t.Run(c.name, func(t *testing.T) {
			ch := must(ParseTrust(c.trust))
			g, err := VerifyRescue(ch, c.cert, c.sg)
			switch {
			case c.want == nil && (err != nil || g == nil):
				t.Fatalf("refused: %v", err)
			case c.want == ErrAuthFailed && !errors.Is(err, ErrAuthFailed):
				t.Fatalf("err = %v, want ErrAuthFailed", err)
			case c.want == errAny && (err == nil || errors.Is(err, ErrAuthFailed)):
				t.Fatalf("err = %v, want a grant refusal", err)
			}
		})
	}
}
