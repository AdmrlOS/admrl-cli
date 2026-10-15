package edgewire

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
)

// signFixture models the deployed v1 issuer without adding a production mint mode.
func signFixture(t *testing.T, issuer *grant.Issuer, g *grant.Grant) grant.SignedGrant {
	t.Helper()
	if g.V != 1 {
		return must(issuer.Sign(g))
	}
	raw := must(grant.Marshal(g))
	sig := must(issuer.Key.Sign(append([]byte(grant.Domain), raw...)))
	return grant.SignedGrant{KID: issuer.KID, Grant: raw, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}
}

func rescueGrant(app, prefix, target string) func(*grant.Grant) {
	return func(g *grant.Grant) {
		g.Application, g.Scope, g.SID = app, grant.ScopeRescue, must(grant.NewSID(prefix))
		g.Targets, g.Preset = []string{target}, grant.PresetRescue
	}
}

func TestApplicationVersionsDialAndRenew(t *testing.T) {
	for _, row := range []struct{ app, prefix, target string }{
		{grant.ApplicationAdminSSH, "ssh", "ssh"},
		{grant.ApplicationWorkloadExec, "wx", "exec"},
		{grant.ApplicationAdminDebug, "wd", "debug"},
	} {
		for _, legacy := range []bool{false, true} {
			name := row.app + "/v2"
			if legacy {
				name = row.app + "/v1"
			}
			t.Run(name, func(t *testing.T) {
				r := newRigVersion(t, rescueGrant(row.app, row.prefix, row.target), legacy)
				r.opts.Renew = func(ctx context.Context, sid string, cur grant.SignedGrant, _ string) (grant.SignedGrant, error) {
					g := must(cur.DecodeWithPolicy(r.opts.Compatibility))
					g.EXP = time.Now().Add(14 * time.Minute).Unix()
					return signFixture(t, r.issue, g), nil
				}
				c, err := Dial(context.Background(), nil, r.cred, r.opts)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Stop()
				roundTrip(t, c, row.target)
				if d := c.renew(context.Background(), r.cred.SessionID); d == renewRetry {
					t.Fatalf("renewal failed: %s", r.log.String())
				}
				if legacy && c.Grant().Application != "" {
					t.Fatal("legacy authority rewritten")
				}
				roundTrip(t, c, row.target)
			})
		}
	}
}

func TestApplicationRejectsBeforeDial(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "v2", true: "v1"}[legacy], func(t *testing.T) {
			r := newRigVersion(t, rescueGrant(grant.ApplicationAdminSSH, "ssh", "ssh"), legacy)
			r.opts.Application = grant.ApplicationAdminDebug
			r.opts.Compatibility = grant.CompatibilityPolicy{LegacyRescueApplication: grant.ApplicationAdminDebug}
			if _, err := Dial(context.Background(), nil, r.cred, r.opts); err == nil {
				t.Fatal("cross-application grant accepted")
			}
		})
	}
	r := newRigVersion(t, rescueGrant(grant.ApplicationAdminSSH, "ssh", "ssh"), true)
	r.opts.Compatibility = grant.CompatibilityPolicy{}
	if _, err := Dial(context.Background(), nil, r.cred, r.opts); err == nil {
		t.Fatal("v1 accepted without opt-in")
	}
	r = newRig(t, nil)
	r.opts.Application = ""
	if _, err := Dial(context.Background(), nil, r.cred, r.opts); err == nil {
		t.Fatal("missing expected application accepted")
	}
	g := must(r.cred.SignedGrant.Decode())
	g.V, g.Application = 1, ""
	old := signFixture(t, r.issue, g)
	for _, policy := range []grant.CompatibilityPolicy{{}, {LegacyRescueApplication: grant.ApplicationAdminSSH}, {LegacyRescueApplication: grant.ApplicationWorkloadForward}} {
		r.opts.Application, r.opts.Compatibility = grant.ApplicationWorkloadForward, policy
		if _, err := r.opts.checkGrant(old, g.SID); err == nil {
			t.Fatal("standard v1 accepted")
		}
	}
}

func TestRenewRejectsCrossApplication(t *testing.T) {
	r := newRigVersion(t, rescueGrant(grant.ApplicationWorkloadExec, "wx", "exec"), false)
	g := *must(r.cred.SignedGrant.Decode())
	rescueGrant(grant.ApplicationAdminDebug, "wd", "debug")(&g)
	wrong := signFixture(t, r.issue, &g)
	r.opts.Renew = func(context.Context, string, grant.SignedGrant, string) (grant.SignedGrant, error) { return wrong, nil }
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()

	if d := c.renew(context.Background(), g.SID); d != renewRetry {
		t.Fatal("cross-application renewal accepted")
	}
	if !strings.Contains(r.log.String(), "application") {
		t.Fatalf("log: %s", r.log.String())
	}
	if c.Grant().Application != grant.ApplicationWorkloadExec {
		t.Fatal("renewal changed application")
	}
}
