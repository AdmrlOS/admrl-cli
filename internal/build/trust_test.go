package build

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/api/mediaindex"
)

// Fixture signs media index manifests for tests.
type Fixture struct {
	KeyID string
	Priv  ed25519.PrivateKey
	Pub   ed25519.PublicKey
}

func newFixture(t *testing.T, kid string) *Fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Fixture{KeyID: kid, Priv: priv, Pub: pub}
}

func shaHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (f *Fixture) sign(t *testing.T, m map[string]any) mediaindex.Signed {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return mediaindex.Signed{KeyID: f.KeyID, Manifest: b, Signature: ed25519.Sign(f.Priv, b)}
}

func (f *Fixture) index(t *testing.T, mediaBytes, agentBytes []byte) *mediaindex.Index {
	t.Helper()
	ms, as := shaHex(mediaBytes), shaHex(agentBytes)
	asize := int64(len(agentBytes))
	sys := f.sign(t, map[string]any{
		"schema": manifestSchema, "component": "system", "target": "x86", "architecture": "amd64", "version": "1.2.3",
		"media": map[string]any{"iso": map[string]any{"url": "https://r2.example/x.iso", "sha256": ms, "size": len(mediaBytes), "filename": "x.iso"}},
		"files": []any{},
	})
	agent := f.sign(t, map[string]any{
		"schema": manifestSchema, "component": "initram", "architecture": "amd64", "version": "4.5.6",
		"files": []any{map[string]any{"path": "admrl", "sha256": as, "size": asize, "url": "https://r2.example/admrl"}},
	})
	return &mediaindex.Index{
		Board: "x86", Target: "x86", Architecture: "amd64", Format: "iso",
		SystemVersion: "1.2.3", Media: mediaindex.Artifact{URL: "https://r2.example/x.iso?sig=1", SHA256: ms, Size: int64(len(mediaBytes))}, System: sys,
		AgentVersion: "4.5.6", Agent: mediaindex.Artifact{URL: "https://r2.example/admrl?sig=1", SHA256: as, Size: asize}, AgentRelease: agent,
		Features: []string{}, Expires: time.Now().Add(time.Hour),
	}
}

func TestVerifyIndex(t *testing.T) {
	good := newFixture(t, "gh-test-v1")
	other := newFixture(t, "gh-test-v1") // same kid, different key
	keys := map[string]ed25519.PublicKey{good.KeyID: good.Pub}
	media, agent := []byte("base media bytes"), []byte("agent binary")
	now := time.Now()

	if err := VerifyIndex(good.index(t, media, agent), "x86", "iso", keys, now); err != nil {
		t.Fatalf("good index: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(x *mediaindex.Index)
		want   string
	}{
		{"wrong key", func(x *mediaindex.Index) { *x = *other.index(t, media, agent) }, "signature does not verify"},
		{"unknown kid", func(x *mediaindex.Index) { x.System.KeyID = "gh-prod-v1" }, `signed with key "gh-prod-v1", which this admrl does not trust`},
		{"bad system sig", func(x *mediaindex.Index) { x.System.Signature[0] ^= 1 }, "system release manifest signature does not verify"},
		{"bad agent sig", func(x *mediaindex.Index) { x.AgentRelease.Signature[5] ^= 1 }, "agent release manifest signature does not verify"},
		{"tampered manifest", func(x *mediaindex.Index) {
			x.System.Manifest = append([]byte(nil), x.System.Manifest...)
			x.System.Manifest[3] ^= 1
		}, "does not verify"},
		{"media sha mismatch", func(x *mediaindex.Index) { x.Media.SHA256 = shaHex([]byte("other")) }, "is not the signed one"},
		{"media size mismatch", func(x *mediaindex.Index) { x.Media.Size++ }, "is not the signed one"},
		{"agent sha mismatch", func(x *mediaindex.Index) { x.Agent.SHA256 = shaHex([]byte("evil")) }, "agent offered"},
		{"agent size mismatch", func(x *mediaindex.Index) { x.Agent.Size++ }, "agent offered"},
		{"swapped manifests", func(x *mediaindex.Index) { x.System, x.AgentRelease = x.AgentRelease, x.System }, "component"},
		{"version", func(x *mediaindex.Index) { x.SystemVersion = "9.9.9" }, "version 1.2.3, the index says 9.9.9"},
		{"arch", func(x *mediaindex.Index) { x.Architecture = "arm64" }, "for amd64, the index says arm64"},
		{"other board", func(x *mediaindex.Index) { x.Board = "x86-nvidia" }, "asked for x86 iso"},
		{"board required", func(x *mediaindex.Index) { x.BoardRequired = true }, "needs a board image"},
		{"expired", func(x *mediaindex.Index) { x.Expires = now.Add(-time.Minute) }, "expired"},
		{"http url", func(x *mediaindex.Index) { x.Media.URL = "http://r2.example/x.iso" }, "bad media artifact"},
		{"short sig", func(x *mediaindex.Index) { x.System.Signature = x.System.Signature[:10] }, "bad system signature"},
	}
	for _, c := range cases {
		x := good.index(t, media, agent)
		c.mutate(x)
		err := VerifyIndex(x, "x86", "iso", keys, now)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	// No img media in the signed manifest.
	x := good.index(t, media, agent)
	x.Format = "img"
	if err := VerifyIndex(x, "x86", "img", keys, now); err == nil || !strings.Contains(err.Error(), "no img media") {
		t.Errorf("img: %v", err)
	}
}

func TestEmbeddedKeys(t *testing.T) {
	want := map[string]map[string]string{
		"prod":    {"gh-prod-v1": "6xLjPmxojKIl98JmtvFMmUWNz6jQtY_X7stLRYuQOAM"},
		"staging": {"gh-staging-v1": "L/nf74ZVxAxQWfikApRNQHCbZR5pAPziOP1hO0mv5eE=", "gh-staging-v2": "SIHmViNz+tE3RJWAKn38P4wxsjl+XehwQ7tgtNSFnfo=", "buildserv-staging-v1": "D7wnRXB8m/phNuA76woBfiNg3+p+/kb3fenAk2VI1N4=", "buildserv-staging-bsp-v1": "tfxnvSoHaRbBKupY0qUECECvkWHt22+QjZflS0iqqDU="},
	}
	got := map[string]map[string]ed25519.PublicKey{"prod": ProductionKeys, "staging": StagingKeys}
	for env, keys := range want {
		if len(got[env]) != len(keys) {
			t.Errorf("%s: %d keys, want %d", env, len(got[env]), len(keys))
		}
		for kid, s := range keys {
			k, _ := DecodeKey(s)
			if !k.Equal(got[env][kid]) {
				t.Errorf("%s %s differs", env, kid)
			}
		}
	}
	if !IsProduction("https://api.admrl.co") || IsProduction("https://api-stg.admrl.co") || IsProduction("http://127.0.0.1:9") {
		t.Error("IsProduction")
	}
	if len(KeysFor("https://api.admrl.co")) != 1 || KeysFor("https://api-stg.admrl.co")["gh-staging-v1"] == nil {
		t.Error("KeysFor")
	}
	if _, err := DecodeKey("short"); err == nil {
		t.Error("short key accepted")
	}
}
