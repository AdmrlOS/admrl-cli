package localstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
)

func TestRootCredentialGrant(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	root, err := s.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(s.rootDir(root.KID), "root.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("root.key: %v %v", fi, err)
	}
	h, err := s.Holder()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.Credential(root.KID, h, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, rk, _ := s.Root(root.KID)
	if _, err := local.VerifyCredential(rk.Public(), cred, time.Now()); err != nil {
		t.Fatalf("credential: %v", err)
	}
	// A grant imported on another machine verifies there, for that holder only.
	other := &Store{Dir: t.TempDir()}
	oh, _ := other.Holder()
	g, err := s.Grant(root.KID, oh.Public(), 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Import(g, h.Public(), time.Now()); err == nil {
		t.Fatal("a grant for another holder was imported")
	}
	if err := other.Import(g, oh.Public(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, key, _ := other.Root(root.KID); key != nil {
		t.Fatal("the importing machine got the root key")
	}
	if _, err := other.Credential(root.KID, oh, time.Now()); err != nil {
		t.Fatalf("imported credential: %v", err)
	}
	if _, err := other.Credential(root.KID, oh, time.Now().Add(48*time.Hour)); err == nil {
		t.Fatal("an expired grant was used")
	}
}

func TestDevices(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	k, _ := identity.Generate()
	d := Devices{}.Put(Device{Name: "lab-1", ID: "11111111-1111-4111-8111-111111111111", Pub: k.Public()})
	d = d.Put(Device{Name: d.UniqueName("lab-1", "22222222-2222-4222-8222-222222222222"), ID: "22222222-2222-4222-8222-222222222222"})
	if d[1].Name == "lab-1" || len(d) != 2 {
		t.Fatalf("names must be unique: %+v", d)
	}
	if err := s.Save(d); err != nil {
		t.Fatal(err)
	}
	got, err := s.Devices()
	if err != nil || len(got) != 2 || got.Find("LAB-1") == nil || got.Find("lab-1.admrl") == nil {
		t.Fatalf("%+v %v", got, err)
	}
	if rest, ok := got.Remove("lab-1"); !ok || len(rest) != 1 {
		t.Fatal("remove")
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, "devices.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestMinNBFBackdate(t *testing.T) {
	now := time.Now()
	if MinNBF(now) >= now.Unix() || MinNBF(now) < now.Unix()-120 {
		t.Fatal(MinNBF(now))
	}
}
