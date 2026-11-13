package sshproxy

import (
	"context"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"sync/atomic"
	"testing"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

func TestIssuedRescueReleasedWhenMeshConnectFails(t *testing.T) {
	var ended atomic.Int32
	_, err := OpenWith(context.Background(), func(context.Context, string, api.SessionKeys) (*api.SSHSession, error) {
		return &api.SSHSession{SessionID: "wx_0123456789abcdef0123", Org: "grant-org", NATSURLs: []string{"unsupported://localhost:1"}, SignedGrant: &rescue.SignedGrant{}, DeviceICE: &rescue.ICEInfo{}}, nil
	}, Options{DeviceID: devID, End: func(ctx context.Context, sid string) error {
		if sid != "wx_0123456789abcdef0123" || api.OrgFrom(ctx) != "grant-org" {
			t.Errorf("wrong cleanup binding: %s %s", sid, api.OrgFrom(ctx))
		}
		ended.Add(1)
		return nil
	}})
	if err == nil {
		t.Fatal("invalid issued credential connected")
	}
	if ended.Load() != 1 {
		t.Fatalf("issued reservation released %d times, want once", ended.Load())
	}
}

func TestCloseReleasesRescueOnce(t *testing.T) {
	var ended atomic.Int32
	s, err := OpenWith(context.Background(), (&fakeSource{url: startNATS(t)}).issue, Options{DeviceID: devID, End: func(context.Context, string) error { ended.Add(1); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s.Close()
	if ended.Load() != 1 {
		t.Fatalf("reservation released %d times, want once", ended.Load())
	}
}
