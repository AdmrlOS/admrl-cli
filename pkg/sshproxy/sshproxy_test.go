package sshproxy

import (
	"context"
	"errors"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

const devID = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"

func startNATS(t *testing.T) string {
	t.Helper()
	s, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(s.Shutdown)
	return s.ClientURL()
}

// fakeSource issues EdgeWire-shaped sessions (a grant and ICE info are
// present but not verified: Open only connects to the mesh).
type fakeSource struct {
	url     string
	err     error
	keys    []string
	noGrant bool
}

func (f *fakeSource) issue(_ context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.keys = append(f.keys, k.NATS)
	sid := "ew_" + strings.Repeat("0", 19) + string(rune('0'+len(f.keys)))
	s := &api.SSHSession{NATSJWT: "eyJ0eX...kifQ.e30.c2ln", SessionID: sid, InboxPrefix: "_INBOX." + sid, DeviceID: device,
		NATSURLs: []string{f.url}, ExpiresAt: time.Now().Add(time.Hour)}
	if !f.noGrant {
		s.SignedGrant = &rescue.SignedGrant{}
		s.DeviceICE = &rescue.ICEInfo{}
	}
	return s, nil
}

func TestEachSessionGetsAFreshKey(t *testing.T) {
	url := startNATS(t)
	src := &fakeSource{url: url}
	for range 2 {
		s, err := OpenWith(context.Background(), src.issue, Options{DeviceID: devID, Insecure: true})
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	if len(src.keys) != 2 || src.keys[0] == src.keys[1] || !strings.HasPrefix(src.keys[0], "U") {
		t.Fatalf("keys %v", src.keys)
	}
}

func TestOpenErrors(t *testing.T) {
	denied := &api.Error{Status: 403, Message: "you do not have shell access to this device"}
	if _, err := OpenWith(context.Background(), (&fakeSource{err: denied}).issue, Options{DeviceID: devID}); !errors.Is(err, denied) {
		t.Fatalf("denial must surface: %v", err)
	}
	if _, err := OpenWith(context.Background(), (&fakeSource{url: ""}).issue, Options{DeviceID: devID}); err == nil {
		t.Fatal("empty server list accepted")
	}
	// TLS is required unless Insecure or the server is on this machine.
	url := startNATS(t)
	s, err := OpenWith(context.Background(), (&fakeSource{url: url}).issue, Options{DeviceID: devID})
	if err != nil {
		t.Fatalf("loopback plaintext: %v", err)
	}
	s.Close()
	lan := strings.Replace(url, "127.0.0.1", "nats.example", 1)
	if _, err := OpenWith(context.Background(), (&fakeSource{url: lan}).issue, Options{DeviceID: devID}); err == nil {
		t.Fatal("plaintext to a remote server allowed")
	}
	if allLoopback(nil) || !allLoopback([]string{"nats://localhost:4222", "nats://[::1]:4222"}) || allLoopback([]string{"nats://localhost:1", "nats://10.0.0.1:2"}) {
		t.Fatal("allLoopback")
	}
}

// A response without a signed EdgeWire grant is refused: there is no other
// transport to fall back to.
func TestOpenRefusesWithoutGrant(t *testing.T) {
	url := startNATS(t)
	if _, err := OpenWith(context.Background(), (&fakeSource{url: url, noGrant: true}).issue, Options{DeviceID: devID, Insecure: true}); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("err = %v, want ErrNoGrant", err)
	}
}

func TestDefaultName(t *testing.T) {
	o := Options{}
	o.defaults()
	if o.Name != "session" {
		t.Errorf("Name = %q, want session", o.Name)
	}
}

// A session without Options.Application never dials: there is no default.
func TestConnectNeedsApplication(t *testing.T) {
	k, _ := identity.Generate()
	chain, _ := rootOnlyChain(t, k)
	s := &Session{opts: Options{DeviceID: devID, Trust: chain}, cred: &api.SSHSession{SignedGrant: &rescue.SignedGrant{}}}
	if _, _, err := s.connect(context.Background()); err == nil || !strings.Contains(err.Error(), "no rescue application") {
		t.Fatalf("err = %v", err)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// The credential expiring mid direct session must not be printed into the
// user's terminal (ssh shows the proxy's stderr there).
func TestAuthExpiredNotPrintedIntoSession(t *testing.T) {
	var logs syncBuffer
	o := &Options{Log: log.New(&logs, "", 0)}
	h := asyncErrorHandler(o)
	h(nil, nil, nats.ErrAuthExpired)
	if logs.String() != "" {
		t.Fatalf("printed: %q", logs.String())
	}
	h(nil, nil, nats.ErrSlowConsumer)
	if !strings.Contains(logs.String(), "slow consumer") {
		t.Fatalf("other errors must still show: %q", logs.String())
	}
	o.Debug = true
	h(nil, nil, nats.ErrAuthExpired)
	if !strings.Contains(logs.String(), "authentication expired") {
		t.Fatal("-v should still show it")
	}
}

func TestQuietMovesNoticesToDebug(t *testing.T) {
	var buf syncBuffer
	l := log.New(&buf, "", 0)
	o := Options{Log: l, Quiet: true}
	o.infof("notice")
	if buf.String() != "" {
		t.Errorf("quiet printed %q", buf.String())
	}
	o.Debug = true
	o.infof("notice")
	if !strings.Contains(buf.String(), "notice") {
		t.Error("debug must show the notice")
	}
	buf = syncBuffer{}
	o = Options{Log: l}
	o.infof("notice")
	if !strings.Contains(buf.String(), "notice") {
		t.Error("default must show the notice")
	}
}
