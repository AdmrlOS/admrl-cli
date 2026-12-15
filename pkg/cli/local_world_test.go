package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/device"
	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/AdmrlOS/admiral-edgewire-platform/signal"
	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/state"
)

const localTestDev = "22222222-2222-4222-8222-222222222222"

type nopSig struct{}

func (nopSig) Listen(string, func(context.Context, []byte) signal.OpenReply, func(string)) (func(), error) {
	return func() {}, nil
}
func (nopSig) Session(string, string) (signal.Signaler, error) { return nil, errors.New("no cloud") }

// localWorld is an unclaimed device serving local mode on loopback with the
// platform's real server and a scripted control channel.
type localWorld struct {
	t      *testing.T
	st     *localstore.Store
	root   localmode.Root
	rootK  *identity.Keypair
	devKey *identity.Keypair
	port   int
	srv    *local.Server

	mu      sync.Mutex
	enabled bool
	minNBF  int64
	ops     []string
	targets []string
	applied []localmode.Apply
	minSeen []byte
	status  state.DeviceState
	host    *device.Server
	// exit answers localmode.OpExit (nil: an agent that predates it).
	exit func(deviceexit.Request) deviceexit.Reply
}

func newLocalWorld(t *testing.T) *localWorld { return newLocalWorldAs(t, localTestDev, nil, 0, false) }

// newLocalWorldAs is a device answering as id with key (nil: a new key) on
// port (0: a free one). again keeps the config dir and the build root (the
// same machine and build as the previous world).
func newLocalWorldAs(t *testing.T, id string, key *identity.Keypair, port int, again bool) *localWorld {
	t.Helper()
	if !again {
		t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	}
	e := &Env{}
	st, err := e.localStore()
	if err != nil {
		t.Fatal(err)
	}
	var root localmode.Root
	if again {
		root, _, err = st.Root(st.Roots()[0])
		if err != nil {
			t.Fatal(err)
		}
	} else if root, err = st.NewRoot(); err != nil {
		t.Fatal(err)
	}
	_, rk, _ := st.Root(root.KID)
	w := &localWorld{t: t, st: st, root: root, rootK: rk, enabled: true, devKey: key, port: port,
		status: state.DeviceState{DeviceID: id, Workload: &container.ContainerStatus{State: "RUNNING", ConfigurationName: "shop"}}}
	if w.devKey == nil {
		w.devKey, _ = identity.Generate()
	}
	if w.port == 0 {
		c, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		w.port = c.LocalAddr().(*net.UDPAddr).Port
		c.Close()
	}

	std, _ := identity.Generate()
	ed, ml := std.Public().B64()
	tj, _ := json.Marshal([]map[string]string{{"kid": grant.KID(std.Public()), "scope": grant.ScopeStandard, "role": "root", "ed25519": ed, "mldsa65": ml}})
	tr, err := device.NewTrust(tj, nil)
	if err != nil {
		t.Fatal(err)
	}
	host, err := device.Serve(context.Background(), device.Config{DeviceID: id, Key: w.devKey, Trust: tr.Store(), Signal: nopSig{},
		Resolve: func(context.Context, device.ResolveRequest) (device.Binding, error) {
			return nil, errors.New("no services")
		}})
	if err != nil {
		t.Fatal(err)
	}
	w.host = host
	t.Cleanup(func() { host.Close() })
	w.srv, err = local.NewServer(local.ServerConfig{DeviceID: id, Key: w.devKey, Root: local.Root(root), Port: uint16(w.port), // #nosec G115 -- test port
		State: func() local.State {
			w.mu.Lock()
			defer w.mu.Unlock()
			return local.State{Enabled: w.enabled, MinNBF: w.minNBF}
		},
		Admit: func(local.Info) (func(), error) { return func() {}, nil },
		OnSession: func(s *local.Session, _ local.Info) {
			go func() {
				for {
					c, target, err := s.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go w.serve(c, target)
				}
			}()
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := host.ServeLAN(context.Background(), device.LANConfig{Trust: tr, Port: w.port, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, IncludeLoopback: true,
		CertLess: true, CustomerOff: true, ALPNHandlers: map[string]device.ALPNHandler{local.ALPN: w.srv.Handler()}}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *localWorld) addr() string { return fmt.Sprintf("127.0.0.1:%d", w.port) }

func (w *localWorld) setEnabled(on bool) {
	w.mu.Lock()
	w.enabled = on
	w.mu.Unlock()
	w.srv.Enforce()
}

func (w *localWorld) serve(c net.Conn, target string) {
	defer c.Close()
	w.mu.Lock()
	w.targets = append(w.targets, target)
	w.mu.Unlock()
	if target != local.TargetControl {
		return
	}
	var req localmode.Request
	if err := readFrame(c, &req); err != nil {
		return
	}
	w.mu.Lock()
	w.ops = append(w.ops, req.Op)
	w.mu.Unlock()
	ok := func(v any) {
		var b []byte
		if v != nil {
			b, _ = cbor.Marshal(v)
		}
		_ = writeFrame(c, localmode.Response{OK: true, Body: b})
	}
	switch req.Op {
	case localmode.OpStatus: // the agent answers CBOR (keyasint)
		b, _ := cbor.Marshal(&w.status)
		_ = writeFrame(c, localmode.Response{OK: true, Body: b})
	case localmode.OpDocument: // the agent answers JSON
		b, _ := json.Marshal(&w.status)
		_ = writeFrame(c, localmode.Response{OK: true, Body: b})
	case localmode.OpApply:
		var a localmode.Apply
		if err := cbor.Unmarshal(req.Body, &a); err != nil {
			_ = writeFrame(c, localmode.Response{Code: "invalid", Error: err.Error()})
			return
		}
		w.mu.Lock()
		if !a.DryRun {
			w.applied = append(w.applied, a)
		}
		n := len(w.applied)
		w.mu.Unlock()
		ok(localmode.ApplyResult{Diff: "+ service web (image ghcr.io/acme/web:1)", Applied: !a.DryRun, Version: n})
	case localmode.OpLogs:
		ok(nil)
		_ = writeFrame(c, localmode.LogLine{Time: time.Unix(1700000000, 0), Service: "web", Line: "hello from web"})
	case localmode.OpRevokeAll:
		w.mu.Lock()
		w.minSeen = req.Body
		w.mu.Unlock()
		ok(nil)
	case localmode.OpExit:
		w.mu.Lock()
		fn := w.exit
		w.mu.Unlock()
		if fn == nil { // what an older agent answers
			_ = writeFrame(c, localmode.Response{Code: "invalid", Error: "unknown op " + req.Op})
			return
		}
		var r deviceexit.Request
		if err := cbor.Unmarshal(req.Body, &r); err != nil {
			_ = writeFrame(c, localmode.Response{Code: "invalid", Error: err.Error()})
			return
		}
		ok(fn(r))
	default:
		_ = writeFrame(c, localmode.Response{Code: "denied", Error: "not supported here"})
	}
}

// appliedNow and floorNow read what the fake device recorded (its session
// goroutines write them).
func (w *localWorld) appliedNow() []localmode.Apply {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.applied)
}

func (w *localWorld) floorNow() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.minSeen)
}

// trust runs `local trust --trust-new` for the world and returns the saved name.
func (w *localWorld) trust(t *testing.T) string {
	t.Helper()
	code, out, errs := cli(t, "local", "trust", w.addr(), "--root", w.root.KID, "--name", "lab-1", "--trust-new")
	if code != 0 || !strings.HasPrefix(out, "lab-1  ") {
		t.Fatalf("trust: %d %q %q", code, out, errs)
	}
	return "lab-1"
}

// noLAN makes every LAN seam fail the test: a cloud target must never reach it.
func noLAN(t *testing.T) *atomic.Int32 {
	var n atomic.Int32
	oldD, oldDisc, oldR := localDial, localDiscover, localResolve
	localDial = func(context.Context, local.DialOptions) (*local.Session, local.DeviceInfo, error) {
		n.Add(1)
		t.Error("LAN dial for a cloud target")
		return nil, local.DeviceInfo{}, errors.New("lan")
	}
	localDiscover = func(context.Context, []byte, time.Duration) ([]netip.Addr, error) {
		n.Add(1)
		t.Error("mDNS discovery for a cloud target")
		return nil, nil
	}
	localResolve = func(context.Context, []byte, string) ([]netip.Addr, error) {
		n.Add(1)
		t.Error("mDNS resolve for a cloud target")
		return nil, nil
	}
	t.Cleanup(func() { localDial, localDiscover, localResolve = oldD, oldDisc, oldR })
	return &n
}
