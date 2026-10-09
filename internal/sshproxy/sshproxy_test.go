package sshproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/pion/ice/v4"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/pqcstream"
	"github.com/xtaci/kcp-go/v5"
)

const devID = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"

func startNATS(t *testing.T) string {
	t.Helper()
	return startNATSServer(t).ClientURL()
}

func startNATSServer(t *testing.T) *server.Server {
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
	return s
}

// device mirrors admrl-initram internal/system/ssh: ICE answer + KCP dial
// for the direct path, mesh stream for the relay, PQC server negotiation,
// then a "shell". The shell here echoes (sshd -i in production).
type device struct {
	nc        *nats.Conn
	pqc       bool // firmware with the PQC layer
	offers    int
	relays    int
	mu        sync.Mutex
	failICE   bool
	sessionCh chan string
	offerSess []string // "session" field of each offer (Contract C2)
}

// sshBanner is what sshd -i sends first. Firmware without the PQC layer
// relies on it: the client detects a legacy device by seeing it.
const sshBanner = "SSH-2.0-OpenSSH_9.9\r\n"

func (d *device) shell(stream io.ReadWriteCloser) {
	if _, err := stream.Write([]byte(sshBanner)); err != nil {
		return
	}
	_, _ = io.Copy(stream, stream)
	stream.Close()
}

func (d *device) negotiate(raw io.ReadWriteCloser) io.ReadWriteCloser {
	if !d.pqc {
		return raw
	}
	s, _, err := pqcstream.NegotiateServer(raw, 5*time.Second)
	if err != nil {
		raw.Close()
		return nil
	}
	return s
}

func startDevice(t *testing.T, url string, pqc bool) *device {
	t.Helper()
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	d := &device{nc: nc, pqc: pqc, sessionCh: make(chan string, 4)}

	_, err = nc.Subscribe("cmd."+devID+".webrtc.offer", func(msg *nats.Msg) {
		d.mu.Lock()
		d.offers++
		fail := d.failICE
		d.mu.Unlock()
		if fail {
			return // no answer: client times out and falls back
		}
		var offer iceParams
		if json.Unmarshal(msg.Data, &offer) != nil {
			return
		}
		d.mu.Lock()
		d.offerSess = append(d.offerSess, offer.Session)
		d.mu.Unlock()
		//lint:ignore SA1019 mirrors the device, which uses NewAgent
		agent, err := ice.NewAgent(&ice.AgentConfig{NetworkTypes: []ice.NetworkType{ice.NetworkTypeUDP4}})
		if err != nil {
			return
		}
		var cands []string
		done := make(chan struct{})
		var once sync.Once
		_ = agent.OnCandidate(func(c ice.Candidate) {
			if c == nil {
				once.Do(func() { close(done) })
				return
			}
			cands = append(cands, c.Marshal())
		})
		_ = agent.GatherCandidates()
		<-done
		for _, cs := range offer.Candidates {
			if c, err := ice.UnmarshalCandidate(cs); err == nil {
				_ = agent.AddRemoteCandidate(c)
			}
		}
		u, p, _ := agent.GetLocalUserCredentials()
		ans, _ := json.Marshal(iceParams{Ufrag: u, Pwd: p, Candidates: cands})
		_ = msg.Respond(ans)
		go func() {
			defer agent.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			conn, err := agent.Accept(ctx, offer.Ufrag, offer.Pwd)
			if err != nil {
				return
			}
			kc, err := kcp.NewConn(conn.RemoteAddr().String(), nil, 10, 3, &icePacketConn{Conn: conn})
			if err != nil {
				return
			}
			//lint:ignore SA1019 mirrors the device
			kc.SetStreamMode(true)
			kc.SetWriteDelay(false)
			kc.SetNoDelay(1, 10, 2, 1)
			kc.SetMtu(1350)
			kc.SetWindowSize(256, 256)
			if s := d.negotiate(kc); s != nil {
				d.shell(s)
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = nc.Subscribe("cmd."+devID+".ssh.nats", func(msg *nats.Msg) {
		sid := string(msg.Data)
		d.mu.Lock()
		d.relays++
		d.mu.Unlock()
		d.sessionCh <- sid
		_ = msg.Respond([]byte("OK"))
		ns, err := newNATSStream(nc, "edge."+devID+".ssh."+sid+".s2c", "cmd."+devID+".ssh."+sid+".c2s")
		if err != nil {
			return
		}
		go func() {
			if s := d.negotiate(ns); s != nil {
				d.shell(s)
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.Flush()
	return d
}

type fakeSource struct {
	url  string
	keys []string
	err  error
}

func (f *fakeSource) SSHSession(_ context.Context, device, pub string) (*api.SSHSession, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.keys = append(f.keys, pub)
	sid := "ssh_" + strings.Repeat("0", 19) + string(rune('0'+len(f.keys)))
	return &api.SSHSession{JWT: unsignedJWT, SessionID: sid, InboxPrefix: "_INBOX." + sid, DeviceID: device,
		NATSURLs: []string{f.url}, ExpiresAt: time.Now().Add(time.Hour)}, nil
}

// The test server runs without auth and ignores the credential; operator
// mode enforcement of the ssh-session role is tested in the backend.
const unsignedJWT = "eyJ0eXAiOiJKV1QiLCJhbGciOiJlZDI1NTE5LW5rZXkifQ.e30.c2ln"

// roundTrip drives a proxy session with a large random payload, as ssh
// would through ProxyCommand, and checks every byte comes back.
func roundTrip(t *testing.T, s *Session) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.Proxy(context.Background(), inR, outW); outW.Close() }()

	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	go func() {
		for off := 0; off < len(payload); off += 7000 {
			end := min(off+7000, len(payload))
			if _, err := inW.Write(payload[off:end]); err != nil {
				return
			}
		}
	}()
	banner := make([]byte, len(sshBanner))
	if _, err := io.ReadFull(outR, banner); err != nil || string(banner) != sshBanner {
		t.Fatalf("banner: %q %v", banner, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(outR, got); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("stream corrupted")
	}
	inW.Close() // ssh exits: stdin closes
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("proxy: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("proxy did not exit when ssh closed stdin")
	}
}

func testLogger(t *testing.T) *log.Logger {
	if testing.Verbose() {
		return log.New(os.Stderr, "    ", 0)
	}
	return nil
}

func TestRelay(t *testing.T) {
	for _, pqc := range []bool{true, false} {
		name := map[bool]string{true: "pqc firmware", false: "legacy firmware"}[pqc]
		t.Run(name, func(t *testing.T) {
			url := startNATS(t)
			d := startDevice(t, url, pqc)
			src := &fakeSource{url: url}
			s, err := Open(context.Background(), src, Options{DeviceID: devID, Mode: RelayOnly, Insecure: true, Log: testLogger(t), Debug: true})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			roundTrip(t, s)
			if sid := <-d.sessionCh; sid != s.Credential().SessionID {
				t.Fatalf("device saw session %q", sid)
			}
			if d.offers != 0 {
				t.Fatal("relay-only attempted the direct path")
			}
		})
	}
}

func TestDirect(t *testing.T) {
	url := startNATS(t)
	d := startDevice(t, url, true)
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{
		DeviceID: devID, Mode: DirectOnly, Insecure: true, STUN: []string{}, Log: testLogger(t), Debug: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	roundTrip(t, s)
	if d.relays != 0 {
		t.Fatal("direct-only used the relay")
	}
}

func TestAutoFallsBackToRelay(t *testing.T) {
	url := startNATS(t)
	d := startDevice(t, url, true)
	d.failICE = true
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{
		DeviceID: devID, Insecure: true, STUN: []string{}, OfferTimeout: 500 * time.Millisecond, Log: testLogger(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	roundTrip(t, s)
	if d.offers != 1 || d.relays != 1 {
		t.Fatalf("offers=%d relays=%d", d.offers, d.relays)
	}
}

func TestDirectOnlyDoesNotRelay(t *testing.T) {
	url := startNATS(t)
	d := startDevice(t, url, true)
	d.failICE = true
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{
		DeviceID: devID, Mode: DirectOnly, Insecure: true, STUN: []string{}, OfferTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.Proxy(context.Background(), io.NopCloser(strings.NewReader("")), io.Discard)
	if err == nil || !errors.Is(err, errNoDirectPath) || d.relays != 0 {
		t.Fatalf("err=%v relays=%d", err, d.relays)
	}
}

func TestOfflineDevice(t *testing.T) {
	url := startNATS(t)
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{
		DeviceID: devID, Insecure: true, STUN: []string{}, OfferTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.Proxy(context.Background(), io.NopCloser(strings.NewReader("")), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("offline device: %v", err)
	}
}

func TestEachSessionGetsAFreshKey(t *testing.T) {
	url := startNATS(t)
	src := &fakeSource{url: url}
	for i := 0; i < 2; i++ {
		s, err := Open(context.Background(), src, Options{DeviceID: devID, Insecure: true})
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
	if _, err := Open(context.Background(), &fakeSource{err: denied}, Options{DeviceID: devID}); !errors.Is(err, denied) {
		t.Fatalf("denial must surface: %v", err)
	}
	if _, err := Open(context.Background(), &fakeSource{url: ""}, Options{DeviceID: devID}); err == nil {
		t.Fatal("empty server list accepted")
	}
	// TLS is required unless Insecure or the server is on this machine.
	url := startNATS(t)
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{DeviceID: devID})
	if err != nil {
		t.Fatalf("loopback plaintext: %v", err)
	}
	s.Close()
	lan := strings.Replace(url, "127.0.0.1", "nats.example", 1)
	if _, err := Open(context.Background(), &fakeSource{url: lan}, Options{DeviceID: devID}); err == nil {
		t.Fatal("plaintext to a remote server allowed")
	}
	if allLoopback(nil) || !allLoopback([]string{"nats://localhost:4222", "nats://[::1]:4222"}) || allLoopback([]string{"nats://localhost:1", "nats://10.0.0.1:2"}) {
		t.Fatal("allLoopback")
	}
}

func TestNATSStreamChunksAndEOF(t *testing.T) {
	url := startNATS(t)
	nc, _ := nats.Connect(url)
	defer nc.Close()
	a, err := newNATSStream(nc, "x.a2b", "x.b2a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := newNATSStream(nc, "x.b2a", "x.a2b")
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 100<<10) // over one chunk
	_, _ = rand.Read(big)
	go func() { _, _ = a.Write(big); a.Close() }()
	got, err := io.ReadAll(b)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("got %d bytes, err %v", len(got), err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	_ = b.Close() // idempotent
	var _ net.Conn
}

// Contract C2: the offer carries the session ID so the device can tag the
// direct session and end it on cmd.<id>.ssh.close.
func TestDirectOfferCarriesSessionID(t *testing.T) {
	url := startNATS(t)
	d := startDevice(t, url, true)
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{
		DeviceID: devID, Mode: DirectOnly, Insecure: true, STUN: []string{}, Log: testLogger(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	roundTrip(t, s)
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.offerSess) != 1 || d.offerSess[0] != s.Credential().SessionID {
		t.Fatalf("offer session fields %q, want [%q]", d.offerSess, s.Credential().SessionID)
	}
	// Answers never carry it (older firmware ignores unknown fields).
	if b, _ := json.Marshal(iceParams{Ufrag: "u"}); strings.Contains(string(b), "session") {
		t.Fatalf("empty session serialised: %s", b)
	}
}

// relayDevice answers the relay request "OK" and then runs fn on the
// device end of the stream (a misbehaving device).
func relayDevice(t *testing.T, url string, fn func(ns *natsStream)) {
	t.Helper()
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	_, err = nc.Subscribe("cmd."+devID+".ssh.nats", func(msg *nats.Msg) {
		sid := string(msg.Data)
		ns, err := newNATSStream(nc, "edge."+devID+".ssh."+sid+".s2c", "cmd."+devID+".ssh."+sid+".c2s")
		if err != nil {
			return
		}
		_ = msg.Respond([]byte("OK"))
		go fn(ns)
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.Flush()
}

func shortNegotiate(t *testing.T) {
	old := negotiateTimeout
	negotiateTimeout = 300 * time.Millisecond
	t.Cleanup(func() { negotiateTimeout = old })
}

// proxyResult runs Proxy with an idle stdin and returns its error, failing
// the test if it does not return within limit.
func proxyResult(t *testing.T, s *Session, limit time.Duration) error {
	t.Helper()
	inR, inW := io.Pipe()
	t.Cleanup(func() { inW.Close() })
	done := make(chan error, 1)
	go func() { done <- s.Proxy(context.Background(), inR, io.Discard) }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("proxy still running after %s", limit)
		return nil
	}
}

// Bugs 33+34: a device that answers OK and then sends nothing must time
// out (natsStream honours read deadlines) and end the session.
func TestRelayStalledDeviceTimesOut(t *testing.T) {
	shortNegotiate(t)
	url := startNATS(t)
	stalled := make(chan struct{})
	t.Cleanup(func() { close(stalled) })
	relayDevice(t, url, func(ns *natsStream) { <-stalled; _ = ns.Close() })
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{DeviceID: devID, Mode: RelayOnly, Insecure: true, Log: testLogger(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = proxyResult(t, s, 5*time.Second)
	if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("want a handshake timeout, got %v", err)
	}
}

// Bug 33: the device proposed PQC and the handshake then failed: the
// session must abort with an error, not carry on over the raw stream.
func TestRelayPQCHandshakeErrorAborts(t *testing.T) {
	shortNegotiate(t)
	url := startNATS(t)
	relayDevice(t, url, func(ns *natsStream) {
		_, _ = ns.Write(pqcstream.PQCProposal)
		buf := make([]byte, len(pqcstream.PQCAccept))
		_, _ = io.ReadFull(ns, buf)
		_, _ = ns.Write([]byte("not a key exchange")) // short, then EOF
		_ = ns.Close()
	})
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{DeviceID: devID, Mode: RelayOnly, Insecure: true, Log: testLogger(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = proxyResult(t, s, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "post-quantum handshake") {
		t.Fatalf("want the handshake error, got %v", err)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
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

// Bug 37: losing the mesh mid-relay ends the session at once with a clear
// message; no silent reconnect (which would drop relayed bytes).
func TestRelayEndsOnMeshDisconnect(t *testing.T) {
	srv := startNATSServer(t)
	url := srv.ClientURL()
	startDevice(t, url, true)
	var logs syncBuffer
	s, err := Open(context.Background(), &fakeSource{url: url}, Options{
		DeviceID: devID, Mode: RelayOnly, Insecure: true, Log: log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	inR, inW := io.Pipe()
	defer inW.Close()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.Proxy(context.Background(), inR, outW); outW.Close() }()
	banner := make([]byte, len(sshBanner))
	if _, err := io.ReadFull(outR, banner); err != nil {
		t.Fatalf("banner: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	srv.Shutdown()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("relay kept running (reconnecting?) after the mesh went away")
	}
	if !strings.Contains(logs.String(), "relayed session ended") {
		t.Fatalf("no clear message: %q", logs.String())
	}
	if s.nc.Opts.AllowReconnect {
		t.Fatal("session connection may reconnect")
	}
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

// Bug 34: natsStream implements read deadlines with net.Conn semantics.
func TestNATSStreamReadDeadline(t *testing.T) {
	url := startNATS(t)
	nc, _ := nats.Connect(url)
	defer nc.Close()
	a, _ := newNATSStream(nc, "y.a2b", "y.b2a")
	b, _ := newNATSStream(nc, "y.b2a", "y.a2b")
	defer a.Close()
	defer b.Close()
	buf := make([]byte, 8)

	_ = b.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	if _, err := b.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("want deadline error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("deadline fired late")
	}
	// A pending read is released when the deadline moves into the past.
	_ = b.SetReadDeadline(time.Time{})
	errc := make(chan error, 1)
	go func() { _, err := b.Read(buf); errc <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = b.SetReadDeadline(time.Now().Add(-time.Second))
	if err := <-errc; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("pending read: %v", err)
	}
	// Clearing it makes the stream usable again.
	_ = b.SetReadDeadline(time.Time{})
	_, _ = a.Write([]byte("hello"))
	if n, err := b.Read(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("after clearing: %q %v", buf[:n], err)
	}
}

func TestSubjects(t *testing.T) {
	const d, s = "dev", "sess"
	for _, c := range []struct {
		name string
		subj Subjects
		want [4]string
		body string
	}{
		{"ssh", SSHSubjects, [4]string{"cmd.dev.webrtc.offer", "cmd.dev.ssh.nats", "cmd.dev.ssh.sess.c2s", "edge.dev.ssh.sess.s2c"}, "sess"},
		{"exec", ExecSubjects, [4]string{"cmd.dev.exec.sess.offer", "cmd.dev.exec.sess.relay", "cmd.dev.exec.sess.c2s", "edge.dev.exec.sess.s2c"}, ""},
	} {
		got := [4]string{c.subj.Offer(d, s), c.subj.Relay(d, s), c.subj.C2S(d, s), c.subj.S2C(d, s)}
		if got != c.want || string(c.subj.RelayBody(s)) != c.body {
			t.Errorf("%s: %v body %q", c.name, got, c.subj.RelayBody(s))
		}
	}
	o := Options{}
	o.defaults()
	if o.Subjects.Name != "ssh" {
		t.Error("the zero Subjects must mean ssh")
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
