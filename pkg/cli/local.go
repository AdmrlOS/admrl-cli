package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/sshproxy"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/spf13/cobra"
)

// Local mode (standalone-build Addendum C/D): one device of a build over the
// LAN, no account. The LAN is reached only through these seams (tests replace
// them; a cloud target must never call any of them).
var (
	localDial     = local.Dial
	localDiscover = local.Discover
	localResolve  = local.Resolve
)

// errLocalClaimed: the device refused local access because it has been
// claimed; the store entry is already marked.
var errLocalClaimed = errors.New("device claimed")

// claimCheckTimeout bounds the cloud question asked about an unreachable
// saved device (tests shorten it).
var claimCheckTimeout = 3 * time.Second

// localStore is <config dir>/local.
func (e *Env) localStore() (*localstore.Store, error) {
	dir := os.Getenv("ADMRL_CONFIG_DIR")
	if dir == "" {
		dir = e.cfg.ConfigDir
	}
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, fmt.Errorf("locate config dir: %w (set ADMRL_CONFIG_DIR)", err)
		}
		dir = filepath.Join(base, "admrl")
	}
	return &localstore.Store{Dir: filepath.Join(dir, "local")}, nil
}

// localFolder is the admiral.yaml in the current directory when it names a
// build root (after the first 'admrl build'); nil otherwise. Disk only.
func localFolder(file string) *build.Config {
	if file == "" {
		file = build.ConfigFileName
	}
	cfg, err := build.LoadConfig(file)
	if err != nil || cfg.Root == "" {
		return nil
	}
	return cfg
}

// localTarget is a saved, unclaimed local device.
type localTarget struct {
	e   *Env
	st  *localstore.Store
	dev localstore.Device
}

// localFor resolves a verb's device argument local-first: a device saved in
// <config dir>/local/devices.json (name, id or address). It reads files only,
// so a cloud target costs nothing and never touches the LAN. A claimed entry
// goes to the cloud.
func (e *Env) localFor(arg string) *localTarget {
	st, err := e.localStore()
	if err != nil {
		return nil
	}
	devs, err := st.Devices()
	if err != nil || len(devs) == 0 {
		return nil
	}
	d := devs.Find(arg)
	if d == nil || d.Claimed {
		return nil
	}
	return &localTarget{e: e, st: st, dev: *d}
}

func claimedMsg(name string) string {
	return fmt.Sprintf("%s was claimed into an organisation, so its local access has ended", name)
}

// pinError is a refused pin: final, not a reason to try another address.
type pinError struct{ msg string }

func (p *pinError) Error() string { return p.msg }

// pinFunc checks the key of a saved device on every dial (first contact is
// `local trust`): a changed key is an error, never an update.
// The pin is the key: the same key under a new id is the same device whose
// local id became its backend id (first online boot, Addendum D5.3); the
// caller saves the new id.
func (e *Env) pinFunc(known localstore.Device) func(string, identity.PublicKey) error {
	return func(id string, pub identity.PublicKey) error {
		if known.Pub.Equal(pub) && (known.ID == id || localmode.IsLocalDeviceID(known.ID)) {
			return nil
		}
		return &pinError{fmt.Sprintf("the key of %s changed (pinned %s, now %s): this is another device, or someone is impersonating it. If you reinstalled it, run '%s local forget %s' and then '%s local trust'",
			known.Name, local.Fingerprint(known.Pub), local.Fingerprint(pub), e.name(), known.Name, e.name())}
	}
}

// dialAddr opens a session to addr as root kid, as holder with pin deciding
// the device key. A pin refusal comes back as its own error.
func (e *Env) dialAddr(ctx context.Context, st *localstore.Store, kid, device string, pin func(string, identity.PublicKey) error, addr netip.AddrPort, timeout time.Duration) (*local.Session, local.DeviceInfo, error) {
	holder, err := st.Holder()
	if err != nil {
		return nil, local.DeviceInfo{}, err
	}
	cred, err := st.Credential(kid, holder, time.Now())
	if err != nil {
		return nil, local.DeviceInfo{}, err
	}
	var pinErr error
	s, info, err := localDial(ctx, local.DialOptions{Key: holder, Credential: cred, RootKID: kid, Device: device, Addr: addr, Timeout: timeout,
		Pin: func(id string, pub identity.PublicKey) error { pinErr = pin(id, pub); return pinErr }})
	if pinErr != nil {
		return nil, info, pinErr
	}
	return s, info, err
}

// parseLocalAddr reads ip, ip:port, host or host:port (a .local name goes
// through the system resolver); the default port is 47740.
func parseLocalAddr(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	host, port := s, uint64(local.DefaultPort)
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, perr := strconv.ParseUint(p, 10, 16)
		if perr != nil {
			return netip.AddrPort{}, fmt.Errorf("%q: bad port", s)
		}
		host, port = h, n
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return netip.AddrPortFrom(a, uint16(port)), nil // #nosec G115 -- ParseUint 16 bits
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("cannot find %q on the network", host)
	}
	best := ips[0]
	for _, ip := range ips {
		if ip.To4() != nil {
			best = ip
			break
		}
	}
	a, _ := netip.AddrFromSlice(best)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), nil // #nosec G115 -- ParseUint 16 bits
}

func addrString(ap netip.AddrPort) string {
	if ap.Port() == local.DefaultPort {
		return ap.Addr().String()
	}
	return ap.String()
}

// dial opens a session to the saved device: its last addresses first, then
// the keyed mDNS name. The pin is checked on every dial.
func (t *localTarget) dial(ctx context.Context) (*local.Session, netip.AddrPort, error) {
	var cands []netip.AddrPort
	for _, a := range t.dev.Addrs {
		if ap, err := parseLocalAddr(a); err == nil {
			cands = append(cands, ap)
		}
	}
	tried := 0
	try := func(ap netip.AddrPort, timeout time.Duration) (*local.Session, bool, error) {
		tried++
		want := t.dev.ID
		if localmode.IsLocalDeviceID(want) {
			want = "" // it may have its backend id now: the pinned key decides
		}
		s, info, err := t.e.dialAddr(ctx, t.st, t.dev.RootKID, want, t.e.pinFunc(t.dev), ap, timeout)
		if err == nil {
			if info.ID != t.dev.ID {
				t.dev.ID = info.ID
			}
			t.remember(ap)
			return s, true, nil
		}
		if code, ok := local.ErrorCode(err); ok {
			switch code {
			case local.CodeRevoked, local.CodeDisabled:
				t.markClaimed()
				return nil, true, errLocalClaimed
			case local.CodeGrantExpired:
				return nil, true, fmt.Errorf("this machine's credential for %s expired: run '%s local grant' on the machine that built it and '%s local import' here", t.dev.Name, t.e.name(), t.e.name())
			case local.CodeBusy:
				return nil, true, fmt.Errorf("%s is busy with other local sessions: try again in a moment", t.dev.Name)
			}
			return nil, true, fmt.Errorf("%s did not accept this machine's credential (%v): was it reinstalled from other media? Run '%s local forget %s' and '%s local trust'", t.dev.Name, err, t.e.name(), t.dev.Name, t.e.name())
		}
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		var pe *pinError
		return nil, errors.As(err, &pe), err
	}
	for _, ap := range cands {
		if s, done, err := try(ap, 4*time.Second); done {
			return s, ap, err
		}
	}
	if root, _, err := t.st.Root(t.dev.RootKID); err == nil {
		rctx, cancel := context.WithTimeout(ctx, local.DiscoverBudget)
		addrs, _ := localResolve(rctx, root.DiscBuild, t.dev.ID)
		cancel()
		for _, a := range addrs {
			ap := netip.AddrPortFrom(a, local.DefaultPort)
			if s, done, err := try(ap, 10*time.Second); done {
				return s, ap, err
			}
		}
	}
	if t.claimedInCloud(ctx) {
		t.markClaimed()
		return nil, netip.AddrPort{}, errLocalClaimed
	}
	return nil, netip.AddrPort{}, fmt.Errorf("cannot reach %s on the local network (it must be powered on and on the same network as this machine). '%s local discover' looks for it; add its address with '%s local trust <address>'. If it was claimed, its local access has ended: '%s local forget %s' removes it here", t.dev.Name, t.e.name(), t.e.name(), t.e.name(), t.dev.Name)
}

// claimedInCloud reports whether an unreachable saved device is now in the
// signed-in organisation. A claimed device closes its local port, so a
// machine that holds only a grant cannot tell "claimed" from "switched off"
// on the LAN. Asked only after every local address failed, only with a
// stored login and organisation (never a sign-in prompt), bounded to a few
// seconds; any doubt answers false.
func (t *localTarget) claimedInCloud(ctx context.Context) bool {
	if localmode.IsLocalDeviceID(t.dev.ID) || !uuidRe.MatchString(t.dev.ID) {
		return false // never online: it cannot have been claimed
	}
	c, err := t.e.client("")
	if err != nil {
		return false
	}
	org := os.Getenv("ADMRL_ORG")
	if org == "" {
		if saved, err := t.e.store.Load(); err == nil {
			org = saved.Org
		}
	}
	if org == "" {
		return false
	}
	c.OrgID = org
	cctx, cancel := context.WithTimeout(ctx, claimCheckTimeout)
	defer cancel()
	_, err = c.Raw(cctx, &api.Request{Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(t.dev.ID)})
	return err == nil
}

// remember moves the working address to the front of the saved ones and
// saves the device's current id.
func (t *localTarget) remember(ap netip.AddrPort) {
	a := addrString(ap)
	addrs := []string{a}
	for _, x := range t.dev.Addrs {
		if x != a && len(addrs) < 4 {
			addrs = append(addrs, x)
		}
	}
	t.dev.Addrs = addrs
	t.save()
}

func (t *localTarget) markClaimed() {
	t.dev.Claimed = true
	t.save()
}

// save writes t.dev over the saved device with the same key (its id may
// have changed from the local id to the backend id).
func (t *localTarget) save() {
	devs, err := t.st.Devices()
	if err != nil {
		return
	}
	if x := devs.FindKey(t.dev.Pub); x != nil {
		*x = t.dev
		_ = t.st.Save(devs)
		return
	}
	_ = t.st.Save(devs.Put(t.dev))
}

// localTargets maps rescue applications to local session targets.
var localTargets = map[string]string{
	sshproxy.ApplicationWorkloadDev:   local.TargetDev,
	sshproxy.ApplicationWorkloadFiles: local.TargetFiles,
	"workload-exec":                   local.TargetExec,
}

// localStream is a local session as a sshproxy.Stream of one target.
type localStream struct {
	s      *local.Session
	target string
}

func (l localStream) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	return l.s.OpenStream(ctx, l.target)
}
func (l localStream) Done() <-chan struct{} { return l.s.Done() }
func (l localStream) Close() error          { return l.s.Close() }

// openLocal is openRescue for a saved local device: exec, shell, cp and dev
// sessions over the control-free local streams.
func (e *Env) openLocal(ctx context.Context, t *localTarget, r RescueOpen) (*Rescue, error) {
	target, ok := localTargets[r.Application]
	if !ok {
		return nil, fmt.Errorf("%s is not available on a local device", r.Application)
	}
	dial := func(ctx context.Context) (sshproxy.Stream, error) {
		s, _, err := t.dial(ctx)
		if err != nil {
			return nil, err
		}
		return localStream{s, target}, nil
	}
	s, ap, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(e.stderr, "%s: %s over the local network (%s)\n", e.name(), t.dev.Name, addrString(ap))
	return &Rescue{Session: sshproxy.OpenStreams(localStream{s, target}, dial, t.dev.ID, "", s.SID(), r.Options), DeviceID: t.dev.ID}, nil
}

// ---- control channel client ----

const maxLocalFrame = 16 << 20

func writeFrame(w io.Writer, v any) error {
	b, err := cbor.Marshal(v)
	if err != nil {
		return err
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b))) // #nosec G115 -- frames are small
	_, err = w.Write(append(buf, b...))
	return err
}

func readFrame(r io.Reader, v any) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > maxLocalFrame {
		return errors.New("the device sent a bad frame")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return cbor.Unmarshal(b, v)
}

// opError is a refusal by the device's control channel.
type opError struct{ code, msg string }

func (o *opError) Error() string {
	switch o.code {
	case "invalid":
		return "the device refused this request: " + o.msg
	case "denied":
		return "not allowed on a local device: " + o.msg
	case "busy":
		return "the device is busy, try again: " + o.msg
	}
	return "the device could not do it: " + o.msg
}

// openOp sends one request on a control stream and returns the stream with
// the OK response's body; the caller closes it.
func openOp(ctx context.Context, s *local.Session, op string, body any) (io.ReadWriteCloser, []byte, error) {
	c, err := s.OpenStream(ctx, local.TargetControl)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	fail := func(err error) (io.ReadWriteCloser, []byte, error) {
		stop()
		_ = c.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, err
	}
	req := localmode.Request{Op: op}
	if body != nil {
		if req.Body, err = cbor.Marshal(body); err != nil {
			return fail(err)
		}
	}
	if err := writeFrame(c, req); err != nil {
		return fail(err)
	}
	var resp localmode.Response
	if err := readFrame(c, &resp); err != nil {
		return fail(fmt.Errorf("no answer from the device: %w", err))
	}
	if !resp.OK {
		_ = c.Close()
		stop()
		return nil, nil, &opError{code: resp.Code, msg: resp.Error}
	}
	return c, resp.Body, nil
}

// localOp is one request and its decoded answer (out may be nil).
func localOp(ctx context.Context, s *local.Session, op string, body, out any) error {
	c, b, err := openOp(ctx, s, op, body)
	if err != nil {
		return err
	}
	_ = c.Close()
	if out != nil && len(b) > 0 {
		if err := cbor.Unmarshal(b, out); err != nil {
			return fmt.Errorf("the device sent an unreadable answer to %s: %w", op, err)
		}
	}
	return nil
}

// ---- picking a device for the local commands ----

// localPick finds the saved device a `local` command acts on: the named one,
// else the only unclaimed device of the build kid (default: this folder's,
// else any).
func (e *Env) localPick(arg, kid string) (*localTarget, error) {
	st, err := e.localStore()
	if err != nil {
		return nil, err
	}
	devs, err := st.Devices()
	if err != nil {
		return nil, err
	}
	if arg != "" {
		d := devs.Find(arg)
		switch {
		case d == nil:
			return nil, fmt.Errorf("no local device %q: '%s local ls' lists the trusted ones, '%s local trust' adds one", arg, e.name(), e.name())
		case d.Claimed:
			return nil, fmt.Errorf("%s: use the normal commands, which now go to the cloud", claimedMsg(d.Name))
		}
		return &localTarget{e: e, st: st, dev: *d}, nil
	}
	if f := localFolder(""); kid == "" && f != nil {
		kid = f.Root
	}
	var live []localstore.Device
	for _, d := range devs {
		if !d.Claimed && (kid == "" || d.RootKID == kid) {
			live = append(live, d)
		}
	}
	switch len(live) {
	case 0:
		return nil, fmt.Errorf("no trusted local device: run '%s local trust' (in the folder you built from) to find and trust one", e.name())
	case 1:
		return &localTarget{e: e, st: st, dev: live[0]}, nil
	}
	names := make([]string, len(live))
	for i, d := range live {
		names[i] = d.Name
	}
	return nil, usageErr("several local devices (%s): name one", strings.Join(names, ", "))
}

// connect dials the picked device and says where it went.
func (t *localTarget) connect(ctx context.Context) (*local.Session, error) {
	s, ap, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(t.e.stderr, "%s: %s over the local network (%s)\n", t.e.name(), t.dev.Name, addrString(ap))
	return s, nil
}

// withLocal runs fn on a session to the device named arg (or the only one).
func (e *Env) withLocal(cmd *cobra.Command, arg string, fn func(ctx context.Context, t *localTarget, s *local.Session) error) error {
	t, err := e.localPick(arg, "")
	if err != nil {
		return err
	}
	s, err := t.connect(cmd.Context())
	if errors.Is(err, errLocalClaimed) {
		return fmt.Errorf("%s: use the normal commands, which now go to the cloud", claimedMsg(t.dev.Name))
	}
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(cmd.Context(), t, s)
}
