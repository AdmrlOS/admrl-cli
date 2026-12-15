package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	"github.com/qdynamicsco/admrl-core/api/localmode"
)

// Device exit of a saved local device: the same exit, driven over the
// device's local control channel (localmode.OpExit) instead of the backend.
// Requests and answers are the device's own deviceexit types; the state is
// rendered in the backend's snake_case shape so everything above post/get
// is shared with the cloud path.

// exitLocalPollMaxErrors bounds failed polls over the LAN (about ten
// minutes): an arm restarts the device into exit mode, and a small board
// takes minutes to come back on the network.
var exitLocalPollMaxErrors = 300

// localSession is the open session to the device, dialled again after a
// restart dropped it.
func (r *exitRun) localSession(ctx context.Context) (*local.Session, error) {
	if r.ls != nil {
		select {
		case <-r.ls.Done():
			r.ls = nil
		default:
			return r.ls, nil
		}
	}
	s, ap, err := r.lt.dial(ctx)
	if errors.Is(err, errLocalClaimed) {
		return nil, fmt.Errorf("%s: use 'admrl device exit' again, it now goes to the cloud", claimedMsg(r.lt.dev.Name))
	}
	if err != nil {
		return nil, err
	}
	if !r.lap.IsValid() { // the first dial says where it went, as the other local verbs do
		fmt.Fprintf(r.e.stderr, "%s: %s over the local network (%s)\n", r.e.name(), r.lt.dev.Name, addrString(ap))
	}
	r.ls, r.lap = s, ap
	return s, nil
}

func (r *exitRun) closeLocal() {
	if r.ls != nil {
		_ = r.ls.Close()
		r.ls = nil
	}
}

// localRequest maps a backend route and body (post/get) to the device request.
func localRequest(suffix string, body any) deviceexit.Request {
	req := deviceexit.Request{Op: deviceexit.OpStatus}
	switch suffix {
	case "":
		req.Op = deviceexit.OpArm
	case "/plan", "/confirm", "/abort", "/retry":
		req.Op = strings.TrimPrefix(suffix, "/")
	}
	m, _ := body.(map[string]any)
	if u, _ := m["image_url"].(string); u != "" {
		req.Image = &deviceexit.Image{URL: u}
		req.Image.SHA256, _ = m["sha256"].(string)
		req.Image.Size, _ = m["size"].(int64)
	}
	if rb, _ := m["restore"].(*restoreBody); rb != nil {
		req.Restore = &deviceexit.Restore{CaptureID: rb.CaptureID, Fresh: rb.Fresh, AllVolumes: rb.AllVolumes, SecretsDest: rb.SecretsDest}
		for _, v := range rb.Volumes {
			req.Restore.Volumes = append(req.Restore.Volumes, deviceexit.VolumeMap{Set: v.Set, Name: v.Name, Dest: v.Dest, Mode: v.Mode})
		}
	}
	if req.Op == deviceexit.OpArm {
		req.AutoConfirm, _ = m["yes"].(bool)
	}
	return req
}

// localCall is post and get over the LAN. A refusal by the exit comes back
// as an *api.Error with the device's code, so fail maps it like the
// backend's; a lost session is a plain error (a transient poll).
func (r *exitRun) localCall(ctx context.Context, suffix string, body any, timeout time.Duration) (*exitState, map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s, err := r.localSession(ctx)
	if err != nil {
		return nil, nil, err
	}
	var rep deviceexit.Reply
	if err := localOp(ctx, s, localmode.OpExit, localRequest(suffix, body), &rep); err != nil {
		var oe *opError
		if errors.As(err, &oe) {
			if oe.code == "invalid" && (strings.HasPrefix(oe.msg, "unknown op") || oe.msg == "not supported") {
				return nil, nil, &api.Error{Status: http.StatusConflict, Code: deviceexit.CodeUnsupported}
			}
			return nil, nil, err
		}
		r.closeLocal()
		return nil, nil, err
	}
	if rep.Code != "" {
		return nil, nil, &api.Error{Status: http.StatusConflict, Code: rep.Code, Message: rep.Message}
	}
	return exitStateFromCore(rep.State)
}

// exitStateFromCore renders the device's State as the backend does
// (snake_case keys, idle for an empty phase, no zero times).
func exitStateFromCore(st *deviceexit.State) (*exitState, map[string]any, error) {
	if st == nil {
		st = &deviceexit.State{}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return nil, nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, nil, err
	}
	raw, _ := snakeKeys(m).(map[string]any)
	if p, _ := raw["phase"].(string); p == "" {
		raw["phase"] = exitIdle
	}
	for _, k := range []string{"requested_at", "updated_at"} {
		if t, _ := raw[k].(string); strings.HasPrefix(t, "0001-01-01") {
			delete(raw, k)
		}
	}
	if b, err = json.Marshal(raw); err != nil {
		return nil, nil, err
	}
	var out exitState
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, nil, fmt.Errorf("decode exit state: %w", err)
	}
	return &out, raw, nil
}

// snakeKeys rewrites every object key of a decoded JSON value from
// camelCase to snake_case (requestId -> request_id, secureBootPkSha256 ->
// secure_boot_pk_sha256).
func snakeKeys(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			var b strings.Builder
			for i, c := range k {
				if unicode.IsUpper(c) {
					if i > 0 {
						b.WriteByte('_')
					}
					c = unicode.ToLower(c)
				}
				b.WriteRune(c)
			}
			out[b.String()] = snakeKeys(e)
		}
		return out
	case []any:
		for i := range x {
			x[i] = snakeKeys(x[i])
		}
	}
	return v
}

// ---- --image FILE ----

// imageFile reports whether --image names a file rather than a URL.
func imageFile(s string) bool { return s != "" && !strings.Contains(s, "://") }

// imageServer serves one file to the device over plain HTTP on the LAN
// (the device accepts http only for private and loopback hosts) under an
// unguessable path, with HEAD and Range (the device's preflight and resume).
type imageServer struct {
	url, sha string
	srv      *http.Server
}

func (s *imageServer) Close() { _ = s.srv.Close() }

// serveImage hashes path (checking --sha256 when given) and serves it on the
// address this machine uses toward the device.
func (r *exitRun) serveImage(ctx context.Context, path, want string) (*imageServer, error) {
	if _, err := r.localSession(ctx); err != nil {
		return nil, err
	}
	ip, err := sourceIPToward(r.lap.Addr())
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- the operator's own --image file
	if err != nil {
		return nil, fmt.Errorf("--image: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	switch {
	case err != nil:
		return nil, fmt.Errorf("--image: %w", err)
	case !fi.Mode().IsRegular():
		return nil, usageErr("--image %s is not a regular file", path)
	case fi.Size() == 0:
		return nil, usageErr("--image %s is empty", path)
	}
	base := filepath.Base(path)
	fmt.Fprintf(r.e.stderr, "%s: checking %s (%s)\n", r.e.name(), base, documents.HumanBytes(fi.Size()))
	h := sha256.New()
	if _, err := io.Copy(h, readerCtx{ctx, f}); err != nil {
		if ctx.Err() != nil {
			return nil, r.detach(false)
		}
		return nil, fmt.Errorf("--image: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if want != "" && want != sum {
		return nil, usageErr("--image %s has SHA-256 %s, not the --sha256 given", path, sum)
	}
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return nil, err
	}
	p := "/" + hex.EncodeToString(tok[:]) + "/" + url.PathEscape(base)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		return nil, fmt.Errorf("cannot serve the image from this machine: %w", err)
	}
	mod := fi.ModTime()
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != p || (q.Method != http.MethodGet && q.Method != http.MethodHead) {
			http.NotFound(w, q)
			return
		}
		fh, err := os.Open(path) // #nosec G304 -- the operator's own --image file
		if err != nil {
			http.Error(w, "image unavailable", http.StatusInternalServerError)
			return
		}
		defer fh.Close()
		http.ServeContent(w, q, base, mod, fh)
	})}
	go func() { _ = srv.Serve(ln) }()
	fmt.Fprintf(r.e.stderr, "%s: serving %s to %s from %s; keep this command running until the image is staged\n",
		r.e.name(), base, r.lt.dev.Name, ln.Addr())
	return &imageServer{url: "http://" + ln.Addr().String() + p, sha: sum, srv: srv}, nil
}

// sourceIPToward is this machine's address on the route to dst. The device
// fetches plain HTTP only from private IPv4 or loopback hosts.
func sourceIPToward(dst netip.Addr) (netip.Addr, error) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("no route to the device: %w", err)
	}
	defer c.Close()
	a := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if !a.Is4() || !(a.IsPrivate() || a.IsLoopback()) {
		return netip.Addr{}, fmt.Errorf("this machine reaches the device from %s, which is not a private IPv4 address the device can fetch from: run the command on a machine on the device's local network, or host the image and pass its https URL", a)
	}
	return a, nil
}

// readerCtx stops a long read (hashing a large image) when ctx ends.
type readerCtx struct {
	ctx context.Context
	r   io.Reader
}

func (x readerCtx) Read(p []byte) (int, error) {
	if err := x.ctx.Err(); err != nil {
		return 0, err
	}
	return x.r.Read(p)
}
