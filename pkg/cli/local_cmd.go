package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/state"
	"github.com/spf13/cobra"
)

const localLong = `Work on one device of a build over the local network, with no account: look at it,
change what it runs, read its logs, open a shell. The device is found with mDNS or by the
addresses in admiral.yaml, and is trusted on first use like an ssh host: the first contact shows
its fingerprint (also on the device console, Details) and asks; --trust-new skips the question
for scripts. A changed key is an error, never an update.

After 'admrl local trust' the normal commands work on the device by name: admrl shell <name>,
exec, cp, dev, state device <name>, get device <name>. Local access ends when the device is
claimed; those commands then go to the cloud by themselves.

The keys live in <config dir>/local, never in the build folder. The build key (made by the first
'admrl build') signs your credential; there is one holder key per machine. Another machine joins
with 'admrl local id' there, 'admrl local grant <that line>' here, 'admrl local import' there.`

// localRoot picks the build the local commands act on: --root, else the
// root of admiral.yaml in the current folder, else the only one on this
// machine.
func (e *Env) localRoot(st *localstore.Store, flag string) (localmode.Root, *build.Config, error) {
	kid, cfg := flag, localFolder("")
	if kid == "" && cfg != nil {
		kid = cfg.Root
	}
	if kid == "" {
		switch roots := st.Roots(); len(roots) {
		case 1:
			kid = roots[0]
		case 0:
			return localmode.Root{}, cfg, fmt.Errorf("no build on this machine yet: run '%s build' in a folder with a compose file first", e.name())
		default:
			return localmode.Root{}, cfg, usageErr("several builds on this machine (%s): run this in the build's folder or pass --root", strings.Join(roots, ", "))
		}
	}
	r, _, err := st.Root(kid)
	if errors.Is(err, localstore.ErrNoRoot) {
		return r, cfg, fmt.Errorf("build %s is not known on this machine: run '%s build' in its folder, or '%s local import' a grant for it", kid, e.name(), e.name())
	}
	return r, cfg, err
}

// folderAddrs are the addresses of admiral.yaml devices:.
func folderAddrs(cfg *build.Config) []netip.AddrPort {
	var out []netip.AddrPort
	if cfg == nil {
		return out
	}
	for _, a := range cfg.Devices {
		if ap, err := parseLocalAddr(a); err == nil {
			out = append(out, ap)
		}
	}
	return out
}

// findAddrs are the addresses to try: explicit ones, else devices: of the
// folder, else mDNS (3 s, once).
func (e *Env) findAddrs(ctx context.Context, root localmode.Root, cfg *build.Config, explicit []string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, a := range explicit {
		ap, err := parseLocalAddr(a)
		if err != nil {
			return nil, err
		}
		out = append(out, ap)
	}
	if len(out) > 0 {
		return out, nil
	}
	if out = folderAddrs(cfg); len(out) > 0 {
		return out, nil
	}
	fmt.Fprintf(e.stderr, "%s: looking for devices of build %s (up to %s)...\n", e.name(), root.KID, local.DiscoverBudget)
	addrs, err := localDiscover(ctx, root.DiscBuild, local.DiscoverBudget)
	if err != nil {
		return nil, fmt.Errorf("look for devices: %w", err)
	}
	for _, a := range addrs {
		out = append(out, netip.AddrPortFrom(a, local.DefaultPort))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no device of build %s answered within %s: check that it is powered on, on the same network as this machine and was installed from this build's media; or give its address: '%s local trust <address>'", root.KID, local.DiscoverBudget, e.name())
	}
	return out, nil
}

// contactInfo is what a device told us at one address.
type contactInfo struct {
	Addr    netip.AddrPort
	ID      string
	Pub     identity.PublicKey
	Known   bool
	Session *local.Session
	Err     error
}

// contact dials addr and runs decide on the device key. The session is kept
// only when decide accepted.
func (e *Env) contact(ctx context.Context, st *localstore.Store, kid string, addr netip.AddrPort, decide func(id string, pub identity.PublicKey) error) contactInfo {
	ci := contactInfo{Addr: addr}
	s, info, err := e.dialAddr(ctx, st, kid, "", func(id string, pub identity.PublicKey) error {
		ci.ID, ci.Pub = id, pub
		return decide(id, pub)
	}, addr, 8*time.Second)
	ci.Session, ci.Err = s, err
	if ci.ID == "" {
		ci.ID, ci.Pub = info.ID, info.Pub
	}
	return ci
}

// localCredErr explains a refused dial at first contact.
func (e *Env) localCredErr(err error, addr netip.AddrPort) error {
	if code, ok := local.ErrorCode(err); ok {
		switch code {
		case local.CodeRevoked, local.CodeDisabled:
			return fmt.Errorf("%s: local access is off: the device was claimed, or its build has local mode disabled (lan: false)", addrString(addr))
		case local.CodeGrantInvalid:
			return fmt.Errorf("%s: the device is not of this build (another build's key), or this machine's credential is not valid there", addrString(addr))
		case local.CodeGrantExpired:
			return fmt.Errorf("%s: this machine's credential expired: ask the builder for a new grant ('%s local grant')", addrString(addr), e.name())
		case local.CodeBusy:
			return fmt.Errorf("%s: the device is busy with other local sessions; try again in a moment", addrString(addr))
		}
	}
	return fmt.Errorf("%s: %w", addrString(addr), err)
}

type localTrustFlags struct {
	root, name string
	trustNew   bool
}

func (e *Env) localTrust(cmd *cobra.Command, f *localTrustFlags, addrs []string) error {
	ctx := cmd.Context()
	st, err := e.localStore()
	if err != nil {
		return err
	}
	root, cfg, err := e.localRoot(st, f.root)
	if err != nil {
		return err
	}
	cands, err := e.findAddrs(ctx, root, cfg, addrs)
	if err != nil {
		return err
	}
	devs, err := st.Devices()
	if err != nil {
		return err
	}
	base := "device"
	if cfg != nil {
		base = e.boardName(cfg)
	}
	trusted, failed := 0, 0
	for _, ap := range cands {
		decide := func(id string, pub identity.PublicKey) error {
			if k := devs.Find(id); k != nil {
				return e.pinFunc(*k)(id, pub)
			}
			if k := devs.FindKey(pub); k != nil {
				return e.pinFunc(*k)(id, pub) // local id -> backend id
			}
			if f.trustNew {
				return nil
			}
			if !isTerminal(e.stdin) {
				return fmt.Errorf("new device %s has fingerprint %s: compare it with the device console (Details), then run again with --trust-new", id, local.Fingerprint(pub))
			}
			if !confirm(e, fmt.Sprintf("Device %s at %s\n  fingerprint %s\nIs this the fingerprint on the device console (Details)? Trust it? [y/N] ", id, addrString(ap), local.Fingerprint(pub))) {
				return errors.New("not trusted")
			}
			return nil
		}
		ci := e.contact(ctx, st, root.KID, ap, decide)
		if ci.Err != nil {
			failed++
			var pe *pinError
			if ci.ID != "" && !errors.As(ci.Err, &pe) {
				fmt.Fprintf(e.stderr, "%s: %s (%s): %v\n", e.name(), addrString(ap), ci.ID, ci.Err)
			} else {
				fmt.Fprintf(e.stderr, "%s: %v\n", e.name(), e.localCredErr(ci.Err, ap))
			}
			continue
		}
		_ = ci.Session.Close()
		name := ""
		devs, _ = devs.Rebind(ci.Pub, ci.ID)
		if k := devs.Find(ci.ID); k != nil {
			name = k.Name
		} else if f.name != "" && len(cands) == 1 {
			if x := devs.Find(f.name); x != nil && x.ID != ci.ID {
				return fmt.Errorf("the name %q is taken by another device: choose another with --name", f.name)
			}
			name = f.name
		} else {
			name = devs.UniqueName(base, ci.ID)
		}
		d := localstore.Device{Name: name, ID: ci.ID, Pub: ci.Pub, RootKID: root.KID, Addrs: []string{addrString(ap)}}
		devs = devs.Put(d)
		if err := st.Save(devs); err != nil {
			return err
		}
		trusted++
		fmt.Fprintf(e.stdout, "%s  %s  %s\n", name, addrString(ap), local.Fingerprint(ci.Pub))
	}
	if trusted == 0 {
		return errSilent{code: 1}
	}
	if failed > 0 {
		return errSilent{code: 1}
	}
	fmt.Fprintf(e.stderr, "Trusted. Try: %s local status %s    %s shell %s\n", e.name(), firstName(devs, root.KID), e.name(), firstName(devs, root.KID))
	return nil
}

func firstName(devs localstore.Devices, kid string) string {
	for _, d := range devs {
		if d.RootKID == kid && !d.Claimed {
			return d.Name
		}
	}
	return "<device>"
}

func (e *Env) localDiscover(cmd *cobra.Command, rootFlag string) error {
	ctx := cmd.Context()
	st, err := e.localStore()
	if err != nil {
		return err
	}
	root, cfg, err := e.localRoot(st, rootFlag)
	if err != nil {
		return err
	}
	cands, err := e.findAddrs(ctx, root, cfg, nil)
	if err != nil {
		return err
	}
	devs, _ := st.Devices()
	rows := [][]string{{"ADDRESS", "DEVICE", "FINGERPRINT", "TRUSTED"}}
	for _, ap := range cands {
		ci := e.contact(ctx, st, root.KID, ap, func(id string, pub identity.PublicKey) error {
			if k := devs.Find(id); k != nil {
				return e.pinFunc(*k)(id, pub)
			}
			return errors.New("not trusted") // look, do not open a session
		})
		if ci.Session != nil {
			_ = ci.Session.Close()
		}
		if ci.ID == "" {
			rows = append(rows, []string{addrString(ap), "-", "-", "no answer: " + shortErr(e.localCredErr(ci.Err, ap))})
			continue
		}
		trusted := "no"
		if k := devs.Find(ci.ID); k != nil {
			trusted = "yes (" + k.Name + ")"
			var pe *pinError
			if errors.As(ci.Err, &pe) {
				trusted = "KEY CHANGED (" + k.Name + ")"
			}
		}
		rows = append(rows, []string{addrString(ap), ci.ID, local.Fingerprint(ci.Pub), trusted})
	}
	return e.table(rows)
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.Index(s, ": "); i >= 0 && i < 24 {
		s = s[i+2:]
	}
	return s
}

func (e *Env) table(rows [][]string) error { return ui.Table(e.stdout, 2, rows, nil) }

// writeSecretFile writes b with mode 0600 (chmod before the content, as dump).
func writeSecretFile(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- a path the user named
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (e *Env) localLs() error {
	st, err := e.localStore()
	if err != nil {
		return err
	}
	devs, err := st.Devices()
	if err != nil {
		return err
	}
	if len(devs) == 0 {
		fmt.Fprintf(e.stderr, "No trusted local devices. '%s local trust' finds and trusts the devices of a build.\n", e.name())
		return nil
	}
	rows := [][]string{{"NAME", "DEVICE", "FINGERPRINT", "ADDRESS", "BUILD", "STATE"}}
	for _, d := range devs {
		state, addr := "local", "-"
		if d.Claimed {
			state = "claimed (cloud)"
		}
		if len(d.Addrs) > 0 {
			addr = d.Addrs[0]
		}
		rows = append(rows, []string{d.Name, d.ID, local.Fingerprint(d.Pub), addr, d.RootKID, state})
	}
	return e.table(rows)
}

func (e *Env) localForget(arg string) error {
	st, err := e.localStore()
	if err != nil {
		return err
	}
	devs, err := st.Devices()
	if err != nil {
		return err
	}
	rest, ok := devs.Remove(arg)
	if !ok {
		return fmt.Errorf("no local device %q: '%s local ls' lists the trusted ones", arg, e.name())
	}
	if err := st.Save(rest); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "Forgot %s. '%s local trust' trusts it again.\n", arg, e.name())
	return nil
}

func (e *Env) localID() error {
	st, err := e.localStore()
	if err != nil {
		return err
	}
	h, err := st.Holder()
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, localstore.PubString(h.Public()))
	fmt.Fprintf(e.stderr, "This machine's key (fingerprint %s). The owner of a build gives it access with: %s local grant <this line>\n", local.Fingerprint(h.Public()), e.name())
	return nil
}

type localGrantFlags struct {
	root, out string
	ttl       time.Duration
	devices   stringList
}

func (e *Env) localGrant(f *localGrantFlags, key string) error {
	pub, err := localstore.ParsePub(key)
	if err != nil {
		return usageErr("%v", err)
	}
	if f.ttl < 0 || f.ttl > localmode.MaxCredentialTTL {
		return usageErr("--ttl is at most 8760h (one year)")
	}
	st, err := e.localStore()
	if err != nil {
		return err
	}
	root, _, err := e.localRoot(st, f.root)
	if err != nil {
		return err
	}
	g, err := st.Grant(root.KID, pub, f.ttl, f.devices)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if f.out == "" {
		_, err = e.stdout.Write(b)
	} else {
		err = writeSecretFile(f.out, b)
	}
	if err != nil {
		return err
	}
	days := f.ttl
	if days == 0 {
		days = localmode.DefaultCredentialTTL
	}
	fmt.Fprintf(e.stderr, "Granted %s access to build %s for %s. On that machine: %s local import <file>\n", local.Fingerprint(pub), root.KID, days.Round(time.Hour), e.name())
	return nil
}

func (e *Env) localImport(file string) error {
	var r io.Reader = e.stdin
	if file != "-" {
		f, err := os.Open(file) // #nosec G304 -- a path the user named
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	var g localstore.Grant
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&g); err != nil {
		return usageErr("not a grant file: %v", err)
	}
	st, err := e.localStore()
	if err != nil {
		return err
	}
	h, err := st.Holder()
	if err != nil {
		return err
	}
	if err := st.Import(&g, h.Public(), time.Now()); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "Imported access to build %s. Next: %s local trust --root %s\n", g.Root.KID, e.name(), g.Root.KID)
	return nil
}

// revokeAll pushes a root-signed min_nbf to every trusted device of the build.
func (e *Env) localRevokeAll(cmd *cobra.Command, rootFlag string) error {
	ctx := cmd.Context()
	st, err := e.localStore()
	if err != nil {
		return err
	}
	root, _, err := e.localRoot(st, rootFlag)
	if err != nil {
		return err
	}
	_, key, err := st.Root(root.KID)
	if err != nil {
		return err
	}
	if key == nil {
		return fmt.Errorf("the key of build %s is not on this machine: only its builder can revoke", root.KID)
	}
	floor, err := local.MintMinNBF(key, localstore.MinNBF(time.Now()))
	if err != nil {
		return err
	}
	devs, err := st.Devices()
	if err != nil {
		return err
	}
	n, bad := 0, 0
	for _, d := range devs {
		if d.RootKID != root.KID || d.Claimed {
			continue
		}
		t := &localTarget{e: e, st: st, dev: d}
		s, ap, err := t.dial(ctx)
		if err == nil {
			err = localOp(ctx, s, localmode.OpRevokeAll, floor, nil)
			_ = s.Close()
		}
		if err != nil {
			bad++
			fmt.Fprintf(e.stderr, "%s: %s: not revoked: %v\n", e.name(), d.Name, err)
			continue
		}
		n++
		fmt.Fprintf(e.stdout, "%s  revoked (%s)\n", d.Name, addrString(ap))
	}
	if n+bad == 0 {
		return fmt.Errorf("no trusted device of build %s: nothing to revoke ('%s local trust' adds devices)", root.KID, e.name())
	}
	if bad > 0 {
		fmt.Fprintf(e.stderr, "%s: %d device(s) could not be reached: grants stay valid there until they expire; run this again when they are on the network\n", e.name(), bad)
		return errSilent{code: 1}
	}
	fmt.Fprintln(e.stderr, "Every credential minted before now no longer works. This machine's own access is unaffected.")
	return nil
}

// decodeAny decodes a device answer: JSON, or CBOR with any key type.
func decodeAny(b []byte) (any, error) {
	if len(b) > 0 && (b[0] == '{' || b[0] == '[') {
		var v any
		return v, json.Unmarshal(b, &v)
	}
	var v any
	if err := cbor.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return jsonable(v), nil
}

func jsonable(v any) any {
	switch x := v.(type) {
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = jsonable(e)
		}
		return m
	case []any:
		for i := range x {
			x[i] = jsonable(x[i])
		}
	case []byte:
		return hex.EncodeToString(x)
	}
	return v
}

// rawOp is localOp that returns the answer's body.
func rawOp(ctx context.Context, s *local.Session, op string, body any) ([]byte, error) {
	c, b, err := openOp(ctx, s, op, body)
	if err != nil {
		return nil, err
	}
	_ = c.Close()
	return b, nil
}

// localView prints the device's state (document false) or its rendered
// document, asked over the local network.
func (e *Env) localView(ctx context.Context, t *localTarget, output string, document bool) error {
	s, err := t.connect(ctx)
	if errors.Is(err, errLocalClaimed) {
		return fmt.Errorf("%s: run the command again: it now goes to the cloud", claimedMsg(t.dev.Name))
	}
	if err != nil {
		return err
	}
	defer s.Close()
	op := localmode.OpStatus
	if document {
		op = localmode.OpDocument
	}
	b, err := rawOp(ctx, s, op, nil)
	if err != nil {
		return err
	}
	if !document {
		// The status op answers a state document in CBOR keyasint: decode
		// it into the typed document so the output has field names.
		var ds state.DeviceState
		if err := cbor.Unmarshal(b, &ds); err != nil {
			return fmt.Errorf("the device sent an unreadable answer: %w", err)
		}
		return e.printValue(&ds, output)
	}
	v, err := decodeAny(b)
	if err != nil {
		return fmt.Errorf("the device sent an unreadable answer: %w", err)
	}
	return e.printValue(v, output)
}

func (e *Env) localStatus(cmd *cobra.Command, arg, output string) error {
	t, err := e.localPick(arg, "")
	if err != nil {
		return err
	}
	return e.localView(cmd.Context(), t, output, false)
}

type localApplyFlags struct {
	file, compose string
	dry, yes      bool
}

func (e *Env) localApply(cmd *cobra.Command, f *localApplyFlags, arg string) error {
	ctx := cmd.Context()
	in, err := e.buildPrepare(&buildFlags{file: f.file, compose: f.compose})
	if err != nil {
		return err
	}
	desired.StampRequires(in.set)
	set := *in.set
	set.ConfigurationName = in.name
	services, err := json.Marshal(&set)
	if err != nil {
		return err
	}
	req := localmode.Apply{Services: services, Compose: string(in.resolved)}
	if in.cfg.Network != nil {
		if req.Network, err = json.Marshal(in.cfg.Network); err != nil {
			return err
		}
	}
	t, err := e.localPick(arg, in.cfg.Root)
	if err != nil {
		return err
	}
	s, err := t.connect(ctx)
	if errors.Is(err, errLocalClaimed) {
		return fmt.Errorf("%s: apply it in the cloud: '%s apply --compose -f %s --name <configuration>'", claimedMsg(t.dev.Name), e.name(), relToWDMust(in.composePath))
	}
	if err != nil {
		return err
	}
	defer s.Close()
	var res localmode.ApplyResult
	req.DryRun = true
	if err := localOp(ctx, s, localmode.OpApply, req, &res); err != nil {
		return err
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(e.stderr, e.style().Dim("warning: "+w))
	}
	if strings.TrimSpace(res.Diff) == "" {
		fmt.Fprintf(e.stderr, "%s already runs this: nothing to change.\n", t.dev.Name)
		return nil
	}
	fmt.Fprintln(e.stdout, strings.TrimRight(res.Diff, "\n"))
	if f.dry {
		return nil
	}
	if !f.yes {
		if !isTerminal(e.stdin) {
			return usageErr("this would change %s: add --yes to apply without asking, or --dry-run to only look", t.dev.Name)
		}
		if !confirm(e, fmt.Sprintf("Apply this to %s? [y/N] ", t.dev.Name)) {
			return errors.New("cancelled")
		}
	}
	req.DryRun = false
	res = localmode.ApplyResult{}
	if err := localOp(ctx, s, localmode.OpApply, req, &res); err != nil {
		return err
	}
	if !res.Applied {
		return fmt.Errorf("the device did not apply it")
	}
	fmt.Fprintf(e.stderr, "Applied to %s (local version %d). It keeps this across restarts; claiming it keeps it too.\n", t.dev.Name, res.Version)
	return nil
}

type localLogsFlags struct {
	service string
	follow  bool
	tail    int
}

func (e *Env) localLogs(cmd *cobra.Command, f *localLogsFlags, arg string) error {
	return e.withLocal(cmd, arg, func(ctx context.Context, t *localTarget, s *local.Session) error {
		c, _, err := openOp(ctx, s, localmode.OpLogs, localmode.Logs{Service: f.service, Follow: f.follow, Tail: f.tail})
		if err != nil {
			return err
		}
		defer c.Close()
		for {
			var l localmode.LogLine
			if err := readFrame(c, &l); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return nil
				}
				return fmt.Errorf("the log stream ended: %w", err)
			}
			svc := l.Service
			if svc != "" {
				svc += "  "
			}
			fmt.Fprintf(e.stdout, "%s  %s%s\n", l.Time.Local().Format("15:04:05"), svc, strings.TrimRight(l.Line, "\r\n"))
		}
	})
}

func (e *Env) localShell(cmd *cobra.Command, f *execFlags, arg string) error {
	t, err := e.localPick(arg, "")
	if err != nil {
		return err
	}
	return e.shell(cmd, f, t.dev.Name)
}

func (e *Env) localGroup() *cobra.Command {
	var tf localTrustFlags
	trust := &cobra.Command{
		Use:   "trust [<address>...] [--trust-new] [--name N]",
		Short: "find the devices of a build and trust them (first contact)",
		Long: lines("Finds the devices of the build in the current folder (admiral.yaml devices:, else mDNS for up to 3 s),",
			"shows each one's fingerprint and asks whether it matches the device console's Details screen, then",
			"saves it. Give addresses to skip the search. --trust-new accepts new devices without asking (scripts);",
			"a device already saved with another key is an error."),
		Example:     lines("  admrl local trust", "  admrl local trust 192.168.1.40 --name lab-1", "  admrl local trust --trust-new"),
		Args:        posArgs(0, -1),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(cmd *cobra.Command, a []string) error { return e.localTrust(cmd, &tf, a) },
	}
	trust.Flags().StringVar(&tf.root, "root", "", "build root `id` (default: the folder's admiral.yaml, else the only build here)")
	trust.Flags().StringVar(&tf.name, "name", "", "name for the device (default: the folder name)")
	trust.Flags().BoolVar(&tf.trustNew, "trust-new", false, "trust new devices without asking")

	var dRoot string
	discover := &cobra.Command{
		Use:         "discover",
		Short:       "list the devices of a build that answer on the network",
		Example:     "  admrl local discover",
		Args:        posArgs(0, 0),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(cmd *cobra.Command, _ []string) error { return e.localDiscover(cmd, dRoot) },
	}
	discover.Flags().StringVar(&dRoot, "root", "", "build root `id` (default: the folder's)")

	ls := &cobra.Command{
		Use: "ls", Short: "list the trusted local devices", Example: "  admrl local ls", Args: posArgs(0, 0),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(*cobra.Command, []string) error { return e.localLs() },
	}
	forget := &cobra.Command{
		Use: "forget <device>", Short: "remove a trusted device (after reinstalling it)", Example: "  admrl local forget lab-1",
		Args: posArgs(1, 1, "device"), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(_ *cobra.Command, a []string) error { return e.localForget(a[0]) },
	}
	id := &cobra.Command{
		Use: "id", Short: "print this machine's local key", Example: "  admrl local id", Args: posArgs(0, 0),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(*cobra.Command, []string) error { return e.localID() },
	}
	var gf localGrantFlags
	grant := &cobra.Command{
		Use:   "grant <key> [--ttl 720h] [--device <uuid>...] [-o FILE]",
		Short: "give another machine access to this build",
		Long: lines("Signs a credential with the build key for the machine whose 'admrl local id' line you give, and prints a",
			"grant file to send to it (it runs 'admrl local import'). Default 30 days, at most 1 year; --device limits it",
			"to named devices. Only the machine that holds the build key can grant."),
		Example: lines("  admrl local grant \"$(ssh laptop admrl local id)\" -o laptop.grant", "  admrl local grant <key> --ttl 168h"),
		Args:    posArgs(1, 1, "key"), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(_ *cobra.Command, a []string) error { return e.localGrant(&gf, a[0]) },
	}
	grant.Flags().StringVar(&gf.root, "root", "", "build root `id` (default: the folder's)")
	grant.Flags().DurationVar(&gf.ttl, "ttl", 0, "lifetime (default 720h, at most 8760h)")
	grant.Flags().Var(&gf.devices, "device", "limit to this device `uuid` (repeatable)")
	grant.Flags().StringVarP(&gf.out, "output", "o", "", "write the grant to `file` (mode 0600) instead of stdout")
	imp := &cobra.Command{
		Use: "import <file|->", Short: "store a grant made for this machine", Example: "  admrl local import laptop.grant",
		Args: posArgs(1, 1, "file"), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(_ *cobra.Command, a []string) error { return e.localImport(a[0]) },
	}
	var rRoot string
	revoke := &cobra.Command{
		Use:   "revoke-all",
		Short: "end every credential minted so far (grants to other machines)",
		Long: lines("Pushes a signed revoke-all floor to every trusted device of the build: credentials minted before now stop",
			"working, this machine's own access does not. Devices that are off keep honouring old grants until they expire:",
			"run it again when they are back."),
		Example: "  admrl local revoke-all", Args: posArgs(0, 0), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, _ []string) error { return e.localRevokeAll(cmd, rRoot) },
	}
	revoke.Flags().StringVar(&rRoot, "root", "", "build root `id` (default: the folder's)")

	var out string
	status := &cobra.Command{
		Use: "status [<device>] [-o yaml|json]", Short: "show what the device reports",
		Long:    "Asks the device for its state over the local network. 'get device <name>' prints its rendered document.",
		Example: lines("  admrl local status", "  admrl local status lab-1 -o json"),
		Args:    posArgs(0, 1), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, a []string) error { return e.localStatus(cmd, argOr(a), out) },
	}
	status.Flags().StringVarP(&out, "output", "o", "", "output: yaml|json")
	enum(status, "output", "yaml", "json")

	var af localApplyFlags
	apply := &cobra.Command{
		Use:   "apply [<device>] [-f admiral.yaml] [--compose FILE] [--dry-run] [--yes]",
		Short: "change what the device runs to this folder's compose file",
		Long: lines("Translates the folder's compose file as 'admrl build' does, shows the device's diff and, after you confirm,",
			"replaces what it runs. The device keeps the change across restarts and a claim with keep adopts it. Images are",
			"pulled by the device, so it needs a registry it can reach (or already holds the images)."),
		Example: lines("  admrl local apply", "  admrl local apply lab-1 --dry-run", "  admrl local apply --yes"),
		Args:    posArgs(0, 1), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, a []string) error { return e.localApply(cmd, &af, argOr(a)) },
	}
	apply.Flags().StringVarP(&af.file, "filename", "f", "", "admiral.yaml `file` (default ./admiral.yaml)")
	apply.Flags().StringVar(&af.compose, "compose", "", "compose `file` (default: as 'admrl build' finds it)")
	apply.Flags().BoolVar(&af.dry, "dry-run", false, "show the diff, change nothing")
	apply.Flags().BoolVar(&af.yes, "yes", false, "apply without asking")

	var lf localLogsFlags
	logs := &cobra.Command{
		Use:     "logs [<device>] [-f] [--service S] [--tail N]",
		Short:   "print the workload's logs",
		Example: lines("  admrl local logs", "  admrl local logs lab-1 -f --service web"),
		Args:    posArgs(0, 1), Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, a []string) error { return e.localLogs(cmd, &lf, argOr(a)) },
	}
	logs.Flags().BoolVarP(&lf.follow, "follow", "f", false, "keep streaming new lines")
	logs.Flags().StringVar(&lf.service, "service", "", "one service of a multi-service workload")
	logs.Flags().IntVar(&lf.tail, "tail", 0, "only the last `N` lines (default: what the device keeps)")

	var sf execFlags
	shell := &cobra.Command{
		Use:         "shell [<device>] [--service S]",
		Short:       "open a shell in the device's workload container",
		Long:        "Same as 'admrl shell <name>' for a trusted local device; the device may be left out when only one is trusted.",
		Example:     lines("  admrl local shell", "  admrl local shell lab-1 --service web"),
		Annotations: map[string]string{annNoStore: "1", annPassthrough: "1"},
		Args:        posArgs(0, 1),
		RunE:        func(cmd *cobra.Command, a []string) error { return e.localShell(cmd, &sf, argOr(a)) },
	}
	shell.Flags().StringVar(&sf.service, "service", "", "service of a multi-service workload to enter")

	return group("local", "work on a build's devices over the local network, no account", localLong,
		lines("  admrl local trust", "  admrl local status", "  admrl local apply", "  admrl local logs -f", "  admrl shell <name>"),
		trust, discover, ls, forget, status, apply, logs, shell, id, grant, imp, revoke)
}

func argOr(a []string) string {
	if len(a) > 0 {
		return a[0]
	}
	return ""
}
