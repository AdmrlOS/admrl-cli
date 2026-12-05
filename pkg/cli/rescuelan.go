package cli

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan"
	"github.com/qdynamicsco/admrl-cli/pkg/sshproxy"
	"github.com/spf13/pflag"
)

// lanExitGrace is how long a command that just finished waits for an
// automatic rescue LAN issue still running in the background. The command's
// own result and exit code are already decided.
var lanExitGrace = 2 * time.Second

// LANFlags are --lan and --lan-addr.
type LANFlags struct {
	Mode string // auto, never or only
	Addr string // host[:port]
}

// lanNote is the help paragraph of commands with --lan.
const lanNote = `Offline: after an online session the CLI stores a rescue LAN credential for that device
on this machine (in the background, at most hourly). When the API cannot be reached (no
answer within 5 s, or a network error) and a stored credential covers the device, the
session runs over the local network instead; the device must be a UUID, <uuid>.admrl or a
name used online before. --lan never turns this off, --lan only skips the API.`

// Bind registers the flags.
func (f *LANFlags) Bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.Mode, "lan", "auto", "local network fallback: auto (when the API is unreachable), never, or only (no API call)")
	fs.StringVar(&f.Addr, "lan-addr", "", "device `host[:port]` on the local network (tried after discovery)")
}

// RescueOpen opens one rescue session for a command. Programs that embed
// the tree use it for their own rescue applications (Env.OpenRescue).
type RescueOpen struct {
	// API, Org and NoLogin are --api, --org and --no-login.
	API, Org string
	NoLogin  bool
	// Device is the argument: a UUID, <uuid>.admrl or a device name.
	Device string
	// Application is the rescue application; Service the service ("" none).
	Application, Service string
	LAN                  LANFlags
	// Issue requests the online session credential with c.
	Issue func(c *api.Client) sshproxy.SessionFunc
	// Options are the session options; DeviceID and Application are set
	// here, RenewCert and End when unset.
	Options sshproxy.Options
	// IssueTTL is the lifetime asked for automatic rescue LAN credentials
	// (0 = the API's default).
	IssueTTL time.Duration
	// Verbose logs the LAN decision and automatic issues to Options.Log.
	Verbose bool
	// NoWait ends the open at once (exit 8) when the organisation's
	// approval holds the session, instead of waiting for it.
	NoWait bool
}

// Rescue is an opened rescue session.
type Rescue struct {
	Session *sshproxy.Session
	// DeviceID is the resolved device.
	DeviceID string
	// Client is the API client of an online session (nil over the LAN).
	Client  *api.Client
	pending *rescuelan.Pending
}

// Close closes the session and waits briefly for an automatic rescue LAN
// issue that is still running.
func (r *Rescue) Close() {
	if r == nil {
		return
	}
	if r.Session != nil {
		r.Session.Close()
	}
	r.pending.Wait(lanExitGrace)
}

// OpenRescue opens a rescue session online or, per --lan, over the local
// network, and stores a rescue LAN credential after an online open whose
// response says rescue_lan_available. A device saved for local mode is used
// only for applications local mode serves. A 409 client_upgrade_required is
// the same one-line error the built-in commands print.
func (e *Env) OpenRescue(ctx context.Context, r RescueOpen) (*Rescue, error) {
	if err := e.needStore(); err != nil {
		return nil, err
	}
	return e.openRescue(ctx, r)
}

// lanStore is the rescue LAN store of the API base.
func (e *Env) lanStore(base string) (*rescuelan.Store, error) {
	dir, err := rescuelan.DefaultDir(e.cfg.ConfigDir)
	if err != nil {
		return nil, err
	}
	return &rescuelan.Store{Dir: dir, API: strings.TrimRight(base, "/")}, nil
}

// lanBase is the API the store is keyed by: as the session would use.
func (e *Env) lanBase(apiFlag string) string {
	saved, _ := e.store.Load()
	return e.apiURL(apiFlag, saved)
}

func deviceArgID(arg string) string {
	d := strings.TrimSuffix(arg, ".admrl")
	if rescuelan.IsUUID(d) {
		return strings.ToLower(d)
	}
	return ""
}

func (e *Env) openRescue(ctx context.Context, r RescueOpen) (*Rescue, error) {
	// A device saved by 'admrl local trust' goes over the local network
	// (a file read; no other target touches the LAN). Applications with no
	// local target (an embedding program's own) always use the cloud.
	if _, ok := localTargets[r.Application]; ok {
		if t := e.localFor(r.Device); t != nil {
			rs, err := e.openLocal(ctx, t, r)
			if !errors.Is(err, errLocalClaimed) {
				return rs, err
			}
			fmt.Fprintf(e.stderr, "%s: %s; using the cloud\n", e.name(), claimedMsg(t.dev.Name))
		}
	}
	rs, err := e.openCloud(ctx, r)
	return rs, upgradeLine(err)
}

// upgradeLine turns the API's 409 client_upgrade_required into the one line
// every session route prints.
func upgradeLine(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Code == codeClientUpgrade {
		return errClientUpgrade
	}
	return err
}

func (e *Env) openCloud(ctx context.Context, r RescueOpen) (*Rescue, error) {
	mode, err := rescuelan.ParseMode(r.LAN.Mode)
	if err != nil {
		return nil, usageErr("%v", err)
	}
	if r.Options.Mode == sshproxy.RelayOnly && mode == rescuelan.Only {
		return nil, usageErr("--relay and --lan only are mutually exclusive")
	}
	if r.LAN.Addr != "" && mode == rescuelan.Never {
		return nil, usageErr("--lan-addr needs --lan auto or only")
	}
	logger := r.Options.Log
	if logger == nil {
		logger = log.New(e.stderr, e.name()+": ", 0)
		r.Options.Log = logger
	}
	debugf := func(format string, args ...any) {
		if r.Verbose {
			logger.Printf(format, args...)
		}
	}
	// Only workload applications are scoped by service (rescue LAN
	// credential rules); others ignore --service on the LAN.
	lanService := r.Service
	if !strings.HasPrefix(r.Application, "workload-") {
		lanService = ""
	}
	base := e.lanBase(r.API)
	store, serr := e.lanStore(base)
	org := e.orgID(r.Org)
	want := rescuelan.Want{Org: org, AnyOrg: r.Org == "", Device: deviceArgID(r.Device), App: r.Application, Service: lanService}
	if want.Device == "" && store != nil {
		name := strings.TrimSuffix(r.Device, ".admrl")
		want.Device, _ = store.LookupName(org, r.Org == "", name)
	}
	lan := func(cloudErr error) (*Rescue, error) {
		if serr != nil {
			return nil, serr
		}
		return e.openLAN(ctx, store, want, r, cloudErr, base)
	}
	if mode == rescuelan.Only {
		return lan(nil)
	}
	// Only a stored credential that covers the device makes the API's
	// silence a reason to go to the LAN; without one nothing changes.
	var cand *rescuelan.Candidate
	if mode == rescuelan.Auto && r.Options.Mode != sshproxy.RelayOnly && store != nil && want.Device != "" {
		if ch, err := ewtrust.LoadTrust(); err == nil {
			cand = store.Find(want, ch, time.Now())
		}
	}

	// With a covering credential, a probe of the API with the first-response
	// budget runs beside the open; if the API does not answer in time the
	// open is abandoned for the LAN. (The open itself may legitimately wait
	// longer: the backend answers it only once the device has.)
	octx := ctx
	var probeErr chan error
	if cand != nil {
		var cancel context.CancelFunc
		octx, cancel = context.WithCancel(ctx)
		defer cancel()
		probeErr = make(chan error, 1)
		go func() {
			err := rescuelan.Probe(ctx, nil, base)
			if rescuelan.Unreachable(err) {
				cancel()
			}
			probeErr <- err
		}()
	}
	probeUnreachable := func() error {
		if probeErr == nil {
			return nil
		}
		var err error
		if octx.Err() != nil && ctx.Err() == nil {
			err = <-probeErr // the probe cancelled the open: its verdict is coming
		} else {
			select {
			case err = <-probeErr:
			default:
				return nil
			}
		}
		probeErr <- err
		if rescuelan.Unreachable(err) {
			return err
		}
		return nil
	}

	var apiErr error // the error of an API call, as opposed to the mesh or the device
	var es *api.SSHSession
	attempt := func() (*sshproxy.Session, *api.Client, string, error) {
		ctx := octx
		apiErr = nil
		c, err := e.execAPIClient(ctx, &docFlags{api: r.API, org: r.Org, noLogin: r.NoLogin}, r.Device)
		if err != nil {
			return nil, nil, "", err
		}
		id, err := resolve(ctx, c, "devices", strings.TrimSuffix(r.Device, ".admrl"))
		if err != nil {
			apiErr = err
			return nil, nil, "", err
		}
		issue := e.heldSessionIssue(c, r.Issue(c), r.NoWait)
		o := r.Options
		o.DeviceID, o.Application = id, r.Application
		if o.RenewCert == nil && o.Renew == nil {
			src := e.ewSource(c)
			o.RenewCert, o.End = src.RenewCert, src.End
		}
		s, err := sshproxy.OpenWith(ctx, func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
			out, err := issue(ctx, device, k)
			if err != nil {
				apiErr = err
			}
			es = out
			return out, err
		}, o)
		if api.IsStatus(err, 401) {
			err = &reloginError{err: err, token: c.Token, base: c.BaseURL}
		}
		return s, c, id, err
	}
	s, c, id, err := attempt()
	var rl *reloginError
	if errors.As(err, &rl) && e.autoLoginOK() {
		if lerr := e.ensureLogin(ctx, rl.base, rl.token, "your login is no longer valid (expired or signed out elsewhere)"); lerr != nil {
			return nil, lerr
		}
		s, c, id, err = attempt()
	}
	if err != nil {
		if errors.As(err, &rl) {
			err = rl.err
		}
		if cand != nil && ctx.Err() == nil {
			if perr := probeUnreachable(); perr != nil {
				debugf("cannot reach %s (%v); trying the local network", hostOfURL(base), perr)
				return lan(perr)
			}
			if apiErr != nil && rescuelan.Unreachable(apiErr) {
				debugf("cannot reach %s (%v); trying the local network", hostOfURL(base), apiErr)
				return lan(apiErr)
			}
			if apiErr != nil && rescuelan.DeviceUnreachable(apiErr) {
				debugf("%s cannot reach the device; trying the local network", hostOfURL(base))
				return lan(apiErr)
			}
		}
		return nil, err
	}
	out := &Rescue{Session: s, DeviceID: id, Client: c}
	if store != nil && mode != rescuelan.Never {
		sessOrg := s.Credential().OrgID()
		if want.Device == "" {
			_ = store.RememberName(sessOrg, strings.TrimSuffix(r.Device, ".admrl"), id)
		}
		if es != nil && es.RescueLANAvailable {
			if ch, err := ewtrust.LoadTrust(); err == nil {
				dw := rescuelan.Want{Org: sessOrg, Device: id, App: r.Application, Service: lanService}
				out.pending = store.Start(rescuelan.AutoIssue{Client: c, Org: sessOrg, Device: id, App: r.Application, Service: lanService,
					TTL: r.IssueTTL, Chain: ch, Debugf: debugf, Enforced: func() { e.lanEnforcedAuto(store, dw, ch) }})
			}
		}
	}
	return out, nil
}

func hostOfURL(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return base
}

// openLAN dials the device with a stored credential. cloudErr is the API
// failure that led here (nil for --lan only).
func (e *Env) openLAN(ctx context.Context, store *rescuelan.Store, want rescuelan.Want, r RescueOpen, cloudErr error, base string) (*Rescue, error) {
	why := func(msg string) error {
		if cloudErr != nil {
			return fmt.Errorf("cannot reach %s, and over the local network: %s", hostOfURL(base), msg)
		}
		return errors.New(msg)
	}
	if want.Device == "" {
		return nil, why(fmt.Sprintf("%q is not a device UUID or a device name used online before; use the device UUID (or <uuid>.admrl)", strings.TrimSuffix(r.Device, ".admrl")))
	}
	ch, err := ewtrust.LoadTrust()
	if err != nil {
		return nil, err
	}
	std, err := ewtrust.StandardChain()
	if err != nil {
		return nil, err
	}
	cand := store.Find(want, ch, time.Now())
	if cand == nil {
		return nil, why(fmt.Sprintf("no stored rescue LAN credential covers %s for %s on this machine (one is stored after an online session)", want.Device, r.Application))
	}
	dial := func(ctx context.Context) (*rescue.Session, error) {
		c := store.Find(want, ch, time.Now()) // re-read: the address may have been updated
		if c == nil {
			c = cand
		}
		s, err := store.Dial(ctx, c, want, rescuelan.DialOptions{Addr: r.LAN.Addr, DeviceTrust: std})
		if err != nil {
			return nil, why(rescuelan.DialError(err))
		}
		return s, nil
	}
	first, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	if r.Verbose && r.Options.Log != nil {
		r.Options.Log.Printf("connected to %s over the local network (rescue LAN credential %s)", want.Device, cand.Entry.ID)
	}
	return &Rescue{Session: sshproxy.OpenLAN(first, dial, want.Device, cand.Cred.Org, r.Options), DeviceID: want.Device}, nil
}
