package cli

// admrl approve, the checks: what a pending item's bytes are, computed here
// from the bytes alone. Nothing the API says about an item (class, subject
// class, kind, content hash, leaf, summary) is used until the bytes say the
// same; a difference is a mismatch and the item is never signed.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/consolecontrol"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	"github.com/qdynamicsco/admrl-core/api/diagnostics"
	"github.com/qdynamicsco/admrl-core/api/image"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/memtest"
	"github.com/qdynamicsco/admrl-core/api/network"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/qdynamicsco/admrl-core/api/updates"
)

// pendingView is one pending item as the API serves it. Only Bytes is
// decoded; every other field is the API's claim.
type pendingView struct {
	ID               string    `json:"id"`
	ControlID        string    `json:"control_id"`
	DeviceID         string    `json:"device_id"`
	FleetID          string    `json:"fleet_id"`
	Class            string    `json:"class"`
	SubjectClass     string    `json:"subject_class"`
	ContentHash      string    `json:"content_hash"`
	Leaf             string    `json:"leaf"`
	Kind             string    `json:"kind"`
	Subject          string    `json:"subject"`
	UntrustedSummary string    `json:"untrusted_summary"`
	Mode             string    `json:"mode"`
	State            string    `json:"state"`
	Withheld         string    `json:"withheld,omitempty"`
	SupersededBy     string    `json:"superseded_by,omitempty"`
	ApprovalID       string    `json:"approval_id,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Error            string    `json:"error,omitempty"`
	Reply            []byte    `json:"reply,omitempty"`
	Bytes            []byte    `json:"bytes,omitempty"`
	// Release is the signed release of a release item (its manifest must be
	// Bytes); only its signatures and log proof are used, and they verify
	// against keys compiled into this admrl.
	Release *updates.SignedRelease `json:"release,omitempty"`
}

const (
	kindBody   = "body"
	kindBundle = "bundle"
)

// checkedItem is a pending item after the checks. Content, Leaf, Lines and
// the policy inputs are computed here from the bytes.
type checkedItem struct {
	v       *pendingView
	content [32]byte
	leaf    [32]byte
	// fleet is the fleet a delegation's scope is checked against: the
	// API's fleet id, which for a bundle must equal the bundle's own.
	fleet string
	op    string // a command's operation, lower case
	lines []string
	// full is the strictly decoded admrl-core value (approve show --full).
	full any
	// Policy inputs.
	images, hostAccess, access []string
	modules                    []*container.WasmModule
	nfs                        []string // NFS exports mounted, "server:path"
	release                    *releaseInfo
	trust                      *trustInfo
	session                    *sessionInfo
	// seen is when this machine first saw a release (approve watch);
	// zero when not known.
	seen time.Time
	// problems are mismatches between the bytes and the API's claims; refusal
	// is why the item cannot be approved here. Either means never sign.
	problems []string
	refusal  string
}

func (ci *checkedItem) ok() bool { return len(ci.problems) == 0 && ci.refusal == "" }

// decoded is what a decoder found in the bytes.
type decoded struct {
	class string // "" for a read: nothing acting
	op    string
	lines []string
	// device and fleet ids named inside the content (bundle identity).
	device, fleet              string
	images, hostAccess, access []string
	modules                    []*container.WasmModule
	nfs                        []string
	full                       any
}

// approveDec decodes item bytes strictly: no duplicate or unknown keys, no
// indefinite lengths, no trailing bytes. A field this CLI does not know is
// content it cannot show, so the item is refused rather than signed blind.
var approveDec = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField, MaxNestedLevels: 32,
		MaxArrayElements: 1 << 16, MaxMapPairs: 1 << 16, UTF8: cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

func strictCBOR(b []byte, v any) error {
	if err := approveDec.Unmarshal(b, v); err != nil {
		return fmt.Errorf("does not decode as %T: %v", v, err)
	}
	return nil
}

func strictJSONAs(b []byte, v any) error {
	if err := decodeStrictJSON(b, v); err != nil {
		return fmt.Errorf("does not decode as %T: %v", v, err)
	}
	return nil
}

// bodyDecoders decode each subject class of a body item with the admrl-core
// type the device decodes it with, and class it as the device does
// (admiral-init's Observe call sites, mirrored by the backend's class
// table).
var bodyDecoders = map[string]func([]byte) (*decoded, error){
	"desired":          decodeDesiredPush,
	"identity":         decodeIdentity,
	"device.control":   decodeDeviceControl,
	"container":        decodeContainer,
	"volume":           decodeVolume,
	"cache_manifest":   decodeCacheManifest,
	"image":            decodeImage,
	"network":          decodeNetwork,
	"ssh.keys":         decodeSSHKeys,
	"usb.policy":       decodeUSBPolicy,
	"exit":             decodeExit,
	"memtest":          decodeMemtest,
	"console.control":  decodeConsole,
	"diagnostics.mode": decodeDiagnostics,
	"devunlock":        decodeDevUnlock,
	"board.try":        decodeBoardTry,
}

// replySubjects are the backend.<id>.<suffix> requests whose replies carry
// acting content, with the subject class of that content.
var replySubjects = map[string]string{"desired.pull": "desired", "config.pull": "container", "network": "network", "identity": "identity"}

// checkItem is checkItemAt for an unknown API: a release item is refused.
func checkItem(v *pendingView, ctl string) *checkedItem { return checkItemAt(v, ctl, "") }

// checkItemAt runs every check on v (fetched with its bytes) for control
// id ctl, served by the API apiBase (it picks the release keys). It never
// returns nil.
func checkItemAt(v *pendingView, ctl, apiBase string) *checkedItem {
	ci := &checkedItem{v: v, fleet: v.FleetID}
	bad := func(f string, a ...any) { ci.problems = append(ci.problems, fmt.Sprintf(f, a...)) }
	if v.ControlID != "" && v.ControlID != ctl {
		bad("the API served an item of key set %q for %q", v.ControlID, ctl)
	}
	if v.Withheld != "" {
		ci.refusal = "withheld: the API keeps no bytes for it (" + v.Withheld + "), so there is nothing to check and sign here. " +
			"It is approved only when the source sends the same message again after a matching approval exists; that path is not in this version"
		return ci
	}
	if len(v.Bytes) == 0 {
		ci.refusal = "the API served no bytes for it"
		return ci
	}
	switch v.Class {
	case core.ClassConfig, core.ClassCommand, core.ClassRelease:
	case core.ClassTrust:
		checkTrust(ci)
		return ci
	case core.ClassSession:
		checkSession(ci, ctl)
		return ci
	default:
		ci.refusal = fmt.Sprintf("class %q: only config, command, release, trust and session items are approved with this version", v.Class)
		return ci
	}
	if v.Class == core.ClassRelease {
		if dev, ok := releaseSubject(v.Subject); !ok || dev != v.DeviceID {
			bad("the API names subject %q, which is not the update subject of device %s", v.Subject, v.DeviceID)
		}
		if v.Kind != kindBody {
			bad("the API says kind %q; a release statement is a message body", v.Kind)
		}
		ci.content = sha256.Sum256(v.Bytes)
		ci.leafCheck()
		if ci.ok() {
			checkRelease(ci, apiBase)
		}
		return ci
	}
	// The subject the API says it parked the message on must name the same
	// device and subject class.
	if sc, dev, ok := subjectClassOf(v.Subject); !ok {
		bad("the API names subject %q, which carries no acting message", v.Subject)
	} else if sc != v.SubjectClass || dev != v.DeviceID {
		bad("the API names subject %q, which is not subject class %q of device %s", v.Subject, v.SubjectClass, v.DeviceID)
	}

	var d *decoded
	var err error
	switch {
	case v.SubjectClass == "desired" && v.Kind == kindBundle:
		d, ci.content, err = decodeBundleView(v.Bytes)
	default:
		dec := bodyDecoders[v.SubjectClass]
		if dec == nil {
			ci.refusal = fmt.Sprintf("subject class %q is not one this version can decode", v.SubjectClass)
			return ci
		}
		if v.Kind != kindBody {
			bad("the API says kind %q; subject class %s is a message body", v.Kind, v.SubjectClass)
		}
		ci.content = sha256.Sum256(v.Bytes)
		d, err = dec(v.Bytes)
	}
	if err != nil {
		bad("the bytes are not a %s message: %v", v.SubjectClass, err)
		return ci
	}
	ci.op, ci.lines, ci.images, ci.hostAccess, ci.access = d.op, d.lines, d.images, d.hostAccess, d.access
	ci.modules, ci.nfs, ci.full = d.modules, d.nfs, d.full
	switch {
	case d.class == "":
		bad("the API says class %s, but the bytes are a read: nothing in them acts on the device", v.Class)
	case d.class != v.Class:
		bad("the API says class %s, but the bytes are a %s message", v.Class, d.class)
	}
	if d.device != "" && !strings.EqualFold(d.device, v.DeviceID) {
		bad("the bundle names device %s, the API says %s", d.device, v.DeviceID)
	}
	if d.fleet != "" && !strings.EqualFold(d.fleet, v.FleetID) {
		bad("the bundle moves the device to fleet %s, the API says fleet %s", d.fleet, v.FleetID)
	}
	ci.leafCheck()
	return ci
}

// leafCheck compares ci.content and the leaf computed from it with the
// API's content_hash and leaf.
func (ci *checkedItem) leafCheck() {
	v := ci.v
	bad := func(f string, a ...any) { ci.problems = append(ci.problems, fmt.Sprintf(f, a...)) }
	if got := hex.EncodeToString(ci.content[:]); !strings.EqualFold(got, v.ContentHash) {
		bad("the API says content_hash %s, the bytes hash to %s", v.ContentHash, got)
	}
	leaf, err := core.Leaf(v.Class, v.DeviceID, v.SubjectClass, ci.content)
	if err != nil {
		bad("no leaf for class %q, device %q, subject class %q", v.Class, v.DeviceID, v.SubjectClass)
		return
	}
	ci.leaf = leaf
	if got := hex.EncodeToString(leaf[:]); !strings.EqualFold(got, v.Leaf) {
		bad("the API says leaf %s, the computed leaf is %s", v.Leaf, got)
	}
}

// subjectClassOf returns the subject class and device of an acting
// subject: cmd.<device>.<subject class> or a reply request
// backend.<device>.<suffix>.
func subjectClassOf(subject string) (sc, dev string, ok bool) {
	if rest, isCmd := strings.CutPrefix(subject, "cmd."); isCmd {
		dev, sc, ok = strings.Cut(rest, ".")
		_, known := bodyDecoders[sc]
		return sc, dev, ok && known
	}
	if rest, isReply := strings.CutPrefix(subject, "backend."); isReply {
		dev, suffix, found := strings.Cut(rest, ".")
		sc, known := replySubjects[suffix]
		return sc, dev, found && known
	}
	return "", "", false
}

// ---- desired ----

// decodeBundleView checks that b is a canonical desired.ApprovalView (the
// view of itself is itself), computes the config content over it and
// outlines it.
func decodeBundleView(b []byte) (*decoded, [32]byte, error) {
	var content [32]byte
	again, err := desired.ApprovalView(b)
	if err != nil {
		return nil, content, err
	}
	if !bytes.Equal(again, b) {
		return nil, content, errors.New("not a canonical approval view (dropped paths present or not core deterministic CBOR)")
	}
	h := sha256.New()
	h.Write([]byte(desired.ApprovalDomain))
	h.Write(b)
	h.Sum(content[:0])
	var bd desired.Bundle
	if err := strictCBOR(b, &bd); err != nil {
		return nil, content, err
	}
	d := &decoded{class: core.ClassConfig, full: &bd}
	if bd.Identity != nil && bd.Identity.Control != nil {
		return nil, content, errors.New("the bundle carries a control action, which devices refuse in a config approval")
	}
	describeBundle(d, &bd)
	return d, content, nil
}

func describeBundle(d *decoded, b *desired.Bundle) {
	add := func(f string, a ...any) { d.lines = append(d.lines, fmt.Sprintf(f, a...)) }
	var present []string
	for _, s := range []struct {
		name string
		on   bool
	}{{"workload", b.Workload != nil}, {"services", b.Services != nil}, {"network", b.Network != nil}, {"identity", b.Identity != nil},
		{"system", b.System != nil}, {"secret references", len(b.SecretRefs) > 0}} {
		if s.on {
			present = append(present, s.name)
		}
	}
	add("desired bundle (generation, revision, render time and secret content are not part of what is approved)")
	add("sections: %s", orNone(strings.Join(present, ", ")))
	if b.BundleFirst {
		add("bundle first: the device takes these sections only from bundles")
	}
	if b.Workload != nil {
		describeConfiguration(d, "workload", b.Workload)
	}
	if b.Services != nil {
		describeServiceSet(d, b.Services)
	}
	if b.Network != nil {
		describeNetworkConfig(d, b.Network)
	}
	if b.Identity != nil {
		describeIdentity(d, b.Identity)
	}
	if s := b.System; s != nil {
		describeSystem(d, s)
	}
	for _, r := range b.SecretRefs {
		if host, ok := registryPathHost(r.Path); ok && r.Sealed != "" {
			add("registry credential %s (sealed %.16s)", host, r.Sealed)
			continue
		}
		if r.Sealed != "" {
			add("secret file %s (sealed %.16s: the sealed file is approved, its content is not shown)", r.Path, r.Sealed)
			continue
		}
		add("secret file %s (sha256 %.16s, content not shown and not in this approval)", r.Path, r.SHA256)
	}
}

func describeSystem(d *decoded, s *desired.SystemSpec) {
	add := func(f string, a ...any) { d.lines = append(d.lines, fmt.Sprintf(f, a...)) }
	if s.PowerMode != "" {
		add("system power mode %s", s.PowerMode)
	}
	if u := s.Updates; u != nil {
		var pins []string
		for _, k := range sortedKeys(u.Pins) {
			pins = append(pins, k+"="+u.Pins[k])
		}
		add("system updates: channel %s, pins %s, paused %t", orNone(u.Channel), orNone(strings.Join(pins, ", ")), u.Paused)
	}
	if s.DiagnosticsMode != nil {
		add("system diagnostics mode %t", *s.DiagnosticsMode)
	}
	if s.Bluetooth != "" {
		add("system bluetooth %s", s.Bluetooth)
	}
	if s.Header != "" {
		add("system pin header %s", s.Header)
	}
	if s.Hostname != "" {
		add("system hostname %s", s.Hostname)
	}
	if s.Policy != nil {
		add("system device policy set (boot health, offline limits, heartbeat, telemetry, maintenance)")
		for _, l := range policyLeaves(s.Policy) {
			add("  policy %s", l)
		}
	}
	if s.SSH != nil {
		describeSSH(d, "system ssh", s.SSH)
	}
	if s.USB != nil {
		add("system usb: mode %s, %d allow rules", s.USB.Mode, len(s.USB.Allow))
	}
	if s.Board != nil {
		add("system board %s revision %d", s.Board.BoardID, s.Board.Revision)
	}
}

// policyLeaves lists every value a device policy sets as "path=value", in
// path order, so a signer sees what the policy changes and two bundles compare
// line by line.
func policyLeaves(p *desired.DevicePolicy) []string {
	raw, err := json.Marshal(p)
	var tree any
	if err == nil {
		err = json.Unmarshal(raw, &tree)
	}
	if err != nil {
		return []string{"not shown: " + err.Error()}
	}
	var out []string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		m, ok := v.(map[string]any)
		if !ok {
			leaf, _ := json.Marshal(v)
			out = append(out, path+"="+string(leaf))
			return
		}
		for _, k := range sortedKeys(m) {
			sub := k
			if path != "" {
				sub = path + "." + k
			}
			walk(sub, m[k])
		}
	}
	walk("", tree)
	return out
}

func describeSSH(d *decoded, label string, s *desired.SSHAccess) {
	d.lines = append(d.lines, fmt.Sprintf("%s: %d user keys, support access %t, %d support keys", label, len(s.Keys), s.Support, len(s.SupportKeys)))
	for _, k := range s.Keys {
		d.lines = append(d.lines, "  key "+keyLineShort(k))
	}
	if len(s.Keys) > 0 || s.Support || len(s.SupportKeys) > 0 {
		d.access = append(d.access, label)
	}
}

// keyLineShort is an authorized_keys line without most of its key body.
func keyLineShort(k string) string {
	f := strings.Fields(k)
	if len(f) >= 2 && len(f[1]) > 24 {
		f[1] = f[1][:12] + "..." + f[1][len(f[1])-8:]
	}
	return strings.Join(f, " ")
}

func describeConfiguration(d *decoded, label string, c *container.Configuration) {
	add := func(f string, a ...any) { d.lines = append(d.lines, fmt.Sprintf(f, a...)) }
	add("%s: configuration %s version %d, image %s, state %s", label, orNone(c.ConfigurationName), c.Version, orNone(c.Image), orDefault(c.DesiredState, "RUNNING"))
	if c.Image != "" {
		d.images = append(d.images, c.Image)
	}
	if len(c.Command) > 0 {
		add("  command %q", c.Command)
	}
	if len(c.Ports) > 0 {
		add("  ports %s", portsText(c.Ports))
	}
	for _, m := range c.Mounts {
		add("  mount %s %s -> %s %s", orDefault(m.Type, "bind"), m.Source, m.Destination, strings.Join(m.Options, ","))
	}
	for _, m := range c.NFSMounts {
		add("  mount nfs %s:%s -> %s %s", m.Server, m.Path, m.Destination, strings.Join(m.Options, ","))
		d.nfs = append(d.nfs, m.Server+":"+m.Path)
	}
	if len(c.Environment) > 0 {
		add("  environment %s", envText(c.Environment, ", "))
	}
	if c.Auth != nil {
		add("  registry credentials present (not shown)")
	}
	if len(c.SecretFiles) > 0 {
		add("  %d secret files present (content not shown)", len(c.SecretFiles))
	}
	if c.Signature != nil {
		add("  image signature policy set")
	}
	if c.Module != nil {
		add("  WebAssembly module %s (sha256 %.16s)", c.Module.URL, c.Module.SHA256)
		d.modules = append(d.modules, c.Module)
	}
	if c.EdgeWire != nil && len(c.EdgeWire.Services) > 0 {
		describeEdgeWire(d, label, c.EdgeWire)
	}
	addHostAccess(d, c.HostAccess())
}

func describeEdgeWire(d *decoded, label string, e *container.EdgeWireConfiguration) {
	var s []string
	for _, x := range e.Services {
		s = append(s, fmt.Sprintf("%s %s/%d%s", x.Name, x.Protocol, x.Port, map[bool]string{true: " (LAN)"}[x.LAN]))
	}
	d.lines = append(d.lines, "  EdgeWire services "+strings.Join(s, ", "))
	d.access = append(d.access, label+" EdgeWire services")
}

func addHostAccess(d *decoded, uses []container.HostAccessUse) {
	for _, u := range uses {
		d.hostAccess = append(d.hostAccess, u.String())
		d.lines = append(d.lines, "  HOST ACCESS "+u.String())
	}
}

func describeServiceSet(d *decoded, s *container.ServiceSet) {
	add := func(f string, a ...any) { d.lines = append(d.lines, fmt.Sprintf(f, a...)) }
	add("services: set %s version %d, %d services, state %s", orNone(s.ConfigurationName), s.Version, len(s.Services), orDefault(s.DesiredState, "RUNNING"))
	for _, svc := range s.Services {
		line := fmt.Sprintf("  service %s image %s", svc.Name, orNone(svc.Image))
		if len(svc.Ports) > 0 {
			line += ", ports " + portsText(svc.Ports)
		}
		if len(svc.Environment) > 0 {
			line += ", environment " + envText(svc.Environment, " ")
		}
		if svc.Auth != nil {
			line += ", registry credentials present (not shown)"
		}
		add("%s", line)
		if svc.Image != "" {
			d.images = append(d.images, svc.Image)
		}
	}
	if len(s.Volumes) > 0 {
		add("  volumes %s", strings.Join(sortedKeys(s.Volumes), ", "))
	}
	for _, f := range s.ConfigFiles {
		add("  config file %s", f.Name)
	}
	if len(s.SecretFiles) > 0 {
		add("  %d secret files present (content not shown)", len(s.SecretFiles))
	}
	if s.EdgeWire != nil && len(s.EdgeWire.Services) > 0 {
		describeEdgeWire(d, "services", s.EdgeWire)
	}
	addHostAccess(d, s.HostAccess())
}

// envText lists environment variables by name, each with a short
// fingerprint of its value (first 8 hex of sha256 over name, 0x00, value):
// a changed value shows in the outline and its diff, the value does not.
func envText(env map[string]string, sep string) string {
	out := make([]string, 0, len(env))
	for _, k := range sortedKeys(env) {
		h := sha256.Sum256([]byte(k + "\x00" + env[k]))
		out = append(out, k+"("+hex.EncodeToString(h[:4])+")")
	}
	return strings.Join(out, sep)
}

func portsText(ps []container.Port) string {
	var out []string
	for _, p := range ps {
		host := p.HostPort
		if host == 0 {
			host = uint16(p.Port) // #nosec G115 -- the wire carries the port bit-preserving in an int16
		}
		out = append(out, fmt.Sprintf("%d->%d/%s", host, uint16(p.Port), orDefault(p.Protocol, "tcp"))) // #nosec G115 -- as above
	}
	return strings.Join(out, " ")
}

func describeNetworkConfig(d *decoded, n *network.NetworkConfiguration) {
	var ssids []string
	for _, c := range n.ClientNetworks {
		ssids = append(ssids, c.SSID)
	}
	d.lines = append(d.lines, fmt.Sprintf("network: %d interfaces, %d bridges, client networks %s, nameservers %s",
		len(n.Interfaces), len(n.Bridges), orNone(strings.Join(ssids, ", ")), orNone(strings.Join(n.Nameservers, ", "))))
	for _, i := range n.Interfaces {
		d.lines = append(d.lines, fmt.Sprintf("  interface %s %s enabled %t", i.MatchMAC, i.Type, i.Enabled))
	}
}

func describeIdentity(d *decoded, m *device.IdentityMessage) {
	add := func(f string, a ...any) { d.lines = append(d.lines, fmt.Sprintf(f, a...)) }
	if id := m.Identity; id != nil {
		add("identity: device %s (%s), fleet %s (%s), organisation %s", orNone(id.DeviceId), orNone(id.DeviceName), orNone(id.FleetId), orNone(id.FleetName), orNone(id.OrgId))
		d.device, d.fleet = id.DeviceId, id.FleetId
	}
	if w := m.UpdateWindow; w != nil {
		add("update window: enabled %t, %s-%s %s %s", w.Enabled, w.StartTime, w.EndTime, w.Timezone, strings.Join(w.Days, ","))
	}
	if f := m.Features; f != nil {
		add("features: remote support %t, ssh disabled %t, screenshots disabled %t, custom metrics %t, air detect %t",
			f.RemoteSupport, f.SSHDisabled, f.ScreenshotsDisabled, f.CustomMetrics, f.AirDetect)
		for _, t := range f.EdgeWireTargets {
			add("  EdgeWire target %s %s %s%s", t.ID, t.Kind, t.Address, map[bool]string{true: " (LAN allowed)"}[t.AllowLAN])
		}
		if f.RemoteSupport {
			d.access = append(d.access, "identity remote support")
		}
		if len(f.EdgeWireTargets) > 0 {
			d.access = append(d.access, "identity EdgeWire targets")
		}
	}
}

// decodeDesiredPush is a cmd.<id>.desired push stored whole: a command when
// it clears local override paths (a bundle in it is a separate config item).
func decodeDesiredPush(b []byte) (*decoded, error) {
	var p desired.Push
	if err := strictCBOR(b, &p); err != nil {
		return nil, err
	}
	d := &decoded{full: &p}
	if len(p.ClearLocalOverride) > 0 {
		d.class, d.op = core.ClassCommand, "clear_local_override"
		d.lines = append(d.lines, "clear the device's local override: "+strings.Join(p.ClearLocalOverride, ", "))
		if p.Bundle != nil {
			d.lines = append(d.lines, "the push also carries a bundle; the bundle is approved as its own config item")
		}
	}
	return d, nil
}

// ---- bodies ----

func decodeIdentity(b []byte) (*decoded, error) {
	var m device.IdentityMessage
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	d := &decoded{class: core.ClassConfig, full: &m}
	if m.Control != nil {
		d.class = core.ClassCommand
		describeControl(d, m.Control)
	}
	describeIdentity(d, &m)
	return d, nil
}

func decodeDeviceControl(b []byte) (*decoded, error) {
	var c device.Control
	if err := strictCBOR(b, &c); err != nil {
		return nil, err
	}
	d := &decoded{class: core.ClassCommand, full: &c}
	describeControl(d, &c)
	return d, nil
}

func describeControl(d *decoded, c *device.Control) {
	d.op = strings.ToLower(string(c.Operation))
	line := "device operation " + orNone(string(c.Operation))
	if w := c.WipeOptions; w != nil {
		line += fmt.Sprintf(" (wipe images %t, volumes %t, secure %t)", w.Images, w.Volumes, w.Secure)
	}
	if r := c.Rollback; r != nil {
		line += fmt.Sprintf(" (component %s, expect version %s)", r.Component, orNone(r.ExpectVersion))
	}
	if len(c.Options) > 0 {
		o, _ := json.Marshal(c.Options)
		line += " options " + string(o)
	}
	d.lines = append(d.lines, line)
}

func decodeContainer(b []byte) (*decoded, error) {
	var m container.ContainerMessage
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	d := &decoded{full: &m}
	switch {
	case m.Configuration != nil && m.Command != nil:
		return nil, errors.New("it carries both a configuration and a command")
	case m.Request != "":
	case m.Configuration != nil:
		d.class = core.ClassConfig
		describeConfiguration(d, "container", m.Configuration)
	case m.Command != nil && m.Command.Action != "GET_STATUS":
		d.class, d.op = core.ClassCommand, strings.ToLower(m.Command.Action)
		d.lines = append(d.lines, fmt.Sprintf("container %s, service %s", m.Command.Action, orDefault(m.Command.Service, "(all)")))
	}
	return d, nil
}

func decodeVolume(b []byte) (*decoded, error) {
	var m container.VolumeMessage
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	d := &decoded{full: &m}
	if c := m.Command; c != nil && c.Action != "LIST" {
		d.class, d.op = core.ClassCommand, strings.ToLower(c.Action)
		d.lines = append(d.lines, fmt.Sprintf("volume %s name %s path %s secure delete %t quota %d backup %s",
			c.Action, orNone(c.Name), orNone(c.Path), c.SecureDelete, c.QuotaBytes, orNone(c.Backup)))
	}
	return d, nil
}

func decodeCacheManifest(b []byte) (*decoded, error) {
	var m image.ImageManifest
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	return &decoded{class: core.ClassCommand, op: "set", images: m.ImageNames, full: &m,
		lines: []string{"image cache manifest: keep " + orNone(strings.Join(m.ImageNames, ", "))}}, nil
}

func decodeImage(b []byte) (*decoded, error) {
	var m image.ImageManagementMessage
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	d := &decoded{full: &m}
	switch {
	case m.DeleteRequest != nil && m.PinRequest != nil:
		return nil, errors.New("it carries both a delete and a pin request")
	case m.DeleteRequest != nil:
		d.class, d.op = core.ClassCommand, "delete"
		d.lines = append(d.lines, fmt.Sprintf("delete image %s (force %t)", m.DeleteRequest.ImageID, m.DeleteRequest.Force))
	case m.PinRequest != nil:
		d.class, d.op = core.ClassCommand, map[bool]string{true: "pin", false: "unpin"}[m.PinRequest.Pinned]
		d.lines = append(d.lines, fmt.Sprintf("%s image %s", d.op, m.PinRequest.ImageID))
	}
	return d, nil
}

func decodeNetwork(b []byte) (*decoded, error) {
	var m network.NetworkMessage
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	d := &decoded{full: &m}
	switch {
	case m.Configuration != nil && m.Command != nil:
		return nil, errors.New("it carries both a configuration and a command")
	case m.Command != nil && m.Command.Action == "SCAN":
	case m.Configuration != nil:
		d.class = core.ClassConfig
		describeNetworkConfig(d, m.Configuration)
	case m.Command != nil:
		d.class, d.op = core.ClassCommand, strings.ToLower(m.Command.Action)
		d.lines = append(d.lines, "network "+m.Command.Action)
	}
	return d, nil
}

func decodeSSHKeys(b []byte) (*decoded, error) {
	var s desired.SSHAccess
	if err := strictJSONAs(b, &s); err != nil {
		return nil, err
	}
	d := &decoded{class: core.ClassConfig, full: &s}
	describeSSH(d, "ssh keys", &s)
	return d, nil
}

func decodeUSBPolicy(b []byte) (*decoded, error) {
	var p desired.USBPolicy
	if err := strictJSONAs(b, &p); err != nil {
		return nil, err
	}
	d := &decoded{class: core.ClassConfig, full: &p, lines: []string{fmt.Sprintf("usb policy: mode %s, %d allow rules", p.Mode, len(p.Allow))}}
	for _, r := range p.Allow {
		d.lines = append(d.lines, fmt.Sprintf("  allow vendor %s product %s class %s", orNone(r.VendorID), orNone(r.ProductID), orNone(r.InterfaceClass)))
	}
	return d, nil
}

func decodeExit(b []byte) (*decoded, error) {
	var r deviceexit.Request
	if err := strictCBOR(b, &r); err != nil {
		return nil, err
	}
	d := &decoded{full: &r}
	if r.Op == deviceexit.OpStatus || r.Op == deviceexit.OpPlan {
		return d, nil
	}
	d.class, d.op = core.ClassCommand, strings.ToLower(r.Op)
	line := "device exit " + orNone(r.Op)
	if r.Image != nil {
		line += fmt.Sprintf(": write image %s (sha256 %.16s)", r.Image.URL, r.Image.SHA256)
	}
	if r.Restore != nil {
		line += ": restore the OS captured at onboarding"
	}
	if r.SecureBoot != nil {
		line += ", secure boot " + r.SecureBoot.Mode
	}
	if r.AutoConfirm {
		line += ", confirms itself"
	}
	// What the operation does to the disk (deviceexit: arm stages the image,
	// confirm writes it, retry stages it again, abort cancels before the
	// write). An operation not named here keeps the warning.
	switch r.Op {
	case deviceexit.OpAbort:
		line += ": cancels the pending exit before the write starts, erases nothing; the device returns to AdmiralOS"
	case deviceexit.OpConfirm:
		line += ": starts the write of the staged image, ERASES THE DEVICE"
	case deviceexit.OpRetry:
		line += ": downloads and verifies the image again; the exit continues and ERASES THE DEVICE when it completes"
	default:
		line += ", ERASES THE DEVICE when it completes"
	}
	d.lines = append(d.lines, line)
	return d, nil
}

func decodeMemtest(b []byte) (*decoded, error) {
	var r memtest.Request
	if err := strictCBOR(b, &r); err != nil {
		return nil, err
	}
	d := &decoded{full: &r}
	if r.Op == memtest.OpStatus {
		return d, nil
	}
	d.class, d.op = core.ClassCommand, strings.ToLower(r.Op)
	d.lines = append(d.lines, fmt.Sprintf("memory test %s (run %s); the workload stops while it runs", orNone(r.Op), orNone(r.RunID)))
	return d, nil
}

func decodeConsole(b []byte) (*decoded, error) {
	var r consolecontrol.Request
	if err := strictCBOR(b, &r); err != nil {
		return nil, err
	}
	d := &decoded{full: &r}
	if r.Op == consolecontrol.OpFrame || r.Op == consolecontrol.OpEnd {
		return d, nil
	}
	d.class, d.op = core.ClassCommand, strings.ToLower(r.Op)
	line := fmt.Sprintf("console control %s for %s (session %s)", orNone(r.Op), orNone(r.UserLabel), r.SessionID)
	for _, ev := range r.Events {
		switch ev.Kind {
		case consolecontrol.KindText:
			line += fmt.Sprintf(", type %q", ev.Text)
		case consolecontrol.KindKey:
			line += ", key " + ev.Code
		default:
			line += fmt.Sprintf(", %s at %.2f,%.2f", ev.Kind, ev.X, ev.Y)
		}
	}
	d.lines = append(d.lines, line)
	return d, nil
}

func decodeDiagnostics(b []byte) (*decoded, error) {
	var r diagnostics.ModeRequest
	if err := strictCBOR(b, &r); err != nil {
		return nil, err
	}
	op := map[bool]string{true: "enable", false: "disable"}[r.Enabled]
	return &decoded{class: core.ClassCommand, op: op, full: &r,
		lines: []string{fmt.Sprintf("diagnostics mode %s (stops the workload while on); reason %s", op, orNone(r.Reason))}}, nil
}

func decodeDevUnlock(b []byte) (*decoded, error) {
	var c updates.DevUnlockCommand
	if err := strictCBOR(b, &c); err != nil {
		return nil, err
	}
	if c.Grant == nil {
		return &decoded{class: core.ClassCommand, op: "clear", full: &c, lines: []string{"developer unlock: clear the stored grant"}}, nil
	}
	g := c.Grant
	return &decoded{class: core.ClassCommand, op: "grant", access: []string{"developer unlock"}, full: &c,
		lines: []string{fmt.Sprintf("developer unlock grant for device %s, scopes %s, until %s, key %s",
			g.DeviceID, strings.Join(g.Scopes, ","), time.Unix(g.Expires, 0).UTC().Format(time.RFC3339), g.KeyID)}}, nil
}

func decodeBoardTry(b []byte) (*decoded, error) {
	var m localmode.CloudBoardTry
	if err := strictCBOR(b, &m); err != nil {
		return nil, err
	}
	if len(m.Artifact) == 0 {
		return &decoded{full: &m}, nil
	}
	// Strict like the rest: a field this CLI does not know is not shown.
	var a updates.BoardArtifact
	if err := decodeStrictJSON(m.Artifact, &a); err != nil {
		return nil, fmt.Errorf("the board artifact does not decode: %v", err)
	}
	line := fmt.Sprintf("try board %s revision %d on base %s %s (sha256 %.16s)", a.BoardID, a.Revision, a.BaseTarget, a.BaseVersion, a.SHA256)
	if a.Dev != nil {
		line += fmt.Sprintf(", dev build for %s until %s", strings.Join(a.Dev.Devices, ","), time.Unix(a.Dev.Expires, 0).UTC().Format(time.RFC3339))
	}
	// The message's one field is the artifact JSON: show it decoded.
	return &decoded{class: core.ClassCommand, op: "try", lines: []string{line}, full: &boardTryView{&a}}, nil
}

// boardTryView is a board.try message with its artifact decoded.
type boardTryView struct {
	Artifact *updates.BoardArtifact `json:"artifact"`
}

// ---- small helpers ----

func orNone(s string) string { return orDefault(s, "none") }

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// inert makes a value that came from the API or from item bytes safe to
// print on a terminal: every rune that is not printable (C0, C1, DEL,
// newline, bidirectional and other format runes) and every byte of invalid
// UTF-8 becomes a visible Go escape, so a value can neither move the cursor,
// erase or reorder text, nor start a line of its own.
func inert(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		}
		i += n
	}
	return b.String()
}

// inertLines is inert for text whose own line breaks are wanted (error
// messages): the lines stay, everything else is escaped.
func inertLines(s string) string {
	l := strings.Split(s, "\n")
	for i := range l {
		l[i] = inert(l[i])
	}
	return strings.Join(l, "\n")
}

// writeRow prints one "  key  value" row with the value made inert.
func writeRow(w io.Writer, k, val string) { fmt.Fprintf(w, "  %-12s %s\n", k, inert(val)) }

// inertAll is inert over table cells.
func inertAll(cells []string) []string {
	for i := range cells {
		cells[i] = inert(cells[i])
	}
	return cells
}

// fullText is the complete decoded message as indented JSON, one inert
// line each.
func fullText(ci *checkedItem) []string {
	if ci.full == nil {
		return nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ci.full); err != nil {
		return []string{"not printable: " + inert(err.Error())}
	}
	return strings.Split(inertLines(strings.TrimSuffix(b.String(), "\n")), "\n")
}

// outlineNote follows the items when a signer is asked to confirm.
func outlineNote(name string) string {
	return "The rows above are an outline; '" + name + " approve show ITEM --full' prints the complete message."
}

// itemText prints a checked item in plain words, every value inert.
func itemText(ci *checkedItem) string {
	v := ci.v
	var b strings.Builder
	row := func(k, val string) { writeRow(&b, k, val) }
	fmt.Fprintf(&b, "Item %s (%s, %s)\n", inert(v.ID), inert(orNone(v.State)), inert(orNone(v.Mode)))
	row("device", v.DeviceID)
	row("fleet", v.FleetID)
	row("class", v.Class+" / "+v.SubjectClass+" ("+v.Kind+", "+strconv.Itoa(len(v.Bytes))+" bytes)")
	if ci.refusal != "" {
		row("CANNOT", ci.refusal)
		return b.String()
	}
	for _, p := range ci.problems {
		row("MISMATCH", p)
	}
	if len(ci.problems) > 0 {
		row("verdict", "NOT SIGNABLE: the API's description of this item does not match its bytes. Do not approve it; report it.")
	}
	if ci.leaf != ([32]byte{}) {
		row("content", hex.EncodeToString(ci.content[:])+" (computed here)")
		row("leaf", hex.EncodeToString(ci.leaf[:])+" (computed here)")
	}
	row("expires", v.ExpiresAt.UTC().Format(time.RFC3339)+" (the item)")
	for i, l := range ci.lines {
		row(map[bool]string{true: "message"}[i == 0], l)
	}
	return b.String()
}

// itemJSON is the --json form of a checked item. untrusted_summary is the
// API's text, never checked.
type itemJSON struct {
	ID               string    `json:"id"`
	DeviceID         string    `json:"device_id"`
	FleetID          string    `json:"fleet_id"`
	Class            string    `json:"class"`
	SubjectClass     string    `json:"subject_class"`
	Kind             string    `json:"kind"`
	Mode             string    `json:"mode"`
	State            string    `json:"state"`
	ExpiresAt        time.Time `json:"expires_at"`
	ContentHash      string    `json:"content_hash,omitempty"`
	Leaf             string    `json:"leaf,omitempty"`
	Signable         bool      `json:"signable"`
	Problems         []string  `json:"problems"`
	Refusal          string    `json:"refusal,omitempty"`
	Description      []string  `json:"description"`
	Images           []string  `json:"images"`
	HostAccess       []string  `json:"host_access"`
	Access           []string  `json:"access_grants"`
	Operation        string    `json:"operation,omitempty"`
	UntrustedSummary string    `json:"untrusted_summary"`
	// Decoded is the complete decoded message (show --full).
	Decoded any `json:"decoded,omitempty"`
}

func (ci *checkedItem) json() itemJSON {
	v := ci.v
	out := itemJSON{ID: v.ID, DeviceID: v.DeviceID, FleetID: v.FleetID, Class: v.Class, SubjectClass: v.SubjectClass, Kind: v.Kind,
		Mode: v.Mode, State: v.State, ExpiresAt: v.ExpiresAt, Signable: ci.ok(), Problems: nonNil(ci.problems), Refusal: ci.refusal,
		Description: nonNil(ci.lines), Images: nonNil(ci.images), HostAccess: nonNil(ci.hostAccess), Access: nonNil(ci.access),
		Operation: ci.op, UntrustedSummary: v.UntrustedSummary}
	if ci.leaf != ([32]byte{}) {
		out.ContentHash, out.Leaf = hex.EncodeToString(ci.content[:]), hex.EncodeToString(ci.leaf[:])
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clip(s)
}
