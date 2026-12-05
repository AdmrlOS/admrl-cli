package cli

// The approve policy file: what 'admrl approve watch' (and 'approve sign
// --policy') may sign without a person. Deny by default: a class, subject
// class, operation, fleet or image is allowed only when the file names it.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
)

const (
	approvePolicySchema = "admiral.approve-policy/v1"
	maxPolicySize       = 64 << 10
	defaultCommandTTL   = 30 * time.Minute
	defaultConfigTTL    = 7 * 24 * time.Hour
	// defaultReleaseTTL: long enough for a staged rollout and devices that
	// come online late, short enough that a release Admiral withdraws stops
	// being installable within a month (class maximum 1 year).
	defaultReleaseTTL = 30 * 24 * time.Hour
	// defaultTrustTTL: a device takes trust content at its renewals (about
	// daily); a lapsed approval is asked again with the same content.
	defaultTrustTTL = 30 * 24 * time.Hour
	// defaultSessionTTL: the class maximum; the grant's end caps it anyway.
	defaultSessionTTL = time.Hour
)

// Subject classes per class, as the class table of the backend and agent
// has them.
var (
	configSubjectClasses  = []string{"container", "desired", "identity", "network", "ssh.keys", "usb.policy"}
	commandSubjectClasses = []string{"board.try", "cache_manifest", "console.control", "container", "desired", "devunlock",
		"device.control", "diagnostics.mode", "exit", "identity", "image", "memtest", "network", "volume"}
)

type approvePolicy struct {
	Schema   string         `json:"schema"`
	Fleets   []string       `json:"fleets,omitempty"`
	Devices  []string       `json:"devices,omitempty"`
	MaxBatch int            `json:"max_batch"`
	Config   *configPolicy  `json:"config,omitempty"`
	Command  *commandPolicy `json:"command,omitempty"`
	Release  *releasePolicy `json:"release,omitempty"`
	Trust    *trustPolicy   `json:"trust,omitempty"`
	Session  *sessionPolicy `json:"session,omitempty"`
	ttl      map[string]time.Duration
}

// trustPolicy allows trust items: by default only the content this machine
// approved last for the device, asked again (a lapsed approval).
type trustPolicy struct {
	// AllowChanges also signs content that differs from the last approved
	// one, and a device's first trust content.
	AllowChanges bool   `json:"allow_changes,omitempty"`
	Lifetime     string `json:"lifetime,omitempty"`
}

// sessionPolicy allows session items by application, principal and
// targets; each list is required, ["*"] allows any.
type sessionPolicy struct {
	Applications []string `json:"applications"`
	Principals   []string `json:"principals"`
	// Targets: every target of the grant must be listed.
	Targets  []string `json:"targets"`
	Lifetime string   `json:"lifetime,omitempty"`
}

// releasePolicy allows release statements that verified (signatures and log
// proof are never a policy choice): by component and target, after min_age.
type releasePolicy struct {
	Components []string `json:"components"`
	// Targets allows statements that name a target; ["*"] any. A statement
	// without a target (the agent) needs no entry.
	Targets []string `json:"targets,omitempty"`
	// MinAge is how long 'approve watch' must have seen a release before it
	// signs it; 'approve sign --policy' refuses a release under a min_age.
	MinAge   string `json:"min_age,omitempty"`
	Lifetime string `json:"lifetime,omitempty"`
	minAge   time.Duration
}

type configPolicy struct {
	SubjectClasses    []string `json:"subject_classes"`
	Images            []string `json:"images,omitempty"`
	RequireDigest     bool     `json:"require_digest,omitempty"`
	AllowHostAccess   bool     `json:"allow_host_access,omitempty"`
	AllowAccessGrants bool     `json:"allow_access_grants,omitempty"`
	AllowNFS          bool     `json:"allow_nfs,omitempty"`
	Lifetime          string   `json:"lifetime,omitempty"`
}

type commandPolicy struct {
	// Operations maps a subject class to its allowed operations (lower
	// case), or ["*"] for any.
	Operations map[string][]string `json:"operations"`
	Lifetime   string              `json:"lifetime,omitempty"`
}

var (
	componentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	digestRe    = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// parsePolicy reads a policy strictly: size cap, no unknown fields, every
// value checked. A policy that allows nothing is an error, so is a
// wildcard that is not alone.
func parsePolicy(b []byte) (*approvePolicy, error) {
	if len(b) == 0 || len(b) > maxPolicySize {
		return nil, fmt.Errorf("policy size %d (1 to %d bytes)", len(b), maxPolicySize)
	}
	p := &approvePolicy{}
	if err := decodeStrictJSON(b, p); err != nil {
		return nil, fmt.Errorf("not a policy file: %v", err)
	}
	if p.Schema != approvePolicySchema {
		return nil, fmt.Errorf("schema %q, want %q", p.Schema, approvePolicySchema)
	}
	if p.MaxBatch < 1 || p.MaxBatch > core.MaxTreeLeaves {
		return nil, fmt.Errorf("max_batch %d: 1 to %d", p.MaxBatch, core.MaxTreeLeaves)
	}
	if len(p.Fleets) == 0 && len(p.Devices) == 0 {
		return nil, fmt.Errorf("fleets and devices are empty: the policy allows no device (\"fleets\": [\"*\"] allows every fleet)")
	}
	if err := idList("fleets", p.Fleets, true); err != nil {
		return nil, err
	}
	if err := idList("devices", p.Devices, false); err != nil {
		return nil, err
	}
	for _, l := range [][]string{p.Fleets, p.Devices} {
		for i := range l {
			l[i] = strings.ToLower(l[i])
		}
	}
	if p.Config == nil && p.Command == nil && p.Release == nil && p.Trust == nil && p.Session == nil {
		return nil, fmt.Errorf("none of config, command, release, trust and session is set: the policy allows nothing")
	}
	p.ttl = map[string]time.Duration{}
	var err error
	if c := p.Config; c != nil {
		if len(c.SubjectClasses) == 0 {
			return nil, fmt.Errorf("config.subject_classes is empty")
		}
		for _, sc := range c.SubjectClasses {
			if !slices.Contains(configSubjectClasses, sc) {
				return nil, fmt.Errorf("config.subject_classes: %q is not one of %s", sc, strings.Join(configSubjectClasses, ", "))
			}
		}
		if err := wildcardAlone("config.images", c.Images); err != nil {
			return nil, err
		}
		for _, im := range c.Images {
			if im == "" || strings.ContainsAny(im, " \t\n") {
				return nil, fmt.Errorf("config.images: %q is not an image reference", im)
			}
		}
		if p.ttl[core.ClassConfig], err = policyTTL("config.lifetime", c.Lifetime, core.ClassConfig, defaultConfigTTL); err != nil {
			return nil, err
		}
	}
	if c := p.Command; c != nil {
		if len(c.Operations) == 0 {
			return nil, fmt.Errorf("command.operations is empty")
		}
		for sc, ops := range c.Operations {
			// An exit erases the device and writes an image of the caller's
			// choosing: it is signed by a person, never by a policy.
			if sc == "exit" {
				return nil, fmt.Errorf("command.operations: exit cannot be allowed by a policy: sign it with 'approve sign'")
			}
			if !slices.Contains(commandSubjectClasses, sc) {
				return nil, fmt.Errorf("command.operations: %q is not one of %s", sc, strings.Join(commandSubjectClasses, ", "))
			}
			if len(ops) == 0 {
				return nil, fmt.Errorf("command.operations[%s] is empty", sc)
			}
			if err := wildcardAlone("command.operations["+sc+"]", ops); err != nil {
				return nil, err
			}
			for _, op := range ops {
				if op == "" || op != strings.ToLower(op) {
					return nil, fmt.Errorf("command.operations[%s]: %q: write operations in lower case", sc, op)
				}
			}
		}
		if p.ttl[core.ClassCommand], err = policyTTL("command.lifetime", c.Lifetime, core.ClassCommand, defaultCommandTTL); err != nil {
			return nil, err
		}
	}
	if r := p.Release; r != nil {
		if len(r.Components) == 0 {
			return nil, fmt.Errorf("release.components is empty")
		}
		for _, c := range r.Components {
			if !componentRe.MatchString(c) {
				return nil, fmt.Errorf("release.components: %q is not a component name (initram, system)", c)
			}
		}
		if err := wildcardAlone("release.targets", r.Targets); err != nil {
			return nil, err
		}
		for _, t := range r.Targets {
			if t == "" || strings.ContainsAny(t, " \t\n") {
				return nil, fmt.Errorf("release.targets: %q is not a target", t)
			}
		}
		if r.MinAge != "" {
			d, err := time.ParseDuration(r.MinAge)
			if err != nil || d < 0 {
				return nil, fmt.Errorf("release.min_age %q: a duration of 0 or more", r.MinAge)
			}
			r.minAge = d
		}
		if p.ttl[core.ClassRelease], err = policyTTL("release.lifetime", r.Lifetime, core.ClassRelease, defaultReleaseTTL); err != nil {
			return nil, err
		}
	}
	if t := p.Trust; t != nil {
		if p.ttl[core.ClassTrust], err = policyTTL("trust.lifetime", t.Lifetime, core.ClassTrust, defaultTrustTTL); err != nil {
			return nil, err
		}
	}
	if sp := p.Session; sp != nil {
		for _, f := range []struct {
			name  string
			list  []string
			valid func(string) bool
			what  string
		}{
			{"session.applications", sp.Applications, func(s string) bool { return slices.Contains(sessionApps, s) }, "one of " + strings.Join(sessionApps, ", ")},
			{"session.principals", sp.Principals, grant.ValidPrincipal, "user:ID or service_account:ID"},
			{"session.targets", sp.Targets, grant.ValidTargetName, "a target name"},
		} {
			if len(f.list) == 0 {
				return nil, fmt.Errorf("%s is empty (\"*\" allows any)", f.name)
			}
			if err := wildcardAlone(f.name, f.list); err != nil {
				return nil, err
			}
			for _, x := range f.list {
				if x != "*" && !f.valid(x) {
					return nil, fmt.Errorf("%s: %q is not %s", f.name, x, f.what)
				}
			}
		}
		if p.ttl[core.ClassSession], err = policyTTL("session.lifetime", sp.Lifetime, core.ClassSession, defaultSessionTTL); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func idList(field string, ids []string, wildcard bool) error {
	if wildcard {
		if err := wildcardAlone(field, ids); err != nil {
			return err
		}
	}
	for _, id := range ids {
		if (id != "*" || !wildcard) && !uuidRe.MatchString(id) {
			return fmt.Errorf("%s: %q is not an id", field, id)
		}
	}
	return nil
}

func wildcardAlone(field string, list []string) error {
	if slices.Contains(list, "*") && len(list) > 1 {
		return fmt.Errorf("%s: \"*\" allows everything; give it alone", field)
	}
	return nil
}

func policyTTL(field, s, class string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	maxLife, _ := core.MaxLifetime(class)
	if err != nil || d <= 0 || d > maxLife {
		return 0, fmt.Errorf("%s %q: a duration above 0 and at most %s", field, s, maxLife)
	}
	return d, nil
}

func readPolicy(path string) (*approvePolicy, error) {
	b, err := readCapped(path, maxPolicySize)
	if err != nil {
		return nil, err
	}
	p, err := parsePolicy(b)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	return p, nil
}

// allow returns "" when the policy allows the checked item, else the
// refusal naming the rule.
func (p *approvePolicy) allow(ci *checkedItem, now time.Time) string {
	v := ci.v
	rule := func(name, f string, a ...any) string {
		return fmt.Sprintf("policy rule %q: %s", name, fmt.Sprintf(f, a...))
	}
	if !slices.Contains(p.Fleets, "*") && !slices.Contains(p.Fleets, strings.ToLower(ci.fleet)) && !slices.Contains(p.Devices, strings.ToLower(v.DeviceID)) {
		return rule("fleets", "fleet %s is not in fleets and device %s is not in devices", ci.fleet, v.DeviceID)
	}
	switch v.Class {
	case core.ClassConfig:
		c := p.Config
		if c == nil {
			return rule("config", "config items are not allowed")
		}
		if !slices.Contains(c.SubjectClasses, v.SubjectClass) {
			return rule("config.subject_classes", "subject class %s is not allowed", v.SubjectClass)
		}
		for _, im := range ci.images {
			if c.RequireDigest && !digestRe.MatchString(im) {
				return rule("config.require_digest", "image %s is not pinned by digest", im)
			}
			if !imageAllowed(im, c.Images) {
				return rule("config.images", "image %s is not allowed", im)
			}
		}
		// A WebAssembly module is code the device fetches and runs: its URL is
		// matched like an image reference, and its pin is the sha256 field.
		for _, m := range ci.modules {
			if c.RequireDigest && !sha256HexRe.MatchString(m.SHA256) {
				return rule("config.require_digest", "WebAssembly module %s has no sha256 (64 lower-case hex)", m.URL)
			}
			if !imageAllowed(m.URL, c.Images) {
				return rule("config.images", "WebAssembly module %s is not allowed", m.URL)
			}
		}
		if len(ci.hostAccess) > 0 && !c.AllowHostAccess {
			return rule("config.allow_host_access", "host access %s", strings.Join(ci.hostAccess, ", "))
		}
		// An NFS export is read from the network at run time: its content is
		// not covered by the approval.
		if len(ci.nfs) > 0 && !c.AllowNFS {
			return rule("config.allow_nfs", "mounts NFS %s", strings.Join(ci.nfs, ", "))
		}
		if len(ci.access) > 0 && !c.AllowAccessGrants {
			return rule("config.allow_access_grants", "grants access through %s", strings.Join(ci.access, ", "))
		}
	case core.ClassCommand:
		c := p.Command
		if c == nil {
			return rule("command", "command items are not allowed")
		}
		ops, ok := c.Operations[v.SubjectClass]
		if !ok {
			return rule("command.operations", "subject class %s is not allowed", v.SubjectClass)
		}
		if !slices.Contains(ops, "*") && !slices.Contains(ops, ci.op) {
			return rule("command.operations", "operation %q of %s is not allowed", ci.op, v.SubjectClass)
		}
	case core.ClassRelease:
		r := p.Release
		if r == nil {
			return rule("release", "release items are not allowed")
		}
		if ci.release == nil {
			return rule("release", "the release was not verified")
		}
		if !slices.Contains(r.Components, ci.release.component) {
			return rule("release.components", "component %s is not allowed", ci.release.component)
		}
		if t := ci.release.target; t != "" && !slices.Contains(r.Targets, "*") && !slices.Contains(r.Targets, t) {
			return rule("release.targets", "target %s is not allowed", t)
		}
		if r.minAge > 0 {
			if ci.seen.IsZero() {
				return rule("release.min_age", "%s: a release under this policy is signed by 'approve watch' once it has seen it that long", r.minAge)
			}
			if age := now.Sub(ci.seen); age < r.minAge {
				return rule("release.min_age", "seen %s ago, needs %s", age.Truncate(time.Second), r.minAge)
			}
		}
	case core.ClassTrust:
		t := p.Trust
		switch {
		case t == nil:
			return rule("trust", "trust items are not allowed")
		case ci.trust == nil || ci.trust.base == "":
			return rule("trust", "the trust content was not compared with this machine's last approved one")
		case ci.trust.base != "same" && !t.AllowChanges:
			what := "it differs from the last trust content this machine approved for the device"
			if ci.trust.base == "first" {
				what = "this machine approved no trust content for the device yet"
			}
			return rule("trust.allow_changes", "%s: a person signs it with 'approve sign'", what)
		}
	case core.ClassSession:
		sp, s := p.Session, ci.session
		switch {
		case sp == nil:
			return rule("session", "session items are not allowed")
		case s == nil:
			return rule("session", "the grant was not decoded")
		case !anyOf(sp.Applications, s.app):
			return rule("session.applications", "application %s is not allowed", s.app)
		case !anyOf(sp.Principals, s.principal):
			return rule("session.principals", "principal %s is not allowed", s.principal)
		}
		for _, t := range s.targets {
			if !anyOf(sp.Targets, t) {
				return rule("session.targets", "target %s is not allowed", t)
			}
		}
	default:
		return rule("class", "class %s", v.Class)
	}
	return ""
}

// anyOf: list is ["*"] or holds x.
func anyOf(list []string, x string) bool {
	return slices.Contains(list, "*") || slices.Contains(list, x)
}

// imageAllowed is the image rule: an entry "*" allows any reference; an
// entry ending in "/" allows every reference that starts with it; any
// other entry allows the reference it equals, and the references of its
// repository (the entry without tag or digest equals the reference without
// tag or digest). References are compared as written: no registry or
// "library/" is added.
func imageAllowed(ref string, allowed []string) bool {
	for _, a := range allowed {
		switch {
		case a == "*":
			return true
		case strings.HasSuffix(a, "/"):
			if strings.HasPrefix(ref, a) {
				return true
			}
		case a == ref || a == imageRepo(ref):
			return true
		}
	}
	return false
}

// imageRepo is a reference without its digest and tag.
func imageRepo(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// ttlFor is the statement lifetime of class under the policy.
func (p *approvePolicy) ttlFor(class string) time.Duration {
	if p == nil {
		return defaultTTL(class)
	}
	if d, ok := p.ttl[class]; ok {
		return d
	}
	return defaultTTL(class)
}

func defaultTTL(class string) time.Duration {
	switch class {
	case core.ClassCommand:
		return defaultCommandTTL
	case core.ClassRelease:
		return defaultReleaseTTL
	case core.ClassTrust:
		return defaultTrustTTL
	case core.ClassSession:
		return defaultSessionTTL
	}
	return defaultConfigTTL
}
