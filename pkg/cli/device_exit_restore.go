package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	yaml "go.yaml.in/yaml/v2"
)

// Device exit restore (contract 6.2, backend-shapes.md): put back the OS the
// device was onboarded from.
//
//	POST /v1/devices/{id}/exit/plan  {restore?:{capture_id?, fresh?, volumes?, all_volumes?, secrets_dest?}}
//	POST /v1/devices/{id}/exit       {restore:{...}, yes}
//
// --restore asks for the plan, prints it, refuses on problems and then arms
// with the same mapping; the exit phases are followed as for an image exit.

const (
	modeRestore = "restore"
	modePlan    = "plan"
)

// planBare is the value of a --plan given without =FILE: plan only, or the
// file is the next argument (`--plan plan.yaml`).
const planBare = "\x00plan"

// exitPlanTimeout covers the device's volume walk (<= 60 s) and the NATS
// request (75 s).
var exitPlanTimeout = 90 * time.Second

// exitRestoreArmTimeout outlasts the backend's restore arm wait (92 s: the
// device re-plans before arming).
var exitRestoreArmTimeout = 100 * time.Second

// restoreVolumeRoot is deviceexit.VolumeDestRoot.
const restoreVolumeRoot = "/var/lib/admiral-volumes"

// restoreForbidden are trees of the restored OS no carried file may land in
// (deviceexit.ValidateRestorePath).
var restoreForbidden = []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/boot/efi"}

func validRestorePath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%q must be an absolute path", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%q is not a clean path", p)
	}
	if p == "/" {
		return errors.New(`"/" is not allowed`)
	}
	for _, f := range restoreForbidden {
		if p == f || strings.HasPrefix(p, f+"/") {
			return fmt.Errorf("%q is under %s", p, f)
		}
	}
	return nil
}

// restoreVolume is one volume mapping, as sent (snake_case) and as written
// in a plan file (camelCase).
type restoreVolume struct {
	Set  string `json:"set" yaml:"set"`
	Name string `json:"name" yaml:"name"`
	Dest string `json:"dest,omitempty" yaml:"dest,omitempty"`
	Mode string `json:"mode,omitempty" yaml:"mode,omitempty"`
}

// restoreBody is the restore object of the plan and arm routes.
type restoreBody struct {
	CaptureID   string          `json:"capture_id,omitempty"`
	Fresh       bool            `json:"fresh,omitempty"`
	Volumes     []restoreVolume `json:"volumes,omitempty"`
	AllVolumes  *bool           `json:"all_volumes,omitempty"`
	SecretsDest string          `json:"secrets_dest,omitempty"`
}

// restorePlanFile is the --plan-template / --plan FILE document.
type restorePlanFile struct {
	CaptureID   string          `yaml:"captureId"`
	Fresh       bool            `yaml:"fresh"`
	AllVolumes  *bool           `yaml:"allVolumes"`
	SecretsDest string          `yaml:"secretsDest"`
	Volumes     []restoreVolume `yaml:"volumes"`
}

// restorePlan is preflight.restore (pinned by the backend's
// TestDeviceExitPlanExactJSON).
type restorePlan struct {
	CaptureID           string            `json:"capture_id"`
	OSRelease           string            `json:"os_release"`
	Hostname            string            `json:"hostname"`
	CapturedAt          string            `json:"captured_at"`
	RootBytes           int64             `json:"root_bytes"`
	VolumeBytes         int64             `json:"volume_bytes"`
	StreamEstimateBytes int64             `json:"stream_estimate_bytes"`
	MainFreeBytes       int64             `json:"main_free_bytes"`
	MainShrinkBytes     int64             `json:"main_shrink_bytes"`
	RestoredRootBytes   int64             `json:"restored_root_bytes"`
	EstimatedSeconds    int64             `json:"estimated_seconds"`
	Volumes             []restoreVolumeIn `json:"volumes"`
	Problems            []string          `json:"problems"`
}

type restoreVolumeIn struct {
	Set           string `json:"set"`
	Service       string `json:"service"`
	Name          string `json:"name"`
	Bytes         int64  `json:"bytes"`
	Files         int64  `json:"files"`
	LastWrite     string `json:"last_write"`
	UIDs          []int  `json:"uids"`
	GIDs          []int  `json:"gids"`
	BackupEnabled bool   `json:"backup_enabled"`
	Dest          string `json:"dest"`
	Mode          string `json:"mode"`
	DestExists    bool   `json:"dest_exists"`
}

// restoreMappingSet reports whether any mapping flag is set.
func (f *exitFlags) restoreMappingSet() string {
	for _, x := range []struct {
		on   bool
		name string
	}{{f.fresh, "--fresh"}, {len(f.volumes) > 0, "--volume"}, {len(f.volumeModes) > 0, "--volume-mode"},
		{f.volumesAll != "", "--volumes"}, {f.secrets != "", "--secrets"}} {
		if x.on {
			return x.name
		}
	}
	return ""
}

// splitVolumeArg splits "set/name=value".
func splitVolumeArg(flag, s string) (set, name, val string, err error) {
	key, val, ok := strings.Cut(s, "=")
	set, name, ok2 := strings.Cut(key, "/")
	if !ok || !ok2 || set == "" || name == "" || strings.Contains(name, "/") || val == "" {
		return "", "", "", usageErr("%s %q: want set/name=%s", flag, s, map[string]string{"--volume": "DEST|skip", "--volume-mode": "replace|merge"}[flag])
	}
	return set, name, val, nil
}

// restoreRequest builds the restore object from the mapping flags or the
// plan file.
func (f *exitFlags) restoreRequest() (*restoreBody, error) {
	if f.planFile != "" {
		return readPlanFile(f.planFile)
	}
	b := &restoreBody{Fresh: f.fresh, SecretsDest: f.secrets}
	switch f.volumesAll {
	case "":
	case "all", "none":
		all := f.volumesAll == "all"
		b.AllVolumes = &all
	default:
		return nil, usageErr("--volumes must be all or none")
	}
	idx := map[string]int{}
	entry := func(set, name string) *restoreVolume {
		k := set + "/" + name
		if i, ok := idx[k]; ok {
			return &b.Volumes[i]
		}
		idx[k] = len(b.Volumes)
		b.Volumes = append(b.Volumes, restoreVolume{Set: set, Name: name})
		return &b.Volumes[len(b.Volumes)-1]
	}
	seen := map[string]bool{}
	for _, s := range f.volumes {
		set, name, val, err := splitVolumeArg("--volume", s)
		if err != nil {
			return nil, err
		}
		if seen[set+"/"+name] {
			return nil, usageErr("--volume %s/%s is given twice", set, name)
		}
		seen[set+"/"+name] = true
		v := entry(set, name)
		if val == "skip" {
			v.Mode = "skip"
			continue
		}
		if err := validRestorePath(val); err != nil {
			return nil, usageErr("--volume %s/%s: destination %v", set, name, err)
		}
		v.Dest = val
	}
	for _, s := range f.volumeModes {
		set, name, val, err := splitVolumeArg("--volume-mode", s)
		if err != nil {
			return nil, err
		}
		if val != "replace" && val != "merge" {
			return nil, usageErr("--volume-mode %s/%s: mode must be replace or merge", set, name)
		}
		v := entry(set, name)
		if v.Mode == "skip" {
			return nil, usageErr("--volume-mode %s/%s: the volume is skipped (--volume %s/%s=skip)", set, name, set, name)
		}
		v.Mode = val
	}
	if b.SecretsDest != "" {
		if err := validRestorePath(b.SecretsDest); err != nil {
			return nil, usageErr("--secrets: %v", err)
		}
	}
	return b, nil
}

// readPlanFile reads a --plan file (the --plan-template format).
func readPlanFile(name string) (*restoreBody, error) {
	data, err := os.ReadFile(name) // #nosec G304 -- the operator's plan file
	if err != nil {
		return nil, usageErr("--plan: %v", err)
	}
	var p restorePlanFile
	if err := yaml.UnmarshalStrict(data, &p); err != nil {
		return nil, usageErr("--plan %s: %v", name, err)
	}
	b := &restoreBody{CaptureID: p.CaptureID, Fresh: p.Fresh, AllVolumes: p.AllVolumes, SecretsDest: p.SecretsDest}
	seen := map[string]bool{}
	for i, v := range p.Volumes {
		k := v.Set + "/" + v.Name
		switch {
		case v.Set == "" || v.Name == "":
			return nil, usageErr("--plan %s: volumes[%d]: set and name are required", name, i)
		case seen[k]:
			return nil, usageErr("--plan %s: volumes[%d]: %s listed twice", name, i, k)
		}
		seen[k] = true
		switch v.Mode {
		case "", "replace", "merge":
		case "skip":
			v.Dest = "" // a skipped volume has no destination
		default:
			return nil, usageErr("--plan %s: volumes[%d] (%s): mode %q (replace, merge or skip)", name, i, k, v.Mode)
		}
		if v.Dest != "" {
			if err := validRestorePath(v.Dest); err != nil {
				return nil, usageErr("--plan %s: volumes[%d] (%s): dest %v", name, i, k, err)
			}
		}
		b.Volumes = append(b.Volumes, v)
	}
	if b.SecretsDest != "" {
		if err := validRestorePath(b.SecretsDest); err != nil {
			return nil, usageErr("--plan %s: secretsDest: %v", name, err)
		}
	}
	return b, nil
}

// restoreCmd is --restore and --plan.
func (r *exitRun) restoreCmd(ctx context.Context, f *exitFlags, body *restoreBody) error {
	if body == nil {
		body = &restoreBody{}
	}
	st, _, err := r.postTimeout(ctx, "/plan", map[string]any{"restore": body}, exitPlanTimeout)
	if err != nil {
		return r.fail(ctx, err, "restore plan of device "+r.arg, false)
	}
	var plan *restorePlan
	if st.Preflight != nil {
		plan = st.Preflight.Restore
	}
	if plan == nil {
		return &exitErr{code: exitError, err: fmt.Errorf("device %s answered without a restore plan; update the device and try again", r.arg)}
	}
	if f.planTemplate {
		return r.printPlanTemplate(plan, body)
	}
	r.printRestorePlan(plan, body)
	if len(plan.Problems) > 0 {
		w := r.e.stderr
		fmt.Fprintln(w, "The restore is refused:")
		for _, p := range plan.Problems {
			fmt.Fprintln(w, "  - "+p)
		}
		fmt.Fprintln(w, "Change the mapping (--volume, --volume-mode, --volumes, or a --plan file) and run the plan again.")
		return errSilent{code: exitError}
	}
	if r.mode == modePlan {
		fmt.Fprintf(r.e.stdout, "Plan only: nothing was changed. Restore with: admrl device exit %s --restore\n", shq(r.arg))
		return nil
	}
	st, _, err = r.postTimeout(ctx, "", map[string]any{"restore": body, "yes": f.yes}, exitRestoreArmTimeout)
	if err != nil {
		return r.fail(ctx, err, "arm the restore of device "+r.arg, true)
	}
	r.printArmed(st)
	return r.follow(ctx, st)
}

func (r *exitRun) postTimeout(ctx context.Context, suffix string, body any, timeout time.Duration) (*exitState, map[string]any, error) {
	r.lastSuffix, r.lastBody = suffix, body
	if r.lt != nil {
		return r.localCall(ctx, suffix, body, timeout)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	resp, err := r.raw(ctx, &api.Request{Method: http.MethodPost, Path: r.path(suffix), Body: b, Timeout: timeout})
	if err != nil {
		return nil, nil, err
	}
	return decodeExitState(resp.Body)
}

// printRestorePlan is the design spec 3 table.
func (r *exitRun) printRestorePlan(p *restorePlan, b *restoreBody) {
	w := r.e.stdout
	var about []string
	if p.OSRelease != "" {
		about = append(about, p.OSRelease)
	}
	if len(p.CapturedAt) >= 10 {
		about = append(about, "captured "+p.CapturedAt[:10])
	}
	head := "Restore previous OS on " + r.arg
	if len(about) > 0 {
		head += " (" + strings.Join(about, ", ") + ")"
	}
	fmt.Fprintln(w, head)
	row := func(k, v, rest string) {
		s := fmt.Sprintf("  %-38s %8s", k, v)
		if rest != "" {
			s += "   " + rest
		}
		fmt.Fprintln(w, strings.TrimRight(s, " "))
	}
	what := "root (pre-admiral, with changes)"
	if b.Fresh {
		what = "root (pre-admiral, as captured)"
	}
	row(what, documents.HumanBytes(p.RootBytes), "")
	if len(p.Volumes) > 0 {
		fmt.Fprintln(w, "  volumes")
	}
	byFlag := map[string]restoreVolume{}
	for _, v := range b.Volumes {
		byFlag[v.Set+"/"+v.Name] = v
	}
	carried := int64(0)
	for _, v := range p.Volumes {
		k := v.Set + "/" + v.Name
		dest := "-> " + v.Dest
		if v.Mode == "skip" || v.Dest == "" {
			why := "skipped"
			if fv, ok := byFlag[k]; ok && fv.Mode == "skip" {
				why = "skipped: --volume " + k + "=skip"
			} else if b.AllVolumes != nil && !*b.AllVolumes {
				why = "skipped: --volumes none"
			}
			dest = "-> (" + why + ")"
		} else {
			carried += v.Bytes
			if v.DestExists {
				switch v.Mode {
				case "replace":
					dest += " (exists: moved aside as " + path.Base(v.Dest) + ".pre-restore)"
				case "merge":
					dest += " (exists: merged)"
				default:
					dest += " (exists: needs --volume-mode " + k + "=replace|merge)"
				}
			}
		}
		if ids := idSummary(v.UIDs, v.GIDs); ids != "" {
			dest += "  " + ids
		}
		fmt.Fprintln(w, strings.TrimRight(fmt.Sprintf("    %-36s %8s   %s", k, documents.HumanBytes(v.Bytes), dest), " "))
	}
	if b.SecretsDest != "" {
		row("secret files", "", "-> "+b.SecretsDest)
	}
	okIf := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "NOT ENOUGH"
	}
	row("stream (compressed estimate)", documents.HumanBytes(p.StreamEstimateBytes),
		fmt.Sprintf("needs %s free on main: %s free, %s", documents.HumanBytes(p.MainShrinkBytes), documents.HumanBytes(p.MainFreeBytes), okIf(p.MainFreeBytes >= p.MainShrinkBytes)))
	need := p.RootBytes + carried
	row("restored root partition", documents.HumanBytes(p.RestoredRootBytes), fmt.Sprintf("needs %s, %s", documents.HumanBytes(need), okIf(p.RestoredRootBytes >= need)))
	row("estimated time", humanDuration(p.EstimatedSeconds), "")
}

func idSummary(uids, gids []int) string {
	join := func(ids []int) string {
		s := make([]string, len(ids))
		for i, id := range ids {
			s[i] = fmt.Sprint(id)
		}
		return strings.Join(s, ",")
	}
	var parts []string
	if len(uids) > 0 {
		parts = append(parts, "uid "+join(uids))
	}
	if len(gids) > 0 {
		parts = append(parts, "gid "+join(gids))
	}
	if len(parts) == 0 {
		return ""
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func humanDuration(sec int64) string {
	switch {
	case sec <= 0:
		return "-"
	case sec < 60:
		return "<1 min"
	case sec < 3600:
		return fmt.Sprintf("~%d min", (sec+30)/60)
	}
	return fmt.Sprintf("~%dh%02d", sec/3600, (sec%3600+30)/60%60)
}

const planTemplateHeader = `# Restore plan for admrl device exit <device> --restore --plan <this file>.
# volumes: every volume of the device; dest is the path in the restored OS
# (absolute), mode is replace or merge when dest already exists there, or
# skip to leave the volume behind. allVolumes false skips volumes not listed.
# secretsDest: where secret files land ("" = not carried).
`

func (r *exitRun) printPlanTemplate(p *restorePlan, b *restoreBody) error {
	all := true
	if b.AllVolumes != nil {
		all = *b.AllVolumes
	}
	t := restorePlanFile{CaptureID: p.CaptureID, Fresh: b.Fresh, AllVolumes: &all, SecretsDest: b.SecretsDest, Volumes: []restoreVolume{}}
	for _, v := range p.Volumes {
		e := restoreVolume{Set: v.Set, Name: v.Name, Dest: v.Dest, Mode: v.Mode}
		if v.Mode == "skip" || v.Dest == "" {
			e.Dest, e.Mode = "", "skip"
		}
		t.Volumes = append(t.Volumes, e)
	}
	out, err := yaml.Marshal(&t)
	if err != nil {
		return err
	}
	fmt.Fprint(r.e.stdout, strings.ReplaceAll(planTemplateHeader, "<device>", shq(r.arg)))
	_, err = r.e.stdout.Write(out)
	return err
}
