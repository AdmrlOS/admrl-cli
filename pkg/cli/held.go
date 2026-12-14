package cli

// Held actions (customer-held control, specs/customer-held-control.md C-D10):
// a command whose device message the organisation's key set holds for
// approval. The API client turns every held answer into *api.HeldError
// (pkg/api/held.go), so no command reads one as done; held handles it in
// the same invocation. With a usable key on this machine it compares the
// held message with what the command asked for, runs the checks of
// 'approve sign' (checkItem), prints the same outline, asks the same
// question and signs; without one it says the action is held and how to
// approve it.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/spf13/cobra"
)

// Exit codes of a held action.
const (
	exitHeld    = 5 // held for organisation approval and not signed here
	exitPartial = 6 // signed here; the key set needs more signatures
)

// heldPoll is the interval of the wait for a signed item to be sent (tests
// lower it).
var heldPoll = time.Second

// heldFlags are the flags every command that can be held shares.
type heldFlags struct {
	cmd                     *cobra.Command
	yesConfig, noSign, json bool
	keys, out               string
	wait                    time.Duration
	// jsonTo is stdout while --json (bound here) sends everything else to
	// stderr: the only place the held answer's JSON is written.
	jsonTo io.Writer
}

// bindHeld registers the held flags on c, after c's own flags and RunE:
// --yes is shared with a command that already has one. When it adds
// --json, the command's stdout carries nothing but that JSON: its status
// lines go to stderr for the whole run, so no command prints one first.
func (e *Env) bindHeld(c *cobra.Command) *heldFlags {
	hf := &heldFlags{cmd: c}
	fs := c.Flags()
	if fs.Lookup("yes") == nil {
		fs.Bool("yes", false, "do not ask before signing a held action that is exactly what was asked for (not a configuration: --yes-config)")
	}
	fs.BoolVar(&hf.yesConfig, "yes-config", false, "with --yes: also sign a held configuration or release without asking (neither can be compared with the request)")
	fs.BoolVar(&hf.noSign, "no-sign", false, "when held for approval: never sign here, report it (exit 5)")
	fs.StringVar(&hf.keys, "keys", "", "keys `DIR` for signing a held action (default $ADMRL_CONTROL_KEYS, then ~/.admrl-control)")
	fs.StringVar(&hf.out, "approval-out", "", "when held and more signatures are needed: the proposal `FILE` (default ./approval-<item>.proposal.json)")
	fs.DurationVar(&hf.wait, "approve-wait", 30*time.Second, "after signing a held action: how long to wait for it to be sent")
	if fs.Lookup("json") == nil {
		fs.BoolVar(&hf.json, "json", false, "when held for approval: print the answer as JSON (pending_approval); all other output goes to stderr")
		run := c.RunE
		if run == nil {
			panic("bindHeld before RunE: " + c.Use)
		}
		c.RunE = func(cmd *cobra.Command, args []string) error {
			if hf.json {
				hf.jsonTo, e.stdout = e.stdout, e.stderr
				defer func() { e.stdout = hf.jsonTo }()
			}
			return run(cmd, args)
		}
	}
	return hf
}

func (hf *heldFlags) yes() bool {
	v, _ := hf.cmd.Flags().GetBool("yes")
	return v
}

// jsonOut is --json, or -o json on a command that has -o.
func (hf *heldFlags) jsonOut() bool {
	fs := hf.cmd.Flags()
	if f := fs.Lookup("json"); f != nil && f.Value.String() == "true" {
		return true
	}
	f := fs.Lookup("output")
	return f != nil && f.Value.String() == "json"
}

// heldReq is what the command asked for, to compare a held message with.
type heldReq struct {
	what     string            // in words, for the output
	device   string            // the device it acted on
	deviceOf map[string]string // per item id, when items are for several devices
	// config: it changes a configuration, so the held message is a desired
	// bundle Admiral renders, which nothing here can be compared with.
	config bool
	// release: it installs a release (a rollout of an update), so the held
	// message is a release statement of one of components (any when
	// empty); its version is not part of the request.
	release    bool
	components []string
	// match compares a command's operation and parameters; nil with config.
	match func(*checkedItem) []string
}

// compare lists every difference between the checked item and the request.
func (r *heldReq) compare(ci *checkedItem) []string {
	var d []string
	dev := r.device
	if x, ok := r.deviceOf[ci.v.ID]; ok {
		dev = x
	}
	if dev != "" && !strings.EqualFold(ci.v.DeviceID, dev) {
		d = append(d, fmt.Sprintf("device: asked %s, held %s", dev, ci.v.DeviceID))
	}
	bundle := ci.v.Kind == kindBundle && ci.v.SubjectClass == "desired"
	switch {
	case r.release && ci.v.Class != core.ClassRelease:
		d = append(d, fmt.Sprintf("message: asked %s, held a %s %s message", r.what, ci.v.Class, ci.v.SubjectClass))
	case r.release:
		if len(r.components) > 0 && !slices.Contains(r.components, ci.v.SubjectClass) {
			d = append(d, fmt.Sprintf("component: asked %s, held %s", strings.Join(r.components, " or "), ci.v.SubjectClass))
		}
	case ci.v.Class == core.ClassRelease:
		d = append(d, "message: asked "+r.what+", held a release")
	case r.config && !bundle:
		d = append(d, fmt.Sprintf("message: asked a configuration change, held a %s %s message", ci.v.Class, ci.v.SubjectClass))
	case r.config:
	case bundle:
		d = append(d, "message: asked "+r.what+", held a configuration bundle")
	case r.match == nil:
		d = append(d, "message: this command cannot compare a held message with its request")
	default:
		d = append(d, r.match(ci)...)
	}
	return d
}

// matchRollback: device.control rollback of component, expecting version.
func matchRollback(component, expect string) func(*checkedItem) []string {
	return func(ci *checkedItem) []string {
		c, ok := ci.full.(*device.Control)
		if ci.v.SubjectClass != "device.control" || !ok {
			return []string{"message: asked a device.control rollback, held a " + ci.v.SubjectClass + " message"}
		}
		var d []string
		if c.Operation != device.OperationRollback {
			d = append(d, fmt.Sprintf("operation: asked rollback, held %s", c.Operation))
		}
		r := c.Rollback
		if r == nil {
			r = &device.RollbackOptions{}
		}
		if r.Component != component {
			d = append(d, fmt.Sprintf("component: asked %s, held %s", component, orNone(r.Component)))
		}
		if r.ExpectVersion != expect {
			d = append(d, fmt.Sprintf("expected version: asked %s, held %s", orNone(expect), orNone(r.ExpectVersion)))
		}
		if c.WipeOptions != nil || len(c.Options) > 0 {
			d = append(d, "options: asked none, held wipe or other options")
		}
		return d
	}
}

// matchOperation: a command of subject class sc with operation op (lower
// case), the parameters not known here (a rollout's devices).
func matchOperation(sc, op string) func(*checkedItem) []string {
	return func(ci *checkedItem) []string {
		if ci.v.SubjectClass != sc || ci.op != op {
			return []string{fmt.Sprintf("operation: asked %s %s, held %s %s", sc, op, ci.v.SubjectClass, orNone(ci.op))}
		}
		return nil
	}
}

// matchExit: a device exit request with op and, for an arm, the image or
// the restore the command sent.
func matchExit(op string, img *deviceexit.Image, restore *restoreBody, autoConfirm bool) func(*checkedItem) []string {
	return func(ci *checkedItem) []string {
		r, ok := ci.full.(*deviceexit.Request)
		if ci.v.SubjectClass != "exit" || !ok {
			return []string{"message: asked a device exit " + op + ", held a " + ci.v.SubjectClass + " message"}
		}
		var d []string
		diff := func(what, asked, held string) {
			if asked != held {
				d = append(d, fmt.Sprintf("%s: asked %s, held %s", what, orNone(asked), orNone(held)))
			}
		}
		diff("operation", op, r.Op)
		if op != deviceexit.OpArm {
			if r.Image != nil || r.Restore != nil || r.AutoConfirm || r.SecureBoot != nil {
				d = append(d, "parameters: asked none, held an image, restore, confirmation or Secure Boot choice")
			}
			return d
		}
		hi, want := r.Image, img
		switch {
		case (hi == nil) != (want == nil):
			d = append(d, "image: asked "+map[bool]string{true: "an image", false: "a restore"}[want != nil]+", held "+map[bool]string{true: "an image", false: "no image"}[hi != nil])
		case want != nil:
			diff("image URL", want.URL, hi.URL)
			diff("image sha256", want.SHA256, hi.SHA256)
			diff("image size", fmt.Sprint(want.Size), fmt.Sprint(hi.Size))
		}
		if (restore == nil) != (r.Restore == nil) {
			d = append(d, "restore: asked "+map[bool]string{true: "a restore", false: "no restore"}[restore != nil]+", held "+map[bool]string{true: "a restore", false: "no restore"}[r.Restore != nil])
		} else if restore != nil {
			hr := r.Restore
			diff("restore capture", restore.CaptureID, hr.CaptureID)
			diff("restore fresh", fmt.Sprint(restore.Fresh), fmt.Sprint(hr.Fresh))
			diff("restore secrets destination", restore.SecretsDest, hr.SecretsDest)
			diff("restore other volumes", fmt.Sprint(restore.AllVolumes == nil || *restore.AllVolumes), fmt.Sprint(hr.CarryUnlisted()))
			var asked, held []string
			for _, v := range restore.Volumes {
				asked = append(asked, v.Set+"/"+v.Name+"="+v.Dest+":"+v.Mode)
			}
			for _, v := range hr.Volumes {
				held = append(held, v.Set+"/"+v.Name+"="+v.Dest+":"+v.Mode)
			}
			diff("restore volumes", strings.Join(asked, ","), strings.Join(held, ","))
		}
		diff("confirms itself", fmt.Sprint(autoConfirm), fmt.Sprint(r.AutoConfirm))
		if r.SecureBoot != nil {
			d = append(d, "secure boot: asked none, held "+r.SecureBoot.Mode)
		}
		return d
	}
}

// matchBoardTry: a board try of board revision rev for the device.
func matchBoardTry(board string, rev uint32, dev string) func(*checkedItem) []string {
	return func(ci *checkedItem) []string {
		m, ok := ci.full.(*boardTryView)
		if ci.v.SubjectClass != "board.try" || !ok || m.Artifact == nil {
			return []string{"message: asked a board try, held a " + ci.v.SubjectClass + " message"}
		}
		a := m.Artifact
		var d []string
		if a.BoardID != board {
			d = append(d, fmt.Sprintf("board: asked %s, held %s", board, a.BoardID))
		}
		if a.Revision != rev {
			d = append(d, fmt.Sprintf("revision: asked %d, held %d", rev, a.Revision))
		}
		if a.Dev != nil && !slices.ContainsFunc(a.Dev.Devices, func(s string) bool { return strings.EqualFold(s, dev) }) {
			d = append(d, "dev build: for "+strings.Join(a.Dev.Devices, ",")+", not for device "+dev)
		}
		return d
	}
}

// heldOutcome is what became of one held answer, for the exit code.
type heldOutcome int

const (
	heldDone     heldOutcome = iota // signed and uploaded (sent, or approved and not sent yet)
	heldProposal                    // signed here, more signatures needed
	heldWaiting                     // not signed here
)

// heldJSON is the --json answer of a held action.
type heldJSON struct {
	PendingApproval []heldItemJSON `json:"pending_approval"`
	Outcome         string         `json:"outcome"`
	Proposals       []string       `json:"proposals,omitempty"`
	Command         string         `json:"command,omitempty"`
	Reason          string         `json:"reason,omitempty"`
}

type heldItemJSON struct {
	ID       string `json:"id"`
	Control  string `json:"control,omitempty"`
	Class    string `json:"class,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	State    string `json:"state,omitempty"`
	Error    string `json:"error,omitempty"`
}

// held handles err for a command that asked for req: ok false means err is
// not a held answer (nor a refusal of the approval gate) and is the
// command's to handle. Otherwise it returns the command's result.
func (e *Env) held(ctx context.Context, c *api.Client, hf *heldFlags, req *heldReq, err error) (bool, error) {
	if gerr := gateRefusal(err, req.what); gerr != nil {
		return true, gerr
	}
	h, ok := api.AsHeld(err)
	if !ok {
		return false, nil
	}
	return true, e.heldItems(ctx, c, hf, req, h.Items)
}

// gateRefusal explains the approval gate's refusals that carry no item:
// nothing was recorded or sent.
func gateRefusal(err error, what string) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return nil
	}
	code, _ := ae.Data["error_code"].(string)
	switch cmp.Or(code, ae.Code) {
	case "pending_queue_full":
		return fmt.Errorf("%s: not sent: the organisation's queue of items waiting for approval is full, so nothing was recorded. Approve or let pending items expire ('admrl approve list'), then run the command again", what)
	case "approval_check_unavailable":
		return fmt.Errorf("%s: not sent: the organisation approval check is unavailable; run the command again shortly", what)
	case "device_refused_approval":
		reason, _ := ae.Data["reason"].(string)
		return &exitErr{code: exitRefused, err: fmt.Errorf("%s: nothing was done: the device refused the organisation approval it was sent with: %s", what, refusalText(reason))}
	}
	return nil
}

// exitRefused: the device refused the organisation approval a message
// carried (a document write was stored; its push was refused).
const exitRefused = 7

// deviceRefusals says in plain words why a device refused an approval, per
// the agent's reason names (admiral-init internal/orgcontrol).
var deviceRefusals = map[string]string{
	"superseded":        "the device already applied a configuration approved after this one; this approval is older. Approve the newest item again ('admrl approve list --device ID')",
	"replayed":          "the device had already used this approval for this exact command; approve the command again to run it once more",
	"expired":           "the approval had expired when the device checked it (or the device's clock is ahead); approve the item again",
	"scope":             "the delegation that signed the approval does not cover the device's fleet as the device knows it; approve it as a key set signer or under a delegation for that fleet",
	"approval_required": "the device enforces your key set and the message carried no approval it could use; approve the item ('admrl approve list --device ID')",
	"replay_full":       "the device's record of used command approvals is full; it takes new commands again as older approvals expire",
	"replay_store":      "the device cannot write its record of used command approvals (its storage); it refuses commands until that is fixed",
	"control_action":    "the configuration carries a control action, which a configuration approval never covers; send the action as its own command",
	// The approval check itself (admrl-core orgcontrol.Verify), from the
	// device's side: the API table words these for an upload.
	"set_version":       "the approval was signed under a newer key set version than the device holds: it is behind and walks forward when the chain reaches it (on reconnect, a configuration push or its next update check); check with 'admrl control verify', then approve again",
	"malformed":         "the device could not read the approval",
	"no_key_set":        "the device holds no key set",
	"query":             "the device could not tell what the message is (its class or fleet)",
	"content":           "the device could not compute what the message carries, so it cannot match it to the approval",
	"envelope":          "a device taking its first key set needs it in a message that passed the signed-envelope check",
	"release_required":  "the device enforces your key set and the update operation carried no release statement; approve the release ('admrl approve list --device ID')",
	"below_floor":       "the release's sequence is below the newest one the device has installed for that component (no downgrade)",
	"floor_store":       "the device cannot read or write its record of installed release sequences (its storage); it refuses updates until that is fixed",
	"store":             "the device cannot read or write its key set storage",
	"version":           "the key set the device was sent does not continue the version it holds",
	"previous":          "the key set the device was sent has fewer signatures of the device's current set than its threshold",
	"seal_missing":      "a sealed secret file the configuration names was not delivered with it",
	"seal_open_failed":  "a sealed secret file does not open with the device's seal key",
	"seal_unapproved":   "a sealed secret file is not the one the approval covers",
	"seal_key_mismatch": "the sealed files were made for another seal key than this device's; re-seal them for this device",
}

// deviceRefused is the device's reason of a 409 device_refused_approval
// answer, or "".
func deviceRefused(err error) string {
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Status != http.StatusConflict {
		return ""
	}
	if code, _ := ae.Data["error_code"].(string); cmp.Or(code, ae.Code) != "device_refused_approval" {
		return ""
	}
	reason, _ := ae.Data["reason"].(string)
	return orDefault(strings.TrimSpace(reason), "unknown")
}

// refusalText is the device's reason in plain words: its own name first,
// an unknown reason as it is.
func refusalText(reason string) string {
	reason = strings.TrimSpace(reason)
	if m, ok := deviceRefusals[reason]; ok {
		return reason + ": " + m
	}
	if m, ok := approveRefusals[reason]; ok {
		return reason + ": " + m
	}
	return inert(orDefault(reason, "no reason given"))
}

// heldItems handles the pending items refs (none: a document write whose
// push is held, looked up for req.device).
func (e *Env) heldItems(ctx context.Context, c *api.Client, hf *heldFlags, req *heldReq, refs []api.PendingRef) error {
	if e.jsonOK(hf) {
		// Everything for people goes to stderr; stdout carries the JSON.
		cp := *e
		cp.stdout = e.stderr
		out := &heldJSON{}
		err := cp.heldRun(ctx, c, hf, req, refs, out)
		if out.PendingApproval == nil {
			out.PendingApproval = []heldItemJSON{}
		}
		w := e.stdout
		if hf.jsonTo != nil {
			w = hf.jsonTo
		}
		if werr := writeJSON(w, out); werr != nil {
			return werr
		}
		return err
	}
	return e.heldRun(ctx, c, hf, req, refs, &heldJSON{})
}

func (e *Env) jsonOK(hf *heldFlags) bool { return hf != nil && hf.jsonOut() }

// heldRun groups the items by key set and handles each group.
func (e *Env) heldRun(ctx context.Context, c *api.Client, hf *heldFlags, req *heldReq, refs []api.PendingRef, out *heldJSON) error {
	keys, kerr := e.controlKeys(hf.keys, false)
	if len(refs) == 0 {
		refs = e.findHeld(ctx, c, keys, req.device)
	}
	if len(refs) == 0 {
		fmt.Fprintf(e.stdout, "Held for organisation approval: %s was stored; its push to the device waits for an approval of your key set.\n", req.what)
		cmd := e.name() + " approve list"
		if req.device != "" {
			cmd += " --device " + req.device
		}
		fmt.Fprintf(e.stdout, "Find the item: %s\n", cmd)
		out.Outcome, out.Command = "held", cmd
		return errSilent{code: exitHeld}
	}
	var order []string
	groups := map[string][]api.PendingRef{}
	for _, r := range refs {
		if r.Control == "" { // a rollout row stored before rows named the key set
			r.Control = strings.ToLower(c.OrgID)
		}
		if _, ok := groups[r.Control]; !ok {
			order = append(order, r.Control)
		}
		groups[r.Control] = append(groups[r.Control], r)
	}
	worst := heldDone
	var firstErr error
	for _, ctl := range order {
		o, err := e.heldGroup(ctx, c, hf, req, keys, kerr, ctl, groups[ctl], out)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		worst = max(worst, o)
	}
	switch {
	case firstErr != nil:
		out.Outcome = orDefault(out.Outcome, "refused")
		return firstErr
	case worst == heldWaiting:
		out.Outcome = "held"
		return errSilent{code: exitHeld}
	case worst == heldProposal:
		out.Outcome = "signed_more_needed"
		return errSilent{code: exitPartial}
	}
	out.Outcome = orDefault(out.Outcome, "approved")
	return nil
}

// findHeld looks up the pending config items of dev when the answer named
// none: under the organisation's default key set and every key set this
// machine holds a chain of.
func (e *Env) findHeld(ctx context.Context, c *api.Client, keys, dev string) []api.PendingRef {
	if dev == "" {
		return nil
	}
	org := strings.ToLower(c.OrgID)
	ctls := []string{org}
	if keys != "" {
		ents, _ := os.ReadDir(filepath.Join(keys, "chains", org))
		for _, en := range ents {
			if en.IsDir() && en.Name() != "default" && controlNameRe.MatchString(en.Name()) {
				ctls = append(ctls, org+":"+en.Name())
			}
		}
	}
	var out []api.PendingRef
	for _, ctl := range ctls {
		items, _, err := listPending(ctx, c, ctl, url.Values{"device": {dev}, "state": {"pending"}, "class": {core.ClassConfig}}, 1)
		if err != nil {
			continue // no such key set, or not readable: nothing found there
		}
		for _, v := range items {
			if v.Kind == kindBundle && v.SubjectClass == "desired" {
				out = append(out, api.PendingRef{ID: v.ID, Control: ctl, Class: v.Class})
			}
		}
	}
	return out
}

// heldGroup handles the items of one key set.
func (e *Env) heldGroup(ctx context.Context, c *api.Client, hf *heldFlags, req *heldReq, keys string, kerr error, ctl string, refs []api.PendingRef, out *heldJSON) (heldOutcome, error) {
	_, name := splitControl(ctl)
	ids := make([]string, len(refs))
	base := len(out.PendingApproval)
	for i, r := range refs {
		if r.Class == "" { // a rollout row names no class: the item does
			if v, err := getPending(ctx, c, ctl, r.ID); err == nil {
				refs[i].Class = v.Class
			}
		}
		ids[i] = r.ID
		out.PendingApproval = append(out.PendingApproval, heldItemJSON{ID: r.ID, Control: r.Control, Class: refs[i].Class})
	}
	js := out.PendingApproval[base:]
	approveCmd := fmt.Sprintf("%s approve sign %s --name %s", e.name(), strings.Join(ids, " "), name)
	fmt.Fprintf(e.stdout, "Held for organisation approval: %s\n", req.what)
	for _, r := range refs {
		writeRow(e.stdout, "item", r.ID)
		writeRow(e.stdout, "key set", name)
		writeRow(e.stdout, "class", orDefault(r.Class, "not known (the item could not be read)"))
	}
	notSigned := func(why string) (heldOutcome, error) {
		if why != "" {
			writeRow(e.stdout, "not signed", why)
		}
		fmt.Fprintf(e.stdout, "Approve it with: %s\n", approveCmd)
		out.Command, out.Reason = approveCmd, why
		return heldWaiting, nil
	}
	// The control id comes from the API: it must be one of this
	// organisation's (the keys and chains are filed under it).
	if want, err := controlID(c.OrgID, name); err != nil || want != ctl {
		return notSigned("the answer names key set " + inert(ctl) + ", which is not one of this organisation's")
	}
	switch {
	case hf.noSign:
		return notSigned("")
	case kerr != nil:
		return notSigned("keys directory: " + kerr.Error())
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, false)
	if err != nil {
		_, _ = notSigned("")
		return heldWaiting, err
	}
	if lc.set == nil {
		return notSigned("this machine holds no verified chain of key set " + name)
	}
	kids, err := signerKIDs(keys)
	if err != nil || len(kids) == 0 {
		return notSigned("no signer key in " + keys)
	}
	cis := make([]*checkedItem, len(ids))
	for i, id := range ids {
		v, err := getPending(ctx, c, ctl, id)
		if err != nil {
			_, _ = notSigned("")
			return heldWaiting, err
		}
		cis[i] = checkItemAt(v, ctl, c.BaseURL)
		js[i].DeviceID = v.DeviceID
	}
	a, why, err := e.heldApprover(ctx, c, keys, kids, lc, cis)
	if err != nil {
		_, _ = notSigned("")
		return heldWaiting, err
	}
	if a == nil {
		return notSigned(why)
	}
	return e.heldSign(ctx, hf, req, a, cis, approveCmd, out, js)
}

// heldApprover picks the key here that can approve every item now: a
// signer of a threshold-1 key set, else a delegate whose verified
// delegation covers each item's class and fleet now, else a signer of a
// higher threshold (who writes a proposal). nil and the reason when none.
func (e *Env) heldApprover(ctx context.Context, c *api.Client, keys string, kids []string, lc *localChain, cis []*checkedItem) (*approver, string, error) {
	var signer *approver
	var dels []delegationView
	listed := false
	now := e.now()
	for _, kid := range kids {
		key, err := readSignerKey(keys, kid)
		if err != nil {
			return nil, "", err
		}
		a := &approver{e: e, c: c, keys: keys, ctl: lc.ctl, lc: lc, key: key}
		if a.isSigner() {
			if lc.set.Threshold == 1 {
				return a, "", nil
			}
			if signer == nil {
				signer = a
			}
			continue
		}
		if !listed {
			if err := ctlDo(ctx, c, http.MethodGet, setPath(lc.ctl)+"/delegations", nil, nil, &dels); err != nil {
				return nil, "", controlAPIError(err, "list the delegations of "+lc.ctl)
			}
			listed = true
		}
		for _, v := range dels {
			if v.Delegate != kid || !now.Before(v.NotAfter) || lc.set.Revoked(v.ID) {
				continue
			}
			if a.useDelegation(ctx, v.ID) != nil {
				continue // not valid against the local chain, or not this key's
			}
			if !slices.ContainsFunc(cis, func(ci *checkedItem) bool {
				return ci.ok() && a.deleg.Covers(ci.v.Class, ci.fleet, now, true) != nil
			}) {
				return a, "", nil
			}
		}
	}
	if signer != nil {
		return signer, "", nil
	}
	_, name := splitControl(lc.ctl)
	return nil, fmt.Sprintf("no key in %s is a signer of key set %s version %d or the delegate of a delegation that covers it now", keys, name, lc.set.Version), nil
}

// heldSign compares, checks, shows, asks and signs.
func (e *Env) heldSign(ctx context.Context, hf *heldFlags, req *heldReq, a *approver, cis []*checkedItem, approveCmd string, out *heldJSON, js []heldItemJSON) (heldOutcome, error) {
	w := e.stdout
	fmt.Fprintf(w, "\nSigning as %s\n\n", a.role())
	// The request check comes first: a held message that is not what
	// this command asked for is never signed, whatever else it is.
	var differ bool
	for _, ci := range cis {
		if !ci.ok() {
			continue
		}
		if d := req.compare(ci); len(d) > 0 {
			differ = true
			fmt.Fprintf(w, "Item %s is not what this command asked for:\n", inert(ci.v.ID))
			writeRow(w, "asked", req.what)
			for i, l := range ci.lines {
				writeRow(w, map[bool]string{true: "held"}[i == 0], l)
			}
			for _, x := range d {
				writeRow(w, "differs", x)
			}
			fmt.Fprintln(w)
		}
	}
	if differ {
		out.Outcome = "mismatch"
		return heldWaiting, errors.New("the held message is not what this command asked for: nothing was signed. Report it; see it with 'admrl approve show ID'")
	}
	var refused []string
	bundles, releases := 0, 0
	for _, ci := range cis {
		fmt.Fprint(w, itemText(ci))
		if r := a.refuse(ci); r != "" {
			writeRow(w, "NOT SIGNED", r)
			refused = append(refused, r)
		} else if ci.v.Class == core.ClassRelease {
			releases++
		} else if ci.v.Kind == kindBundle {
			bundles++
			for _, l := range e.earlierBundle(ctx, a.c, a.lc, ci) {
				fmt.Fprintf(w, "  %s\n", inert(l))
			}
		}
		fmt.Fprintln(w)
	}
	if len(refused) > 0 {
		for _, ci := range cis {
			if len(ci.problems) > 0 {
				out.Outcome = "mismatch"
				return heldWaiting, errors.New("the held item's bytes do not match what the API says about it: nothing was signed. Do not approve it; report it")
			}
		}
		fmt.Fprintf(w, "Approve it with: %s\n", approveCmd)
		out.Command, out.Reason = approveCmd, strings.Join(refused, "; ")
		return heldWaiting, nil
	}
	if bundles > 0 {
		fmt.Fprintln(w, "A configuration is rendered by Admiral: it cannot be compared with your request, so the outline and the earlier-bundle comparison above are the check.")
	}
	if releases > 0 {
		fmt.Fprintln(w, "A release is checked against Admiral's signatures and the release keys compiled into this admrl, not against your request: check its version and files above.")
	}
	byClass := map[string][]*checkedItem{}
	ttls := map[string]time.Duration{}
	var parts []string
	for _, ci := range cis {
		byClass[ci.v.Class] = append(byClass[ci.v.Class], ci)
	}
	batches := 0
	for _, cl := range sortedKeys(byClass) {
		ttls[cl] = (*approvePolicy)(nil).ttlFor(cl)
		parts = append(parts, fmt.Sprintf("%d %s (valid %s)", len(byClass[cl]), cl, ttls[cl]))
		batches += (len(byClass[cl]) + core.MaxTreeLeaves - 1) / core.MaxTreeLeaves
	}
	proposals := a.deleg == nil && a.lc.set.Threshold > 1
	if proposals && hf.out != "" && batches > 1 {
		return heldWaiting, usageErr("--approval-out names one proposal, but this signs %d statements: drop --approval-out", batches)
	}
	fmt.Fprintln(w, outlineNote(e.name()))
	fmt.Fprintf(w, "Approve %s as %s?\n", strings.Join(parts, " and "), a.key.KID())
	// --yes stands for the confirmation only where the held message was
	// compared with the request; a configuration or a release also needs
	// --yes-config.
	if !hf.yes() || (bundles+releases > 0 && !hf.yesConfig) {
		if err := e.confirmYes(ctx); err != nil {
			out.Outcome = "not_confirmed"
			fmt.Fprintf(w, "Approve it later with: %s\n", approveCmd)
			if ctx.Err() != nil {
				return heldWaiting, err
			}
			return heldWaiting, &exitErr{code: exitHeld, err: err} // still held
		}
	}
	files, err := e.signBatches(ctx, a, byClass, ttls, proposals, func(ci *checkedItem) string {
		if hf.out != "" {
			return hf.out
		}
		return "approval-" + ci.v.ID + ".proposal.json"
	})
	if err != nil {
		return heldWaiting, err
	}
	if proposals {
		org, name := splitControl(a.ctl)
		for _, f := range files {
			cmd := fmt.Sprintf("%s approve sign %s --org %s", e.name(), f, org)
			fmt.Fprintf(w, "Signed here; key set %s needs %d signatures. The next signer runs: %s\n", name, a.lc.set.Threshold, cmd)
			out.Command = cmd
		}
		out.Proposals = files
		return heldProposal, nil
	}
	return e.awaitSent(ctx, a, hf.wait, cis, out, js)
}

// uploadJournaled uploads again the journaled statements of items in
// byClass and removes those items from it.
func (e *Env) uploadJournaled(ctx context.Context, a *approver, j *journal, byClass map[string][]*checkedItem) error {
	now := e.now()
	for cl, cis := range byClass {
		var keep []*checkedItem
		for _, ci := range cis {
			en := j.live(ci.v.ID, now)
			if en == nil || (en.DelegationID != "" && (a.deleg == nil || a.deleg.ID != en.DelegationID)) {
				keep = append(keep, ci)
				continue
			}
			var refs []leafRef
			for _, it := range en.Items {
				if it.ID != ci.v.ID {
					continue
				}
				content, err := hex32(it.ContentHash)
				if err != nil {
					return fmt.Errorf("journal %s: %w", j.path, err)
				}
				refs = append(refs, leafRef{ID: it.ID, DeviceID: it.DeviceID, FleetID: it.FleetID, SubjectClass: it.SubjectClass, Content: content, Index: it.LeafIndex, Path: it.Path})
			}
			fmt.Fprintf(e.stdout, "Item %s was signed on this machine before: uploading that approval again (not signed twice).\n", inert(ci.v.ID))
			if err := e.uploadAndReport(ctx, a, en.Class, en.Statement, en.Signatures, refs); err != nil {
				return err
			}
		}
		if len(keep) == 0 {
			delete(byClass, cl)
		} else {
			byClass[cl] = keep
		}
	}
	return nil
}

// awaitSent waits up to wait for every signed item to be sent or to fail,
// and prints what became of each.
func (e *Env) awaitSent(ctx context.Context, a *approver, wait time.Duration, cis []*checkedItem, out *heldJSON, js []heldItemJSON) (heldOutcome, error) {
	deadline := time.Now().Add(wait)
	final := map[string]*pendingView{}
	for {
		for _, ci := range cis {
			if final[ci.v.ID] != nil {
				continue
			}
			v, err := getPending(ctx, a.c, a.ctl, ci.v.ID)
			if err == nil && v.State != "pending" && v.State != "approved" {
				final[ci.v.ID] = v
			}
		}
		if len(final) == len(cis) || !time.Now().Before(deadline) {
			break
		}
		if !sleepCtx(ctx, heldPoll) {
			return heldDone, ctx.Err()
		}
	}
	failed, sent := 0, 0
	for i, ci := range cis {
		v := final[ci.v.ID]
		j := &js[i]
		switch {
		case v == nil:
			j.State = "approved"
			fmt.Fprintf(e.stdout, "Item %s: approved, not sent yet after %s; it is sent when the device is reached. Follow it with '%s approve status %s'.\n",
				inert(ci.v.ID), wait, e.name(), inert(ci.v.ID))
		case v.State == "sent":
			sent++
			j.State = "sent"
			fmt.Fprintf(e.stdout, "Item %s: sent to device %s.\n", inert(ci.v.ID), inert(ci.v.DeviceID))
		case v.State == "withdrawn":
			failed++
			j.State = v.State
			fmt.Fprintf(e.stdout, "Item %s: withdrawn: it will never be sent.\n", inert(ci.v.ID))
		default:
			failed++
			j.State, j.Error = v.State, v.Error
			fmt.Fprintf(e.stdout, "Item %s: %s", inert(ci.v.ID), inert(v.State))
			if v.Error != "" {
				fmt.Fprintf(e.stdout, ": %s", inert(v.Error))
			}
			fmt.Fprintln(e.stdout)
		}
	}
	if failed > 0 {
		out.Outcome = "failed"
		return heldDone, fmt.Errorf("%d approved item(s) did not reach the device", failed)
	}
	out.Outcome = map[bool]string{true: "sent", false: "approved"}[sent == len(cis)]
	return heldDone, nil
}
