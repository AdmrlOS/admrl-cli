package cli

// admrl approve: approve the config and command items the API holds for an
// organisation that controls its devices with its own keys
// (specs/customer-held-control.md C4, C-D10, C-D18, C-D21). For each item
// the CLI fetches the bytes, decodes and hashes them itself
// (approve_check.go) and signs only what it computed; the API's summary is
// never shown as fact. Before an upload every item's approval header is
// verified here, against the local verified key set, as a device would.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/spf13/cobra"
)

const approveLong = `Approve the config, command, release, trust and session items Admiral holds for
devices whose fleet follows a key set ('admrl control'). Each item is fetched as the exact bytes the
device would get; the CLI decodes and hashes them itself, shows what they do and
signs only that. What the API says about an item is checked against the bytes; a
mismatch is shown and the item is never signed. A release statement is signed
only when Admiral's signatures verify against the release keys compiled into
this admrl for the API's environment (production or staging). A trust item is
the trust material of a device's onboard or renew reply, compared with the last
one this machine approved for the device; a session item is the signed grant of
a session someone asked to open, and its approval never outlives the grant.

Sign as a signer of the key set (threshold 1 uploads at once; a higher threshold
writes a proposal file that the other signers check and sign), or as a delegate
under a delegation. 'watch' is the unattended signer: it signs what a policy file
allows. Keys live in ~/.admrl-control (--keys or ADMRL_CONTROL_KEYS).`

// watchMinInterval is the shortest --interval (tests lower it).
var watchMinInterval = time.Second

// watchMaxPolls stops 'approve watch' after this many polls (tests only;
// 0 runs until interrupted).
var watchMaxPolls int

// watchAfterPoll, when set, sees the watcher after each poll (tests only).
var watchAfterPoll func(*watcher)

func (e *Env) approveGroup() *cobra.Command {
	var keys string

	var lf approveListFlags
	list := &cobra.Command{
		Use:   "list [--name NAME] [--class " + strings.Join(approveClasses, "|") + "] [--device D] [--fleet F] [--state S] [--json]",
		Short: "list the items waiting for approval",
		Long: lines("Lists the items of the key set (default state pending), newest first, as the API reports",
			"them. Use 'show' to see what an item does: it checks the item's bytes."),
		Example: lines("  admrl approve list", "  admrl approve list --class command --device edge-1", "  admrl approve list --state sent --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.approveList(cmd.Context(), keys, &lf) },
	}
	lf.df.bind(list.Flags(), flagsDoc)
	nameFlag(list, &lf.name)
	list.Flags().StringVar(&lf.class, "class", "", orList(approveClasses))
	list.Flags().StringVar(&lf.device, "device", "", "device `name or id`")
	list.Flags().StringVar(&lf.fleet, "fleet", "", "fleet `name or id`")
	list.Flags().StringVar(&lf.state, "state", "pending", "pending, approved, sent, failed, expired, superseded or withdrawn")
	list.Flags().BoolVar(&lf.json, "json", false, "print JSON")
	enum(list, "class", approveClasses...)
	enum(list, "state", itemStates...)

	var sf ctlReadFlags
	var showFull bool
	show := &cobra.Command{
		Use:   "show ITEM [--name NAME] [--full] [--json]",
		Short: "check an item's bytes and show what it does",
		Long: lines("Fetches the item's bytes, recomputes its content hash and leaf, decodes it and shows in",
			"plain words what it does. A difference from what the API says is shown as MISMATCH and",
			"exits 1. For a desired bundle, the outline is compared with the device's last approved one.",
			"--full adds the complete decoded message (JSON): every field the approval covers."),
		Example: lines("  admrl approve show 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b", "  admrl approve show 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b --full",
			"  admrl approve show 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b --json"),
		Args: posArgs(1, 1, "item"),
		RunE: func(cmd *cobra.Command, a []string) error {
			return e.approveShow(cmd.Context(), keys, &sf, showFull, a[0])
		},
	}
	sf.bind(show)
	show.Flags().BoolVar(&showFull, "full", false, "also print the complete decoded message")

	var gf approveSignFlags
	sign := &cobra.Command{
		Use:   "sign ITEM...|--all|PROPOSAL [--kid KID] [--delegation ID] [--ttl D] [--policy FILE [--yes]] [--out FILE]",
		Short: "check items and sign one approval for them",
		Long: lines("Shows each item as 'show' does, asks once (type yes) and signs one statement per class over",
			"the items that passed. As a delegate (--delegation, or found by --kid) or as the signer of a",
			"threshold-1 key set it uploads at once, journaled as 'watch' does: an approval that failed to",
			"upload is uploaded again by the next run, never signed twice. With a higher threshold it",
			"writes a proposal file.",
			"Given a PROPOSAL file it checks every item against bytes it fetches itself and adds this",
			"machine's signature. --ttl sets the approval's lifetime (default 30m for commands, 7 days",
			"for config, 30 days for releases; at most 1 hour, 30 days and 1 year). A release is signed",
			"only when Admiral's signatures verify against the release keys compiled into this admrl,",
			"and never below the newest sequence this machine approved for its component and fleet.",
			"--yes skips the question only with --policy."),
		Example: lines("  admrl approve sign 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b",
			"  admrl approve sign --all --class command --device edge-1 --kid alice",
			"  admrl approve sign --all --policy ci-policy.json --yes --delegation 0123456789abcdef0123456789abcdef",
			"  admrl approve sign default-approval-command-1a2b3c4d.proposal.json --kid bob"),
		Args: posArgs(0, -1),
		RunE: func(cmd *cobra.Command, a []string) error { return e.approveSign(cmd.Context(), keys, &gf, a) },
	}
	gf.df.bind(sign.Flags(), flagsDoc)
	nameFlag(sign, &gf.name)
	sign.Flags().BoolVar(&gf.all, "all", false, "every pending item that matches --class, --device and --fleet")
	sign.Flags().StringVar(&gf.class, "class", "", "with --all: "+orList(approveClasses))
	sign.Flags().StringVar(&gf.device, "device", "", "with --all: device `name or id`")
	sign.Flags().StringVar(&gf.fleet, "fleet", "", "with --all: fleet `name or id`")
	sign.Flags().StringVar(&gf.kid, "kid", "", "signer key to sign with (default: the only one here)")
	sign.Flags().StringVar(&gf.delegation, "delegation", "", "sign as the delegate of delegation `ID`")
	sign.Flags().DurationVar(&gf.ttl, "ttl", 0, "approval lifetime (default 30m for commands, 168h for config, 720h for releases)")
	sign.Flags().StringVar(&gf.policy, "policy", "", "also refuse what policy `FILE` does not allow")
	sign.Flags().BoolVar(&gf.yes, "yes", false, "do not ask (only with --policy)")
	sign.Flags().StringVar(&gf.out, "out", "", "proposal `FILE` when the threshold is above 1")
	enum(sign, "class", approveClasses...)

	var subDF docFlags
	submit := &cobra.Command{
		Use:   "submit PROPOSAL",
		Short: "verify a signed approval proposal and upload it",
		Long: lines("Checks on this machine that the approval proposal has the key set's threshold of",
			"signatures and that every item's approval verifies as a device would verify it, then",
			"uploads the items that verify."),
		Example: "  admrl approve submit default-approval-command-1a2b3c4d.proposal.json",
		Args:    posArgs(1, 1, "proposal"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.approveSubmit(cmd.Context(), keys, &subDF, a[0]) },
	}
	subDF.bind(submit.Flags(), flagsDoc)

	var wf approveWatchFlags
	watch := &cobra.Command{
		Use:   "watch --policy FILE [--name NAME] [--kid KID] [--delegation ID] [--interval D]",
		Short: "sign what a policy allows, unattended",
		Long: lines("Polls the pending items every --interval (default 15s), checks each as 'show' does, signs",
			"what the policy file allows and uploads it, and logs one line per item. It signs as a",
			"delegate or as the signer of a threshold-1 key set. A journal in the keys directory",
			"records what it signed, so a restart uploads the same approval again rather than signing",
			"twice. API errors are retried with backoff; a key set history that does not follow the",
			"local chain, or a key or permission problem, stops it with exit 1."),
		Example: lines("  admrl approve watch --policy ci-policy.json --kid ci-signer", "  admrl approve watch --policy ops.json --delegation 0123456789abcdef0123456789abcdef --interval 1m"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.approveWatch(cmd.Context(), keys, &wf) },
	}
	wf.df.bind(watch.Flags(), flagsDoc)
	nameFlag(watch, &wf.name)
	watch.Flags().StringVar(&wf.policy, "policy", "", "policy `FILE` (required)")
	watch.Flags().StringVar(&wf.kid, "kid", "", "signer key to sign with (default: the only one here)")
	watch.Flags().StringVar(&wf.delegation, "delegation", "", "sign as the delegate of delegation `ID`")
	watch.Flags().DurationVar(&wf.interval, "interval", 15*time.Second, "time between polls")

	var stf ctlReadFlags
	status := &cobra.Command{
		Use:   "status ITEM|APPROVAL [--name NAME] [--json]",
		Short: "show what became of an item or an approval",
		Long: lines("For an item: its state after approval (approved, sent, failed with the device's error,",
			"superseded, expired). For an approval: its statement, signers and the items it covers."),
		Example: lines("  admrl approve status 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b", "  admrl approve status 7d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6 --json"),
		Args:    posArgs(1, 1, "id"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.approveStatus(cmd.Context(), keys, &stf, a[0]) },
	}
	stf.bind(status)

	var wdf ctlReadFlags
	withdraw := &cobra.Command{
		Use:   "withdraw ITEM [--name NAME]",
		Short: "withdraw a pending item so it is never approved or sent",
		Long: lines("Shows the item as the API reports it and asks you to type its id. A withdrawn item is",
			"final: it cannot be approved, it is never sent, and an approval uploaded later skips it.",
			"Nothing happens on the device. Needs the right to change what the device runs."),
		Example: "  admrl approve withdraw 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b",
		Args:    posArgs(1, 1, "item"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.approveWithdraw(cmd.Context(), keys, &wdf, a[0]) },
	}
	wdf.df.bind(withdraw.Flags(), flagsDoc)
	nameFlag(withdraw, &wdf.name)

	g := group("approve", "approve pending config, command, release, trust and session items with your keys", approveLong,
		lines("  admrl approve list",
			"  admrl approve show 0c5e4b1a-1f2d-4e5f-8a9b-0c1d2e3f4a5b",
			"  admrl approve sign --all --class command",
			"  admrl approve watch --policy ci-policy.json"), list, show, sign, submit, watch, status, withdraw)
	g.PersistentFlags().StringVar(&keys, "keys", "", "keys `DIR` (default $ADMRL_CONTROL_KEYS, then ~/.admrl-control)")
	return g
}

var approveClasses = []string{core.ClassConfig, core.ClassCommand, core.ClassRelease, core.ClassTrust, core.ClassSession}

// orList writes "a, b or c": the one rendering of approveClasses in usage, help and errors.
func orList(v []string) string {
	if len(v) < 2 {
		return strings.Join(v, "")
	}
	return strings.Join(v[:len(v)-1], ", ") + " or " + v[len(v)-1]
}

var itemStates = []string{"pending", "approved", "sent", "failed", "expired", "superseded", "withdrawn"}

type approveListFlags struct {
	df                                docFlags
	name, class, device, fleet, state string
	json                              bool
}

type approveSignFlags struct {
	df                                 docFlags
	name, kid, delegation, policy, out string
	class, device, fleet               string
	ttl                                time.Duration
	all, yes                           bool
}

type approveWatchFlags struct {
	df                            docFlags
	name, kid, delegation, policy string
	interval                      time.Duration
}

// ---- API ----

func pendingPath(ctl string) string { return setPath(ctl) + "/pending" }

type pendingPage struct {
	Items      []pendingView `json:"items"`
	Pagination struct {
		Page       int   `json:"page"`
		Limit      int   `json:"limit"`
		Total      int64 `json:"total"`
		TotalPages int64 `json:"totalPages"`
	} `json:"pagination"`
}

// listPending reads up to maxPages pages of 200 items.
func listPending(ctx context.Context, c *api.Client, ctl string, q url.Values, maxPages int) ([]pendingView, int64, error) {
	var out []pendingView
	var total int64
	for page := 1; page <= maxPages; page++ {
		qq := url.Values{}
		for k, v := range q {
			qq[k] = v
		}
		qq.Set("page", strconv.Itoa(page))
		qq.Set("limit", "200")
		var p pendingPage
		if err := ctlDo(ctx, c, http.MethodGet, pendingPath(ctl), qq, nil, &p); err != nil {
			return nil, 0, approveAPIError(err, "list the pending items of "+ctl)
		}
		out = append(out, p.Items...)
		total = p.Pagination.Total
		if int64(page) >= p.Pagination.TotalPages || len(p.Items) == 0 {
			break
		}
	}
	return out, total, nil
}

func getPending(ctx context.Context, c *api.Client, ctl, id string) (*pendingView, error) {
	var v pendingView
	if err := ctlDo(ctx, c, http.MethodGet, pendingPath(ctl)+"/"+url.PathEscape(id), nil, nil, &v); err != nil {
		return nil, approveAPIError(err, "read pending item "+id)
	}
	if !strings.EqualFold(v.ID, id) {
		return nil, fmt.Errorf("asked for pending item %s, the API answered %s", id, v.ID)
	}
	return &v, nil
}

type approvalUpload struct {
	Statement    []byte          `json:"statement"`
	Signatures   []sigverify.Sig `json:"signatures"`
	DelegationID string          `json:"delegation_id,omitempty"`
	TreeSize     uint64          `json:"tree_size"`
	Items        []uploadItem    `json:"items"`
}

type uploadItem struct {
	ID        string   `json:"id"`
	LeafIndex uint64   `json:"leaf_index"`
	Path      [][]byte `json:"path"`
}

type approvalView struct {
	ID            string          `json:"id"`
	ControlID     string          `json:"control_id"`
	Class         string          `json:"class"`
	StatementHash string          `json:"statement_hash"`
	DelegationID  string          `json:"delegation_id,omitempty"`
	Signers       []string        `json:"signers"`
	TreeSize      uint64          `json:"tree_size"`
	Issued        time.Time       `json:"issued"`
	ExpiresAt     time.Time       `json:"expires_at"`
	CreatedAt     time.Time       `json:"created_at"`
	Statement     []byte          `json:"statement,omitempty"`
	Signatures    []sigverify.Sig `json:"signatures,omitempty"`
	Items         []struct {
		ItemID       string    `json:"item_id,omitempty"`
		DeviceID     string    `json:"device_id"`
		SubjectClass string    `json:"subject_class"`
		ContentHash  string    `json:"content_hash"`
		Leaf         string    `json:"leaf"`
		LeafIndex    uint64    `json:"leaf_index"`
		ExpiresAt    time.Time `json:"expires_at"`
		Used         bool      `json:"used"`
		State        string    `json:"state,omitempty"`
		Path         [][]byte  `json:"path,omitempty"`
	} `json:"items,omitempty"`
}

// approveRefusals explains the API's 422 error_code values for an upload.
var approveRefusals = map[string]string{
	"threshold":            "the statement has fewer signatures than the key set's threshold",
	"proof":                "an inclusion proof does not lead to the statement's root",
	"class":                "an item's class is not the statement's class",
	"expired":              "the statement has expired",
	"not_yet":              "the statement is not valid yet: check this machine's clock",
	"lifetime":             "the statement's lifetime is over its class maximum",
	"delegate":             "the delegate's signature does not verify",
	"delegation_class":     "the delegation does not cover this class",
	"scope":                "the item's fleet is not in the delegation's scope",
	"delegation_expired":   "the delegation has expired",
	"delegation_not_yet":   "the delegation is not valid yet: check this machine's clock",
	"item":                 "the API knows no such pending item, or the device is not in the organisation",
	"delegation_id":        "the API holds no delegation with that id",
	"org":                  "the statement names another key set",
	"set_version":          "the statement names a key set version the API does not hold",
	"revoked":              "the delegation is revoked by the newest key set",
	"delegation_threshold": "the delegation has fewer signatures than the key set's threshold",
	"malformed":            "the API could not read it",
}

func approveAPIError(err error, what string) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity {
		code, _ := ae.Data["error_code"].(string)
		m, ok := approveRefusals[code]
		if !ok {
			m = ae.Message
		}
		// renamedError keeps the *api.Error for callers (the watcher logs a 422
		// and goes on); the API's words are made inert.
		if i, ok := ae.Data["item"].(float64); ok {
			return renamedError{err, fmt.Sprintf("%s: refused (%s) at item %d: %s", what, inert(code), int(i), inert(m))}
		}
		return renamedError{err, fmt.Sprintf("%s: refused (%s): %s", what, inert(code), inert(m))}
	}
	return controlAPIError(err, what)
}

// ---- the signer ----

// approver is who signs: a key on this machine, the verified key set and,
// for a delegate, its verified delegation.
type approver struct {
	e         *Env
	c         *api.Client
	keys, ctl string
	lc        *localChain
	key       *core.PrivateKey
	deleg     *core.Delegation       // nil: a key set signer
	delegSD   *core.SignedDelegation // the delegation as headers carry it
	policy    *approvePolicy
}

// newApprover verifies the local chain first (taking the API's first copy
// with the loud note when this machine holds none), loads the key and
// settles who it signs as.
func (e *Env) newApprover(ctx context.Context, df *docFlags, keysFlag, name, kid, delegID string) (*approver, error) {
	c, keys, ctl, err := e.controlSetup(df, keysFlag, name)
	if err != nil {
		return nil, err
	}
	a := &approver{e: e, c: c, keys: keys, ctl: ctl}
	if a.key, err = loadKey(keys, kid); err != nil {
		return nil, err
	}
	if err := a.refresh(ctx, delegID); err != nil {
		return nil, err
	}
	return a, nil
}

func loadKey(keys, kid string) (*core.PrivateKey, error) {
	if kid == "" {
		kids, err := signerKIDs(keys)
		if err != nil {
			return nil, err
		}
		if len(kids) != 1 {
			return nil, usageErr("%d signer keys in %s: name one with --kid", len(kids), keys)
		}
		kid = kids[0]
	}
	return readSignerKey(keys, kid)
}

// refresh brings the chain up to date and settles the role again: a key
// set change may have removed the signer or revoked the delegation.
func (a *approver) refresh(ctx context.Context, delegID string) error {
	lc, err := a.e.syncChain(ctx, a.c, a.keys, a.ctl, true)
	if err != nil {
		return err
	}
	if lc.set == nil {
		return noKeySet(a.ctl)
	}
	a.lc = lc
	if a.deleg != nil && delegID == "" {
		delegID = a.deleg.ID
	}
	a.deleg, a.delegSD = nil, nil
	if delegID != "" {
		return a.useDelegation(ctx, delegID)
	}
	if a.isSigner() {
		return nil
	}
	return a.findDelegation(ctx)
}

func (a *approver) isSigner() bool {
	return slices.ContainsFunc(a.lc.set.Signers, func(s core.Signer) bool { return sameSigner(s, a.key.Signer()) })
}

// useDelegation reads delegation id and verifies it against the local
// newest key set, for this key, now.
func (a *approver) useDelegation(ctx context.Context, id string) error {
	var v delegationView
	if err := ctlDo(ctx, a.c, http.MethodGet, setPath(a.ctl)+"/delegations/"+url.PathEscape(id), nil, nil, &v); err != nil {
		return controlAPIError(err, "read delegation "+id)
	}
	sd, err := parseSignedDelegation(v.Delegation)
	if err != nil {
		return fmt.Errorf("delegation %s as served does not parse: %w", id, err)
	}
	d, err := core.VerifyDelegation(a.lc.set, sd.Doc, sd.Signatures)
	if err != nil {
		return fmt.Errorf("delegation %s is not valid against your verified key set version %d: %w", id, a.lc.set.Version, err)
	}
	if d.ID != id {
		return fmt.Errorf("asked for delegation %s, the API answered %s", id, d.ID)
	}
	if !sameSigner(d.Delegate, a.key.Signer()) {
		return fmt.Errorf("delegation %s is for %q with other keys than signer key %q", id, d.Delegate.KID, a.key.KID())
	}
	now := a.e.now()
	switch {
	case !now.Before(d.NotAfter):
		return fmt.Errorf("delegation %s expired at %s", id, d.NotAfter.Format(time.RFC3339))
	case now.Add(core.Skew).Before(d.NotBefore):
		return fmt.Errorf("delegation %s is valid only from %s", id, d.NotBefore.Format(time.RFC3339))
	}
	a.deleg, a.delegSD = d, sd
	return nil
}

// findDelegation looks for the one live delegation to this key.
func (a *approver) findDelegation(ctx context.Context) error {
	var list []delegationView
	if err := ctlDo(ctx, a.c, http.MethodGet, setPath(a.ctl)+"/delegations", nil, nil, &list); err != nil {
		return controlAPIError(err, "list the delegations of "+a.ctl)
	}
	now := a.e.now()
	var ids []string
	for _, v := range list {
		if v.Delegate == a.key.KID() && now.Before(v.NotAfter) && !a.lc.set.Revoked(v.ID) {
			ids = append(ids, v.ID)
		}
	}
	switch len(ids) {
	case 0:
		return fmt.Errorf("signer key %q is neither a signer of key set %s version %d nor the delegate of a live delegation", a.key.KID(), a.ctl, a.lc.set.Version)
	case 1:
		return a.useDelegation(ctx, ids[0])
	}
	return usageErr("signer key %q is the delegate of %d live delegations (%s): pick one with --delegation", a.key.KID(), len(ids), strings.Join(ids, ", "))
}

func (a *approver) role() string {
	if a.deleg != nil {
		return fmt.Sprintf("%s, delegate under delegation %s (classes %s, %s, until %s)", a.key.KID(), a.deleg.ID,
			strings.Join(a.deleg.Classes, ", "), scopeText(a.deleg.Scope), a.deleg.NotAfter.Format(time.RFC3339))
	}
	return fmt.Sprintf("%s, signer of key set %s version %d (threshold %d of %d)", a.key.KID(), a.ctl, a.lc.set.Version, a.lc.set.Threshold, len(a.lc.set.Signers))
}

// refuse is why the checked item cannot be signed by this approver now,
// or "".
func (a *approver) refuse(ci *checkedItem) string {
	now := a.e.now()
	switch {
	case len(ci.problems) > 0:
		return "MISMATCH: " + strings.Join(ci.problems, "; ")
	case ci.refusal != "":
		return "cannot approve: " + ci.refusal
	case ci.v.State != "pending":
		return "state " + ci.v.State + ": only pending items are approved"
	case !now.Before(ci.v.ExpiresAt):
		return "the item expired at " + ci.v.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if r := sessionRefusal(ci, now); r != "" {
		return "cannot approve: " + r
	}
	if a.deleg != nil {
		if err := a.deleg.Covers(ci.v.Class, ci.fleet, now, true); err != nil {
			return fmt.Sprintf("refused: delegation %s does not allow it (%v); a device would refuse it too", a.deleg.ID, err)
		}
	}
	if r := a.floorRefusal(ci); r != "" {
		return r
	}
	if a.policy != nil {
		if r := a.policy.allow(ci, now); r != "" {
			return "refused by " + r
		}
	}
	return ""
}

// check fetches one item and runs every check on its bytes.
func (a *approver) check(ctx context.Context, id string) (*checkedItem, error) {
	v, err := getPending(ctx, a.c, a.ctl, id)
	if err != nil {
		return nil, err
	}
	ci := checkItemAt(v, a.ctl, a.c.BaseURL)
	localLines(a.keys, a.ctl, ci, a.e.now())
	return ci, nil
}

// leafRef is one leaf as signed: enough to build and verify its header.
type leafRef struct {
	ID, DeviceID, FleetID, SubjectClass string
	Content                             [32]byte
	Index                               uint64
	Path                                [][]byte
	// NotAfter caps the statement's end (a session item's grant); zero: none.
	NotAfter time.Time
}

// statement builds the statement of class over refs' leaves (in order) and
// fills in their proofs.
func (a *approver) statement(class string, refs []leafRef, ttl time.Duration) ([]byte, error) {
	leaves := make([][32]byte, len(refs))
	for i, r := range refs {
		l, err := core.Leaf(class, r.DeviceID, r.SubjectClass, r.Content)
		if err != nil {
			return nil, err
		}
		leaves[i] = l
	}
	root, proofs, err := core.BuildTree(leaves)
	if err != nil {
		return nil, err
	}
	for i := range refs {
		refs[i].Index, refs[i].Path = proofs[i].Index, proofs[i].Path
		if refs[i].Path == nil {
			refs[i].Path = [][]byte{}
		}
	}
	now := a.e.now().UTC()
	exp := now.Add(ttl)
	if a.deleg != nil && a.deleg.NotAfter.Before(exp) {
		exp = a.deleg.NotAfter // a delegate's approval stops at its delegation's end anyway
	}
	for _, r := range refs {
		if !r.NotAfter.IsZero() && r.NotAfter.Before(exp) {
			exp = r.NotAfter // never outlive a session's grant
		}
	}
	if !now.Before(exp) {
		return nil, fmt.Errorf("the %s statement would end at %s, before it starts: nothing signed", class, exp.Format(time.RFC3339))
	}
	nonce := make([]byte, core.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	b, err := core.EncodeStatement(&core.Statement{Org: a.ctl, SetVersion: a.lc.set.Version, Class: class, Root: root[:],
		Issued: now.Unix(), Expires: exp.Unix(), Nonce: nonce})
	if err != nil {
		return nil, fmt.Errorf("build the %s statement: %w", class, err)
	}
	return b, nil
}

// verifyAndUpload builds every item's approval header, verifies it with
// orgcontrol.Verify against the local newest key set as a device would,
// and uploads the items that verify. It returns the API's answer (nil when
// nothing verified) and a line per item that did not.
func (a *approver) verifyAndUpload(ctx context.Context, class string, stmt []byte, sigs []sigverify.Sig, delegID string, sd *core.SignedDelegation,
	size uint64, refs []leafRef) (*approvalView, []string, error) {
	up := &approvalUpload{Statement: stmt, Signatures: sigs, DelegationID: delegID, TreeSize: size}
	var failed []string
	now := a.e.now()
	for _, r := range refs {
		hdr, err := core.EncodeHeader(&core.Header{Statement: stmt, Signatures: sigs, Delegation: sd, LeafIndex: r.Index, TreeSize: size, Path: r.Path})
		if err == nil {
			_, err = core.Verify(a.lc.set, hdr, core.Query{DeviceID: r.DeviceID, FleetID: r.FleetID, Class: class, SubjectClass: r.SubjectClass,
				ContentHash: r.Content, Now: now, ClockTrusted: true})
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: does not verify against key set version %d (%v): not uploaded", r.ID, a.lc.set.Version, err))
			continue
		}
		up.Items = append(up.Items, uploadItem{ID: r.ID, LeafIndex: r.Index, Path: r.Path})
	}
	if len(up.Items) == 0 {
		return nil, failed, nil
	}
	var out approvalView
	if err := ctlDo(ctx, a.c, http.MethodPut, setPath(a.ctl)+"/approvals", nil, up, &out); err != nil {
		return nil, failed, approveAPIError(err, "upload the "+class+" approval")
	}
	return &out, failed, nil
}

func refOf(ci *checkedItem) leafRef {
	r := leafRef{ID: ci.v.ID, DeviceID: ci.v.DeviceID, FleetID: ci.fleet, SubjectClass: ci.v.SubjectClass, Content: ci.content}
	if ci.session != nil {
		r.NotAfter = ci.session.exp
	}
	return r
}

// ---- list, show, status ----

func (e *Env) approveList(ctx context.Context, keysFlag string, f *approveListFlags) error {
	if f.class != "" && !slices.Contains(approveClasses, f.class) {
		return usageErr("--class %q: use %s", f.class, orList(approveClasses))
	}
	if !slices.Contains(itemStates, f.state) {
		return usageErr("--state %q: use %s", f.state, strings.Join(itemStates, ", "))
	}
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	if _, err := e.syncChain(ctx, c, keys, ctl, false); err != nil {
		return err
	}
	q, err := itemQuery(ctx, c, f.class, f.device, f.fleet, f.state)
	if err != nil {
		return err
	}
	items, total, err := listPending(ctx, c, ctl, q, 100)
	if err != nil {
		return err
	}
	if f.json {
		if items == nil {
			items = []pendingView{}
		}
		return writeJSON(e.stdout, items)
	}
	if len(items) == 0 {
		fmt.Fprintf(e.stderr, "No %s items for %s.\n", f.state, ctl)
		return nil
	}
	rows := [][]string{{"ID", "DEVICE", "FLEET", "CLASS", "SUBJECT CLASS", "MODE", "STATE", "CREATED", "EXPIRES", "NOTE"}}
	for _, v := range items {
		note := ""
		if v.Withheld != "" {
			note = "withheld: " + v.Withheld
		}
		rows = append(rows, dashed(inertAll([]string{v.ID, v.DeviceID, v.FleetID, v.Class, v.SubjectClass, v.Mode, v.State,
			v.CreatedAt.UTC().Format(time.RFC3339), v.ExpiresAt.UTC().Format(time.RFC3339), note})))
	}
	if err := ui.Table(e.stdout, 2, rows, nil); err != nil {
		return err
	}
	if int64(len(items)) < total {
		fmt.Fprintf(e.stderr, "Showing %d of %d.\n", len(items), total)
	}
	return nil
}

// itemQuery is the list query for the filters (device and fleet by name or id).
func itemQuery(ctx context.Context, c *api.Client, class, dev, fleet, state string) (url.Values, error) {
	q := url.Values{"state": {state}}
	if class != "" {
		q.Set("class", class)
	}
	for _, f := range []struct{ plural, key, arg string }{{"devices", "device", dev}, {"fleets", "fleet", fleet}} {
		if f.arg == "" {
			continue
		}
		id, err := resolve(ctx, c, f.plural, f.arg)
		if err != nil {
			return nil, err
		}
		q.Set(f.key, id)
	}
	return q, nil
}

func (e *Env) approveShow(ctx context.Context, keysFlag string, f *ctlReadFlags, full bool, id string) error {
	if !uuidRe.MatchString(id) {
		return usageErr("%q is not an item id", id)
	}
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, false)
	if err != nil {
		return err
	}
	v, err := getPending(ctx, c, ctl, id)
	if err != nil {
		return err
	}
	ci := checkItemAt(v, ctl, c.BaseURL)
	localLines(keys, ctl, ci, e.now())
	var earlier []string
	if ci.ok() && v.Kind == kindBundle {
		earlier = e.earlierBundle(ctx, c, lc, ci)
	}
	if f.json {
		out := struct {
			itemJSON
			Earlier []string `json:"earlier_bundle"`
		}{ci.json(), nonNil(earlier)}
		if full {
			out.Decoded = ci.full
		}
		if err := writeJSON(e.stdout, out); err != nil {
			return err
		}
	} else {
		fmt.Fprint(e.stdout, itemText(ci))
		for _, l := range earlier {
			fmt.Fprintf(e.stdout, "  %s\n", inert(l))
		}
		if full && ci.full != nil {
			fmt.Fprintln(e.stdout, "  complete message, as decoded here:")
			for _, l := range fullText(ci) {
				fmt.Fprintf(e.stdout, "    %s\n", l)
			}
		}
	}
	if len(ci.problems) > 0 {
		return errors.New("the item's bytes do not match what the API says about it: do not approve it")
	}
	return nil
}

// earlierBundle compares the outline of a bundle item with the newest
// approved or sent bundle item of the same device, checked the same way,
// and says whether that item's approval verifies against the local chain.
func (e *Env) earlierBundle(ctx context.Context, c *api.Client, lc *localChain, ci *checkedItem) []string {
	ctl := lc.ctl
	var best *pendingView
	for _, st := range []string{"sent", "approved"} {
		items, _, err := listPending(ctx, c, ctl, url.Values{"device": {ci.v.DeviceID}, "state": {st}}, 1)
		if err != nil {
			return []string{"earlier bundle: not looked up (" + err.Error() + ")"}
		}
		for i := range items {
			o := &items[i]
			if o.ID != ci.v.ID && o.SubjectClass == ci.v.SubjectClass && o.Kind == kindBundle && (best == nil || o.CreatedAt.After(best.CreatedAt)) {
				best = o
			}
		}
	}
	if best == nil {
		return []string{"earlier bundle: none approved or sent for this device"}
	}
	head := fmt.Sprintf("earlier bundle: item %s (%s, %s)", best.ID, best.State, best.CreatedAt.UTC().Format(time.RFC3339))
	v, err := getPending(ctx, c, ctl, best.ID)
	if err != nil {
		return []string{head + ", not compared: " + err.Error()}
	}
	old := checkItemAt(v, ctl, c.BaseURL)
	if len(old.problems) > 0 || old.refusal != "" {
		return []string{head + ", not compared: its bytes do not check out"}
	}
	head += ", " + baselineVerdict(ctx, c, lc, old)
	if old.content == ci.content {
		return []string{head + ", the same content"}
	}
	out := []string{head + ", outline changes (- earlier, + this one):"}
	for _, l := range old.lines {
		if !slices.Contains(ci.lines, l) {
			out = append(out, "  - "+l)
		}
	}
	for _, l := range ci.lines {
		if !slices.Contains(old.lines, l) {
			out = append(out, "  + "+l)
		}
	}
	if len(out) == 1 {
		out = append(out, fmt.Sprintf("  (the outline is the same but the content differs: '%s approve show %s --full' prints the complete message)", e.name(), ci.v.ID))
	}
	return out
}

// baselineVerdict says whether the approval of an earlier bundle item (its
// statement, signatures and delegation as the API returns them) verifies
// here with orgcontrol.Verify against the key set version it names in the
// local verified chain. The inclusion path is rebuilt from the approval's
// leaves, so it verifies only when the API lists every leaf of the tree.
// Time windows are not applied: the approval is from the past.
func baselineVerdict(ctx context.Context, c *api.Client, lc *localChain, old *checkedItem) string {
	no := func(why string) string { return "approval not verified: " + why }
	if old.v.ApprovalID == "" {
		return no("the API names no approval for it")
	}
	var av approvalView
	if err := ctlDo(ctx, c, http.MethodGet, setPath(lc.ctl)+"/approvals/"+url.PathEscape(old.v.ApprovalID), nil, nil, &av); err != nil {
		return no("approval " + old.v.ApprovalID + " not read (" + err.Error() + ")")
	}
	if len(av.Statement) == 0 || len(av.Signatures) == 0 {
		return no("the API does not return its statement and signatures")
	}
	st, err := core.ParseStatement(av.Statement)
	if err != nil {
		return no(err.Error())
	}
	if lc.set == nil || st.SetVersion < 1 || st.SetVersion > lc.set.Version {
		return no(fmt.Sprintf("it names key set version %d, which this machine's verified chain does not hold", st.SetVersion))
	}
	set, err := core.ParseKeySet(lc.elems[st.SetVersion-1].Doc)
	if err != nil {
		return no(err.Error())
	}
	if av.TreeSize == 0 || av.TreeSize > core.MaxTreeLeaves {
		return no(fmt.Sprintf("its tree size %d is out of range", av.TreeSize))
	}
	leaves := make([][32]byte, av.TreeSize)
	seen := make([]bool, av.TreeSize)
	idx, found, n := uint64(0), false, uint64(0)
	var path [][]byte // the item's inclusion path, when the API returns it
	for _, it := range av.Items {
		l, err := hex32(it.Leaf)
		if err != nil || it.LeafIndex >= av.TreeSize || seen[it.LeafIndex] {
			return no("the API lists its leaves malformed")
		}
		leaves[it.LeafIndex], seen[it.LeafIndex] = l, true
		n++
		if strings.EqualFold(it.ItemID, old.v.ID) {
			idx, found, path = it.LeafIndex, true, it.Path
		}
	}
	switch {
	case path == nil && n != av.TreeSize:
		return no(fmt.Sprintf("the API returns %d of its %d leaves and no inclusion path", n, av.TreeSize))
	case !found:
		return no("the API does not list the item among the approval's leaves")
	}
	if path == nil { // a one-leaf tree, or an older API: rebuild the path from every leaf
		_, proofs, err := core.BuildTree(leaves)
		if err != nil {
			return no(err.Error())
		}
		path = proofs[idx].Path
	}
	var sd *core.SignedDelegation
	if av.DelegationID != "" {
		var dv delegationView
		if err := ctlDo(ctx, c, http.MethodGet, setPath(lc.ctl)+"/delegations/"+url.PathEscape(av.DelegationID), nil, nil, &dv); err != nil {
			return no("delegation " + av.DelegationID + " not read (" + err.Error() + ")")
		}
		if sd, err = parseSignedDelegation(dv.Delegation); err != nil {
			return no(err.Error())
		}
	}
	hdr, err := core.EncodeHeader(&core.Header{Statement: av.Statement, Signatures: av.Signatures, Delegation: sd,
		LeafIndex: idx, TreeSize: av.TreeSize, Path: path})
	if err == nil {
		_, err = core.Verify(set, hdr, core.Query{DeviceID: old.v.DeviceID, FleetID: old.fleet, Class: old.v.Class,
			SubjectClass: old.v.SubjectClass, ContentHash: old.content})
	}
	if err != nil {
		return no(err.Error())
	}
	return fmt.Sprintf("approval verified (approval %s, key set version %d)", inert(av.ID), st.SetVersion)
}

func (e *Env) approveStatus(ctx context.Context, keysFlag string, f *ctlReadFlags, id string) error {
	if !uuidRe.MatchString(id) {
		return usageErr("%q is not an item or approval id", id)
	}
	c, _, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	var v pendingView
	err = ctlDo(ctx, c, http.MethodGet, pendingPath(ctl)+"/"+url.PathEscape(id), nil, nil, &v)
	if err == nil {
		v.Bytes, v.Release = nil, nil
		if f.json {
			return writeJSON(e.stdout, v)
		}
		w := e.stdout
		row := func(k, val string) { writeRow(w, k, val) }
		fmt.Fprintf(w, "Item %s (as the API reports it)\n", inert(v.ID))
		row("state", v.State)
		if v.State == "withdrawn" {
			row("withdrawn", "final: it is never approved or sent; nothing was done on the device")
		}
		row("device", v.DeviceID)
		row("class", v.Class+" / "+v.SubjectClass)
		row("mode", v.Mode)
		if v.ApprovalID != "" {
			row("approval", v.ApprovalID)
		}
		if v.SupersededBy != "" {
			row("superseded", "by item "+v.SupersededBy)
		}
		if v.Error != "" {
			row("error", v.Error)
		}
		if len(v.Reply) > 0 {
			row("reply", strconv.Itoa(len(v.Reply))+" bytes from the device")
		}
		if v.Withheld != "" {
			row("withheld", v.Withheld)
		}
		row("updated", v.UpdatedAt.UTC().Format(time.RFC3339))
		row("expires", v.ExpiresAt.UTC().Format(time.RFC3339))
		return nil
	}
	if !api.IsStatus(err, http.StatusNotFound) {
		return approveAPIError(err, "read item "+id)
	}
	var av approvalView
	if err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/approvals/"+url.PathEscape(id), nil, nil, &av); err != nil {
		if api.IsStatus(err, http.StatusNotFound) {
			return fmt.Errorf("no pending item or approval %s in %s", id, ctl)
		}
		return approveAPIError(err, "read approval "+id)
	}
	if f.json {
		return writeJSON(e.stdout, av)
	}
	w := e.stdout
	row := func(k, val string) { writeRow(w, k, val) }
	fmt.Fprintf(w, "Approval %s (as the API reports it)\n", inert(av.ID))
	row("class", av.Class)
	row("statement", av.StatementHash)
	row("signers", strings.Join(av.Signers, ", "))
	if av.DelegationID != "" {
		row("delegation", av.DelegationID)
	}
	row("issued", av.Issued.UTC().Format(time.RFC3339))
	row("expires", av.ExpiresAt.UTC().Format(time.RFC3339))
	rows := [][]string{{"ITEM", "DEVICE", "SUBJECT CLASS", "LEAF", "USED"}}
	for _, it := range av.Items {
		rows = append(rows, dashed(inertAll([]string{it.ItemID, it.DeviceID, it.SubjectClass, fmt.Sprintf("%d", it.LeafIndex), strconv.FormatBool(it.Used)})))
	}
	return ui.Table(w, 2, rows, nil)
}

// ---- withdraw ----

// withdrawnStates are final: nothing is left to withdraw.
var withdrawnStates = []string{"sent", "failed", "expired", "superseded", "withdrawn"}

// approveWithdraw withdraws a pending item (C-D25) after a typed
// confirmation of its id.
func (e *Env) approveWithdraw(ctx context.Context, keysFlag string, f *ctlReadFlags, id string) error {
	if !uuidRe.MatchString(id) {
		return usageErr("%q is not an item id", id)
	}
	c, _, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	v, err := getPending(ctx, c, ctl, id)
	if err != nil {
		return err
	}
	w := e.stdout
	fmt.Fprintf(w, "Item %s (as the API reports it)\n", inert(v.ID))
	writeRow(w, "state", v.State)
	writeRow(w, "device", v.DeviceID)
	writeRow(w, "fleet", v.FleetID)
	writeRow(w, "class", v.Class+" / "+v.SubjectClass)
	writeRow(w, "created", v.CreatedAt.UTC().Format(time.RFC3339))
	if slices.Contains(withdrawnStates, v.State) {
		return fmt.Errorf("item %s is %s: there is nothing to withdraw", id, inert(v.State))
	}
	fmt.Fprintf(w, "Withdrawing is final: the item is never approved or sent, and an approval uploaded later skips it. Nothing is done on the device.\n")
	fmt.Fprint(e.stderr, "Type the item id to withdraw it: ")
	ans, err := e.readLine(ctx)
	if err != nil {
		return err
	}
	if !strings.EqualFold(ans, id) {
		return errors.New("not confirmed: nothing was withdrawn")
	}
	var out pendingView
	err = ctlDo(ctx, c, http.MethodPost, pendingPath(ctl)+"/"+url.PathEscape(id)+"/withdraw", nil, nil, &out)
	switch {
	case api.IsStatus(err, http.StatusNotFound), api.IsStatus(err, http.StatusMethodNotAllowed):
		return fmt.Errorf("withdraw item %s: not supported by this API (an older Admiral): nothing was withdrawn", id)
	case api.IsStatus(err, http.StatusConflict):
		return &exitErr{code: exitConflict, err: fmt.Errorf("withdraw item %s: the item changed state first (%v): run '%s approve status %s'", id, err, e.name(), id)}
	case err != nil:
		return approveAPIError(err, "withdraw item "+id)
	case out.State != "withdrawn":
		return fmt.Errorf("withdraw item %s: the API answered state %q, not withdrawn", id, inert(out.State))
	}
	fmt.Fprintf(w, "Item %s withdrawn: it will never be sent.\n", inert(id))
	return nil
}

// readLine reads one answer line from stdin, or stops on ctx.
func (e *Env) readLine(ctx context.Context) (string, error) {
	ch := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(e.stdin).ReadString('\n')
		ch <- strings.TrimSpace(s)
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(e.stderr)
		return "", ctx.Err()
	case s := <-ch:
		if s == "" {
			fmt.Fprintln(e.stderr)
		}
		return s, nil
	}
}

// ---- sign ----

func (e *Env) approveSign(ctx context.Context, keysFlag string, f *approveSignFlags, args []string) error {
	if f.yes && f.policy == "" {
		return usageErr("--yes needs --policy: without a policy every approval is confirmed by typing yes")
	}
	if len(args) == 1 && !uuidRe.MatchString(args[0]) {
		if f.all || f.out != "" || f.delegation != "" || f.ttl != 0 || f.class != "" || f.device != "" || f.fleet != "" {
			return usageErr("a proposal is signed as it is: give only --kid, --policy and --yes with it")
		}
		return e.approveSignProposal(ctx, keysFlag, f, args[0])
	}
	if f.all == (len(args) > 0) {
		return usageErr("give item ids, or --all")
	}
	if !f.all && (f.class != "" || f.device != "" || f.fleet != "") {
		return usageErr("--class, --device and --fleet select items with --all")
	}
	for _, a := range args {
		if !uuidRe.MatchString(a) {
			return usageErr("%q is not an item id (a proposal file is signed alone)", a)
		}
	}
	var pol *approvePolicy
	if f.policy != "" {
		var err error
		if pol, err = readPolicy(f.policy); err != nil {
			return err
		}
	}
	a, err := e.newApprover(ctx, &f.df, keysFlag, f.name, f.kid, f.delegation)
	if err != nil {
		return err
	}
	a.policy = pol
	ids := args
	if f.all {
		q, err := itemQuery(ctx, a.c, f.class, f.device, f.fleet, "pending")
		if err != nil {
			return err
		}
		items, _, err := listPending(ctx, a.c, a.ctl, q, 100)
		if err != nil {
			return err
		}
		for _, v := range items {
			ids = append(ids, v.ID)
		}
		if len(ids) == 0 {
			fmt.Fprintf(e.stderr, "No pending items for %s.\n", a.ctl)
			return nil
		}
	}
	fmt.Fprintf(e.stdout, "Signing as %s\n\n", a.role())
	byClass := map[string][]*checkedItem{}
	n, deferred := 0, 0
	for _, id := range ids {
		ci, err := a.check(ctx, id)
		if err != nil {
			return err
		}
		fmt.Fprint(e.stdout, itemText(ci))
		if r := a.refuse(ci); r != "" {
			writeRow(e.stdout, "NOT SIGNED", r)
			fmt.Fprintln(e.stdout)
			continue
		}
		if pol != nil && n >= pol.MaxBatch {
			deferred++
			fmt.Fprintf(e.stdout, "  %-12s policy rule \"max_batch\": at most %d items per run; it stays pending\n\n", "NOT SIGNED", pol.MaxBatch)
			continue
		}
		fmt.Fprintln(e.stdout)
		n++
		byClass[ci.v.Class] = append(byClass[ci.v.Class], ci)
	}
	if n == 0 {
		return errors.New("nothing to sign: no item passed the checks")
	}
	classes := sortedKeys(byClass)
	ttls := map[string]time.Duration{}
	batches := 0
	for _, cl := range classes {
		ttl := pol.ttlFor(cl)
		if f.ttl != 0 {
			ttl = f.ttl
		}
		if maxLife, _ := core.MaxLifetime(cl); ttl <= 0 || ttl > maxLife {
			return usageErr("--ttl %s: %s approvals live at most %s", f.ttl, cl, maxLife)
		}
		ttls[cl] = ttl
		batches += (len(byClass[cl]) + core.MaxTreeLeaves - 1) / core.MaxTreeLeaves
	}
	proposals := a.deleg == nil && a.lc.set.Threshold > 1
	if proposals && f.out != "" && batches > 1 {
		return usageErr("--out names one proposal, but this signs %d statements: drop --out", batches)
	}
	var parts []string
	for _, cl := range classes {
		grantEnd := map[bool]string{true: ", never past the earliest grant's end"}[cl == core.ClassSession]
		parts = append(parts, fmt.Sprintf("%d %s (valid %s%s)", len(byClass[cl]), cl, ttls[cl], grantEnd))
	}
	fmt.Fprintln(e.stdout, outlineNote(e.name()))
	fmt.Fprintf(e.stdout, "Approve %s as %s?\n", strings.Join(parts, " and "), a.key.KID())
	if !f.yes {
		if err := e.confirmYes(ctx); err != nil {
			return err
		}
	}
	if _, err := e.signBatches(ctx, a, byClass, ttls, proposals, func(*checkedItem) string { return f.out }); err != nil {
		return err
	}
	if deferred > 0 {
		fmt.Fprintf(e.stdout, "%d items stay pending (policy max_batch %d): run again.\n", deferred, pol.MaxBatch)
	}
	return nil
}

// signBatches signs the items of each class in statements of at most
// MaxTreeLeaves leaves. A delegate or a threshold-1 signer uploads each at
// once, journaled first: an item this machine signed before and could not
// upload is uploaded again with that statement, never signed twice. With
// proposals each is written as an approval proposal to out(first item of
// the batch), "" for the default name. It returns the proposal files
// written.
func (e *Env) signBatches(ctx context.Context, a *approver, byClass map[string][]*checkedItem, ttls map[string]time.Duration,
	proposals bool, out func(*checkedItem) string) ([]string, error) {
	var files []string
	var j *journal
	if !proposals {
		var err error
		if j, err = openJournal(a.keys, a.ctl, e.now()); err != nil {
			return nil, fmt.Errorf("the approval journal is not usable (%v): nothing was signed. 'approve watch' may be running on this keys directory", err)
		}
		defer j.close()
		if err := e.uploadJournaled(ctx, a, j, byClass); err != nil {
			return nil, err
		}
	}
	for _, cl := range sortedKeys(byClass) {
		all := byClass[cl]
		for len(all) > 0 {
			chunk := all[:min(len(all), core.MaxTreeLeaves)]
			all = all[len(chunk):]
			refs := make([]leafRef, len(chunk))
			for i, ci := range chunk {
				refs[i] = refOf(ci)
			}
			stmt, err := a.statement(cl, refs, ttls[cl])
			if err != nil {
				return files, err
			}
			sigs, err := core.SignApproval(stmt, a.key)
			if err != nil {
				return files, err
			}
			if err := recordSigned(a.keys, a.ctl, e.now(), chunk); err != nil {
				return files, err // never let a release leave without raising the floor, a trust item without its baseline
			}
			if proposals {
				p, err := e.writeApprovalProposal(a, stmt, sigs, refs, chunk, out(chunk[0]))
				if err != nil {
					return files, err
				}
				files = append(files, p)
				continue
			}
			if err := j.add(journalOf(a, e.now(), cl, stmt, sigs, refs)); err != nil {
				return files, err // never sign without a record
			}
			if err := e.uploadAndReport(ctx, a, cl, stmt, sigs, refs); err != nil {
				return files, err
			}
		}
	}
	return files, nil
}

// journalOf is the journal entry of a signed statement over refs.
func journalOf(a *approver, now time.Time, class string, stmt []byte, sigs []sigverify.Sig, refs []leafRef) *journalEntry {
	st, _ := core.ParseStatement(stmt)
	en := &journalEntry{V: 1, At: now.UTC(), Class: class, Statement: stmt, Signatures: sigs, TreeSize: uint64(len(refs)), // #nosec G115 -- at most MaxTreeLeaves
		Expires: time.Unix(st.Expires, 0).UTC()}
	if a.deleg != nil {
		en.DelegationID = a.deleg.ID
	}
	for _, r := range refs {
		en.Items = append(en.Items, journalItem{ID: r.ID, DeviceID: r.DeviceID, FleetID: r.FleetID, SubjectClass: r.SubjectClass,
			ContentHash: hex.EncodeToString(r.Content[:]), LeafIndex: r.Index, Path: r.Path})
	}
	return en
}

func (e *Env) uploadAndReport(ctx context.Context, a *approver, class string, stmt []byte, sigs []sigverify.Sig, refs []leafRef) error {
	delegID := ""
	var sd *core.SignedDelegation
	if a.deleg != nil {
		delegID, sd = a.deleg.ID, a.delegSD
	}
	av, failed, err := a.verifyAndUpload(ctx, class, stmt, sigs, delegID, sd, uint64(len(refs)), refs) // #nosec G115 -- at most MaxTreeLeaves
	for _, l := range failed {
		fmt.Fprintf(e.stderr, "%s: NOT UPLOADED %s\n", e.name(), inert(l))
	}
	if err != nil {
		return err
	}
	if av == nil {
		return errors.New("no item's approval verified on this machine: nothing was uploaded")
	}
	fmt.Fprintf(e.stdout, "Uploaded %s approval %s (statement %.16s, valid until %s):\n", class, inert(av.ID), inert(av.StatementHash), av.ExpiresAt.UTC().Format(time.RFC3339))
	for _, it := range av.Items {
		fmt.Fprintf(e.stdout, "  %s  %s\n", inert(it.ItemID), inert(orDefault(it.State, "stored")))
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d item(s) did not verify on this machine and were not uploaded", len(failed))
	}
	return nil
}

// confirmYes asks for a typed yes on stderr.
func (e *Env) confirmYes(ctx context.Context) error {
	fmt.Fprint(e.stderr, "Type yes to sign: ")
	s, err := e.readLine(ctx)
	if err != nil {
		return err
	}
	if s != "yes" {
		return errors.New("not confirmed: nothing was signed")
	}
	return nil
}

// ---- proposals ----

func (e *Env) writeApprovalProposal(a *approver, stmt []byte, sigs []sigverify.Sig, refs []leafRef, items []*checkedItem, out string) (string, error) {
	st, err := core.ParseStatement(stmt)
	if err != nil {
		return "", err
	}
	cp := &controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalApproval, Document: stmt, Previous: a.lc.one(a.lc.set.Version), Signatures: sigs},
		st: st, prev: &a.lc.elems[a.lc.set.Version-1], prevSet: a.lc.set}
	for i, r := range refs {
		cp.p.Items = append(cp.p.Items, approvalItem{ID: r.ID, DeviceID: r.DeviceID, FleetID: r.FleetID, SubjectClass: r.SubjectClass,
			ContentHash: hex.EncodeToString(r.Content[:]), Leaf: hex.EncodeToString(items[i].leaf[:]), LeafIndex: r.Index, Path: r.Path})
	}
	if out == "" {
		h := sha256.Sum256(stmt)
		_, name := splitControl(a.ctl)
		out = fmt.Sprintf("%s-approval-%s-%x.proposal.json", name, st.Class, h[:4])
	}
	if err := writeNew(out, cp.encode()); err != nil {
		return "", err
	}
	state, _ := cp.sigState()
	fmt.Fprintf(e.stdout, "Wrote %s: %d %s items, %s. The approval expires at %s: collect the signatures before then.\n",
		out, len(refs), st.Class, state, time.Unix(st.Expires, 0).UTC().Format(time.RFC3339))
	fmt.Fprintf(e.stdout, "Next: each signer runs '%s approve sign %s' (pass the file on), then '%s approve submit %s'.\n", e.name(), out, e.name(), out)
	return out, nil
}

// proposalSetup reads an approval proposal and checks it against this
// machine's verified chain: same key set, same version, newest version. A
// machine without a chain is refused (signing or submitting): the API's
// first copy would be the very thing the proposal's signatures are checked
// against. verb is what was not done ("signed", "uploaded").
func (e *Env) proposalSetup(ctx context.Context, df *docFlags, keysFlag, path, verb string) (*controlProposal, *approver, error) {
	cp, err := readProposal(path)
	if err != nil {
		return nil, nil, err
	}
	if cp.st == nil {
		return nil, nil, usageErr("%s is not an approval proposal: use '%s control sign' or 'submit'", path, e.name())
	}
	c, err := e.docClient(df)
	if err != nil {
		return nil, nil, err
	}
	ctl := cp.org()
	if org, _ := splitControl(ctl); !strings.EqualFold(org, c.OrgID) {
		return nil, nil, usageErr("the proposal is for organisation %s, the current one is %s: pass --org %s", org, c.OrgID, org)
	}
	keys, err := e.controlKeys(keysFlag, true)
	if err != nil {
		return nil, nil, err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, false)
	if err != nil {
		return nil, nil, err
	}
	if lc.set == nil {
		_, name := splitControl(ctl)
		return nil, nil, fmt.Errorf("this machine holds no verified chain of key set %s, so it cannot check the proposal's key set and signatures: nothing was %s. "+
			"Establish the chain with '%s control verify --name %s' (it takes the API's chain once and prints its fingerprint: compare it with a signer who holds the chain), then run this again",
			name, verb, e.name(), name)
	}
	v := cp.st.SetVersion
	if v > lc.set.Version || !bytes.Equal(lc.elems[v-1].Doc, cp.prev.Doc) {
		return nil, nil, fmt.Errorf("REFUSED: the proposal's key set version %d is not the version %d of your verified chain: do not sign it", v, v)
	}
	if v != lc.set.Version {
		return nil, nil, fmt.Errorf("the proposal was built on key set version %d; the newest is %d: start a new approval", v, lc.set.Version)
	}
	if !e.now().Before(time.Unix(cp.st.Expires, 0)) {
		return nil, nil, fmt.Errorf("the proposal's approval expired at %s: start a new one", time.Unix(cp.st.Expires, 0).UTC().Format(time.RFC3339))
	}
	return cp, &approver{e: e, c: c, keys: keys, ctl: ctl, lc: lc}, nil
}

func (e *Env) approveSignProposal(ctx context.Context, keysFlag string, f *approveSignFlags, path string) error {
	cp, a, err := e.proposalSetup(ctx, &f.df, keysFlag, path, "signed")
	if err != nil {
		return err
	}
	if a.key, err = loadKey(a.keys, f.kid); err != nil {
		return err
	}
	if !a.isSigner() {
		return fmt.Errorf("signer key %q is not a signer of key set %s version %d", a.key.KID(), a.ctl, a.lc.set.Version)
	}
	if f.policy != "" {
		if a.policy, err = readPolicy(f.policy); err != nil {
			return err
		}
	}
	st := cp.st
	fmt.Fprintf(e.stdout, "Approval proposal %s: %d %s items, valid %s to %s, key set version %d (verified against your local chain)\n\n",
		path, len(cp.p.Items), st.Class, time.Unix(st.Issued, 0).UTC().Format(time.RFC3339), time.Unix(st.Expires, 0).UTC().Format(time.RFC3339), st.SetVersion)
	// The statement signs every leaf: one item that does not check out
	// means nothing is signed.
	var bad []string
	var checked []*checkedItem
	for _, it := range cp.p.Items {
		ci, err := a.check(ctx, it.ID)
		if err != nil {
			return err
		}
		checked = append(checked, ci)
		fmt.Fprint(e.stdout, itemText(ci))
		var why []string
		if r := a.refuse(ci); r != "" {
			why = append(why, r)
		}
		if ci.ok() {
			if ci.v.Class != st.Class {
				why = append(why, "the item is class "+ci.v.Class+", the statement "+st.Class)
			}
			if hex.EncodeToString(ci.content[:]) != it.ContentHash || hex.EncodeToString(ci.leaf[:]) != it.Leaf {
				why = append(why, "MISMATCH: the proposal's content hash or leaf is not the one computed from the bytes fetched here")
			}
			if !strings.EqualFold(ci.v.DeviceID, it.DeviceID) || ci.v.SubjectClass != it.SubjectClass || !strings.EqualFold(ci.fleet, it.FleetID) {
				why = append(why, "MISMATCH: the proposal names another device, fleet or subject class")
			}
		}
		if len(why) > 0 {
			writeRow(e.stdout, "REFUSED", strings.Join(why, "; "))
			bad = append(bad, it.ID)
		}
		fmt.Fprintln(e.stdout)
	}
	if len(bad) > 0 {
		return fmt.Errorf("%d of %d items do not check out (%s): the proposal was not signed", len(bad), len(cp.p.Items), strings.Join(bad, ", "))
	}
	before, _ := cp.sigState()
	fmt.Fprintln(e.stdout, outlineNote(e.name()))
	fmt.Fprintf(e.stdout, "Signatures so far: %s\nApprove these %d %s items as %s?\n", before, len(cp.p.Items), st.Class, a.key.KID())
	if !f.yes {
		if err := e.confirmYes(ctx); err != nil {
			return err
		}
	}
	changed, err := cp.sign(a.key)
	if err != nil {
		return err
	}
	if err := recordSigned(a.keys, a.ctl, e.now(), checked); err != nil {
		return err
	}
	after, ready := cp.sigState()
	if !changed {
		fmt.Fprintf(e.stdout, "Already signed by %s; %s unchanged.\n", a.key.KID(), path)
	} else {
		if err := replaceFile(path, cp.encode(), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Signed by %s. %s\n", a.key.KID(), after)
	}
	if ready {
		fmt.Fprintf(e.stdout, "Enough signatures: '%s approve submit %s'.\n", e.name(), path)
	} else {
		fmt.Fprintf(e.stdout, "Pass %s to the next signer.\n", path)
	}
	return nil
}

func (e *Env) approveSubmit(ctx context.Context, keysFlag string, df *docFlags, path string) error {
	cp, a, err := e.proposalSetup(ctx, df, keysFlag, path, "uploaded")
	if err != nil {
		return err
	}
	if state, ok := cp.sigState(); !ok {
		return fmt.Errorf("not enough signatures yet: %s", state)
	}
	refs := make([]leafRef, len(cp.p.Items))
	for i, it := range cp.p.Items {
		content, err := hex32(it.ContentHash)
		if err != nil {
			return err
		}
		refs[i] = leafRef{ID: it.ID, DeviceID: it.DeviceID, FleetID: it.FleetID, SubjectClass: it.SubjectClass, Content: content, Index: it.LeafIndex, Path: it.Path}
	}
	return e.uploadAndReport(ctx, a, cp.st.Class, cp.p.Document, cp.p.Signatures, refs)
}

// ---- watch ----

type watcher struct {
	e        *Env
	a        *approver
	j        *journal
	policy   *approvePolicy
	seen     map[string]bool // decided in this run: signed, refused or gone
	reloaded map[string]bool // journaled items uploaded again in this run
	// first is when this run first listed a release (by content hash), the
	// start of the policy's min_age; waiting holds the items whose wait
	// was logged. A restart starts the wait again: it only ever gets longer.
	first   map[string]time.Time
	waiting map[string]bool
}

func (e *Env) approveWatch(ctx context.Context, keysFlag string, f *approveWatchFlags) error {
	if f.policy == "" {
		return usageErr("--policy FILE is required: the watcher signs only what a policy allows")
	}
	if f.interval < watchMinInterval {
		return usageErr("--interval %s: at least %s", f.interval, watchMinInterval)
	}
	pol, err := readPolicy(f.policy)
	if err != nil {
		return err
	}
	a, err := e.newApprover(ctx, &f.df, keysFlag, f.name, f.kid, f.delegation)
	if err != nil {
		return err
	}
	a.policy = pol
	if a.deleg == nil && a.lc.set.Threshold > 1 {
		return fmt.Errorf("key set %s needs %d signatures: the watcher signs alone, so it needs a delegation (--delegation) or a threshold-1 key set", a.ctl, a.lc.set.Threshold)
	}
	j, err := openJournal(a.keys, a.ctl, e.now())
	if err != nil {
		return err
	}
	defer j.close()
	w := &watcher{e: e, a: a, j: j, policy: pol, seen: map[string]bool{}, reloaded: map[string]bool{}, first: map[string]time.Time{}, waiting: map[string]bool{}}
	fmt.Fprintf(e.stderr, "%s: watching %s every %s as %s\n", e.name(), a.ctl, f.interval, a.role())
	fails := 0
	for polls := 1; ; polls++ {
		err := w.poll(ctx)
		if watchAfterPoll != nil {
			watchAfterPoll(w)
		}
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil && !transientErr(err):
			return err
		case err != nil:
			fails++
			fmt.Fprintf(e.stderr, "%s %s: %s (retrying)\n", w.stamp(), e.name(), inert(err.Error()))
		default:
			fails = 0
		}
		if watchMaxPolls > 0 && polls >= watchMaxPolls {
			return nil
		}
		wait := f.interval
		for i := 0; i < fails && wait < 5*time.Minute; i++ {
			wait *= 2
		}
		wait = min(wait, max(f.interval, 5*time.Minute))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// transientErr: an API answer that may change on its own (5xx, 429, 408)
// or a transport failure. Everything else stops the watcher.
func transientErr(err error) bool {
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae.Status >= 500 || ae.Status == http.StatusTooManyRequests || ae.Status == http.StatusRequestTimeout
	}
	var ue *url.Error
	var ne net.Error
	return errors.As(err, &ue) || errors.As(err, &ne)
}

func (w *watcher) stamp() string { return w.e.now().UTC().Format(time.RFC3339) }

func (w *watcher) log(v *pendingView, what string) {
	if v == nil {
		return
	}
	fmt.Fprintf(w.e.stdout, "%s %s %s %s/%s %s\n", w.stamp(), inert(v.ID), inert(v.DeviceID), inert(v.Class), inert(v.SubjectClass), inert(what))
}

// poll is one round: one list request when there is nothing new.
func (w *watcher) poll(ctx context.Context) error {
	a := w.a
	items, _, err := listPending(ctx, a.c, a.ctl, url.Values{"state": {"pending"}}, 10)
	if err != nil {
		return err
	}
	w.keep(items)
	now := w.e.now()
	again := map[*journalEntry][]*pendingView{}
	var fresh []*pendingView
	for i := range items {
		v := &items[i]
		if en := w.j.live(v.ID, now); en != nil {
			if !w.reloaded[v.ID] {
				again[en] = append(again[en], v)
			}
			continue
		}
		if w.seen[v.ID] {
			continue
		}
		if _, wait := w.releaseWait(v, now); wait > 0 {
			if !w.waiting[v.ID] {
				w.waiting[v.ID] = true
				w.log(v, fmt.Sprintf("waits until %s: policy rule \"release.min_age\" (%s from when this watcher first saw the release)",
					now.Add(wait).UTC().Format(time.RFC3339), w.policy.Release.minAge))
			}
			continue // not decided: looked at again next round
		}
		fresh = append(fresh, v)
	}
	for en, vs := range again {
		if err := w.uploadAgain(ctx, en, vs); err != nil {
			return err
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	// The newest key set and the delegation decide what may be signed.
	if err := a.refresh(ctx, ""); err != nil {
		return err
	}
	byClass := map[string][]*checkedItem{}
	n := 0
	for _, v := range fresh {
		if n >= w.policy.MaxBatch {
			break // the rest next round
		}
		if v.Withheld != "" {
			w.seen[v.ID] = true
			w.log(v, "withheld: "+v.Withheld+" (cannot be approved here)")
			continue
		}
		first, _ := w.releaseWait(v, now)
		ci, err := a.check(ctx, v.ID)
		if api.IsStatus(err, http.StatusNotFound) {
			w.seen[v.ID] = true // gone since the list
			continue
		}
		if err != nil {
			return err
		}
		ci.seen = first
		if r := a.refuse(ci); r != "" {
			w.seen[v.ID] = true
			w.log(ci.v, r)
			continue
		}
		n++
		byClass[ci.v.Class] = append(byClass[ci.v.Class], ci)
	}
	for _, cl := range sortedKeys(byClass) {
		if err := w.signBatch(ctx, cl, byClass[cl]); err != nil {
			return err
		}
	}
	return nil
}

// keep forgets the decisions about items no longer pending, so the maps
// stay as small as the pending list.
func (w *watcher) keep(items []pendingView) {
	listed := make(map[string]bool, len(items))
	contents := map[string]bool{}
	now := w.e.now()
	for _, v := range items {
		listed[v.ID] = true
		if v.Class == core.ClassRelease {
			contents[v.ContentHash] = true
			if _, ok := w.first[v.ContentHash]; !ok {
				w.first[v.ContentHash] = now
			}
		}
	}
	for _, m := range []map[string]bool{w.seen, w.reloaded, w.waiting} {
		maps.DeleteFunc(m, func(id string, _ bool) bool { return !listed[id] })
	}
	maps.DeleteFunc(w.first, func(h string, _ time.Time) bool { return !contents[h] })
}

// releaseWait is when this run first listed release item v and how long
// it still waits under the policy's min_age (0: no wait).
func (w *watcher) releaseWait(v *pendingView, now time.Time) (time.Time, time.Duration) {
	first, ok := w.first[v.ContentHash]
	if v.Class != core.ClassRelease || !ok {
		return time.Time{}, 0
	}
	if r := w.policy.Release; r != nil && r.minAge > 0 {
		return first, max(0, first.Add(r.minAge).Sub(now))
	}
	return first, 0
}

// signBatch signs one statement, journals it (synced) and uploads it.
func (w *watcher) signBatch(ctx context.Context, class string, cis []*checkedItem) error {
	a := w.a
	refs := make([]leafRef, len(cis))
	for i, ci := range cis {
		refs[i] = refOf(ci)
	}
	stmt, err := a.statement(class, refs, w.policy.ttlFor(class))
	if err != nil {
		return err
	}
	sigs, err := core.SignApproval(stmt, a.key)
	if err != nil {
		return err
	}
	if err := recordSigned(a.keys, a.ctl, w.e.now(), cis); err != nil {
		return err
	}
	en := journalOf(a, w.e.now(), class, stmt, sigs, refs)
	if err := w.j.add(en); err != nil {
		return err // a key or disk problem: stop rather than sign without a record
	}
	for _, ci := range cis {
		w.seen[ci.v.ID] = true
	}
	return w.upload(ctx, en, refs, func(id string) *pendingView {
		for _, ci := range cis {
			if ci.v.ID == id {
				return ci.v
			}
		}
		return nil
	}, "signed")
}

// uploadAgain uploads a journaled statement again for the items still
// pending: the same statement, never a second one.
func (w *watcher) uploadAgain(ctx context.Context, en *journalEntry, vs []*pendingView) error {
	var refs []leafRef
	for _, it := range en.Items {
		if !slices.ContainsFunc(vs, func(v *pendingView) bool { return v.ID == it.ID }) {
			continue
		}
		content, err := hex32(it.ContentHash)
		if err != nil {
			return fmt.Errorf("journal %s: %w", w.j.path, err)
		}
		refs = append(refs, leafRef{ID: it.ID, DeviceID: it.DeviceID, FleetID: it.FleetID, SubjectClass: it.SubjectClass, Content: content, Index: it.LeafIndex, Path: it.Path})
	}
	err := w.upload(ctx, en, refs, func(id string) *pendingView {
		for _, v := range vs {
			if v.ID == id {
				return v
			}
		}
		return nil
	}, "uploaded again (journaled approval, not signed twice)")
	if err == nil { // done or refused for good; a transient failure is tried again next round
		for _, r := range refs {
			w.reloaded[r.ID] = true
		}
	}
	return err
}

func (w *watcher) upload(ctx context.Context, en *journalEntry, refs []leafRef, view func(string) *pendingView, done string) error {
	a := w.a
	var sd *core.SignedDelegation
	if en.DelegationID != "" {
		if a.deleg == nil || a.deleg.ID != en.DelegationID {
			for _, r := range refs {
				w.log(view(r.ID), "journaled under delegation "+en.DelegationID+", which this run does not use: not uploaded")
			}
			return nil
		}
		sd = a.delegSD
	}
	av, failed, err := a.verifyAndUpload(ctx, en.Class, en.Statement, en.Signatures, en.DelegationID, sd, en.TreeSize, refs)
	for _, l := range failed {
		fmt.Fprintf(w.e.stdout, "%s %s\n", w.stamp(), inert(l))
	}
	if err != nil {
		if transientErr(err) {
			return err // journaled: the next round uploads it again
		}
		var ae *api.Error
		if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity {
			for _, r := range refs {
				w.log(view(r.ID), err.Error())
			}
			return nil
		}
		return err
	}
	if av == nil {
		return nil
	}
	for _, it := range av.Items {
		if v := view(it.ItemID); v != nil {
			w.log(v, fmt.Sprintf("%s, approval %s, state %s", done, av.ID, orDefault(it.State, "stored")))
		}
	}
	return nil
}

// ---- control status ----

// pendingCount is the number of pending items of ctl, or false when the
// API does not serve the list.
func pendingCount(ctx context.Context, c *api.Client, ctl string) (int64, bool) {
	var p pendingPage
	if err := ctlDo(ctx, c, http.MethodGet, pendingPath(ctl), url.Values{"state": {"pending"}, "limit": {"1"}}, nil, &p); err != nil {
		return 0, false
	}
	return p.Pagination.Total, true
}
