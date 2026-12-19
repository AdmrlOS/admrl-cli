package cli

// admrl control: customer-held control (specs/customer-held-control.md).
// The organisation's key set and delegations are built, signed and verified
// here; the API only stores and delivers them. What the CLI uploads it has
// built and verified itself, and what it downloads it verifies against the
// local chain before it uses or shows it as valid.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/spf13/cobra"
)

const controlLong = `Customer-held control: your organisation's own keys decide what devices in the
fleets that follow a key set accept. Admiral stores and delivers the key set but
cannot change it; your private keys never leave the machines that hold them.

A key set lists signers (one per person or system, each an Ed25519 and an ML-DSA-87
key) and a threshold M: every change needs M signatures of the current set and M of
the new one. Signing works by passing a proposal file from signer to signer:
'init' or 'change' writes it, each signer runs 'sign', and anyone runs 'submit'.

Keys and verified chains live in ~/.admrl-control (--keys or ADMRL_CONTROL_KEYS),
never in the login's config directory. The directory must be private (0700) and
each key file 0600.`

func (e *Env) controlGroup() *cobra.Command {
	var keys string
	var cmds []*cobra.Command

	// ---- signer ----
	var kid, out string
	sNew := &cobra.Command{
		Use:   "new --kid NAME [--out FILE]",
		Short: "generate a signer key on this machine",
		Long: lines("Generates an Ed25519 and an ML-DSA-87 key, stores the private key in the keys directory",
			"(<keys>/NAME.key, 0600) and writes the public signer file (default NAME.signer.json) to hand",
			"to whoever builds the key set. The private key is never printed or uploaded."),
		Example:     lines("  admrl control signer new --kid alice", "  admrl control signer new --kid ci-signer --out /tmp/ci.signer.json"),
		Annotations: map[string]string{annNoStore: "1"},
		Args:        posArgs(0, 0),
		RunE:        func(*cobra.Command, []string) error { return e.signerNew(keys, kid, out) },
	}
	sNew.Flags().StringVar(&kid, "kid", "", "signer `NAME` (letters, digits, ._@+-; required)")
	sNew.Flags().StringVar(&out, "out", "", "public signer `FILE` (default NAME.signer.json)")
	sList := &cobra.Command{
		Use: "list", Short: "list the signer keys on this machine",
		Example:     "  admrl control signer list",
		Annotations: map[string]string{annNoStore: "1"},
		Args:        posArgs(0, 0),
		RunE:        func(*cobra.Command, []string) error { return e.signerList(keys) },
	}
	sShow := &cobra.Command{
		Use: "show KID", Short: "print a signer's public signer file",
		Long:        "Prints the public signer file of a key on this machine (to pass on again), and its key fingerprints on stderr.",
		Example:     lines("  admrl control signer show alice", "  admrl control signer show alice > alice.signer.json"),
		Annotations: map[string]string{annNoStore: "1"},
		Args:        posArgs(1, 1, "kid"),
		RunE:        func(_ *cobra.Command, a []string) error { return e.signerShow(keys, a[0]) },
	}
	cmds = append(cmds, group("signer", "create and list signer keys on this machine", "",
		lines("  admrl control signer new --kid alice", "  admrl control signer list"), sNew, sList, sShow))

	// ---- init ----
	var inF ctlInitFlags
	initC := &cobra.Command{
		Use:   "init [--name NAME] --threshold M --signer FILE... [--mode observe|enforce] [--out FILE]",
		Short: "propose version 1 of a key set",
		Long: lines("Builds version 1 of the key set for the current organisation (--name picks one of several;",
			"default \"default\") from public signer files and writes an unsigned proposal file. Nothing is",
			"uploaded. Then each signer runs 'admrl control sign FILE' and anyone runs 'submit'."),
		Example: lines("  admrl control init --threshold 2 --signer alice.signer.json --signer bob.signer.json --signer carol.signer.json",
			"  admrl control init --name pilot --threshold 1 --signer alice.signer.json"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.controlInit(cmd.Context(), keys, &inF) },
	}
	inF.df.bind(initC.Flags(), flagOrg)
	nameFlag(initC, &inF.name)
	initC.Flags().IntVar(&inF.threshold, "threshold", 0, "signatures `M` every change needs (required)")
	initC.Flags().Var(&inF.signers, "signer", "public signer `FILE` (repeatable)")
	initC.Flags().StringVar(&inF.mode, "mode", core.ModeObserve, "observe (report only) or enforce (refuse what is not approved)")
	initC.Flags().StringVar(&inF.out, "out", "", "proposal `FILE` (default NAME-v1.proposal.json)")
	enum(initC, "mode", core.ModeObserve, core.ModeEnforce)
	cmds = append(cmds, initC)

	// ---- change ----
	var chF ctlChangeFlags
	change := &cobra.Command{
		Use:   "change [--name NAME] [--add-signer FILE]... [--remove-signer KID]... [--threshold M] [--mode observe|enforce] [--revoke ID]...",
		Short: "propose the next version of a key set",
		Long: lines("Builds the next version from the newest verified chain (fetched from the API and verified",
			"on top of this machine's copy first) and writes a proposal file. It needs M signatures of",
			"the current set and M of the new one. --revoke ends a delegation early."),
		Example: lines("  admrl control change --add-signer dave.signer.json --threshold 3",
			"  admrl control change --remove-signer carol",
			"  admrl control change --mode enforce",
			"  admrl control change --revoke 0123456789abcdef0123456789abcdef"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.controlChange(cmd, keys, &chF) },
	}
	chF.df.bind(change.Flags(), flagsDoc)
	nameFlag(change, &chF.name)
	change.Flags().Var(&chF.add, "add-signer", "public signer `FILE` to add (repeatable)")
	change.Flags().Var(&chF.remove, "remove-signer", "`KID` to remove (repeatable)")
	change.Flags().IntVar(&chF.threshold, "threshold", 0, "new threshold `M`")
	change.Flags().StringVar(&chF.mode, "mode", "", "observe or enforce")
	change.Flags().Var(&chF.revoke, "revoke", "delegation `ID` to revoke (repeatable)")
	change.Flags().StringVar(&chF.out, "out", "", "proposal `FILE` (default NAME-vN.proposal.json)")
	enum(change, "mode", core.ModeObserve, core.ModeEnforce)
	cmds = append(cmds, change)

	// ---- sign, submit ----
	var signKID string
	sign := &cobra.Command{
		Use:   "sign PROPOSAL [--kid KID]",
		Short: "review a proposal and add this machine's signature",
		Long: lines("Shows what the proposal changes in plain words, checks it against this machine's verified",
			"chain when it has one, then adds the signature of the signer key --kid (default: the only key",
			"here) and writes the file back. Signing twice with the same key changes nothing. Pass the",
			"file to the next signer, or 'submit' it once enough have signed."),
		Example:     lines("  admrl control sign default-v1.proposal.json", "  admrl control sign default-v2.proposal.json --kid bob"),
		Annotations: map[string]string{annNoStore: "1"},
		Args:        posArgs(1, 1, "proposal"),
		RunE:        func(cmd *cobra.Command, a []string) error { return e.controlSign(cmd.Context(), keys, signKID, a[0]) },
	}
	sign.Flags().StringVar(&signKID, "kid", "", "signer key to sign with (default: the only one here)")
	var subF ctlSubmitFlags
	submit := &cobra.Command{
		Use:   "submit PROPOSAL [--accept-docs VERSION]",
		Short: "verify a signed proposal and upload it",
		Long: lines("Verifies on this machine that the proposal has enough signatures (version 1: its own",
			"threshold; later versions: the current threshold and its own; a delegation: the newest set's",
			"threshold), uploads it and keeps the verified chain on this machine.",
			"",
			"The first upload of a key set name asks you to confirm that you have read the customer-held",
			"control documentation: it prints the address and the three things to understand, then you",
			"type the key set name. A script passes the documentation version the API names with",
			"--accept-docs. Later versions of the same name are not asked."),
		Example: lines("  admrl control submit default-v2.proposal.json", "  admrl control submit default-v1.proposal.json --accept-docs 2026-12-19"),
		Args:    posArgs(1, 1, "proposal"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.controlSubmit(cmd.Context(), keys, &subF, a[0]) },
	}
	subF.df.bind(submit.Flags(), flagsDoc)
	submit.Flags().StringVar(&subF.acceptDocs, "accept-docs", "", "documentation `VERSION` you have read (for scripts; the first upload of a key set name)")
	cmds = append(cmds, sign, submit)

	// ---- delegate ----
	var dF ctlDelegateFlags
	dNew := &cobra.Command{
		Use:   "new [--name NAME] --delegate FILE --classes CLASS,... --scope FLEET,...|* --days N",
		Short: "propose a delegation to a day-to-day signer",
		Long: lines("Writes a delegation proposal: the delegate (a public signer file) may approve the classes",
			"(config, command, session, release, trust, secret) for the fleets in --scope (names or ids, or *",
			"for every fleet) for N days (at most 90). It needs the threshold of the newest key set: 'sign'",
			"and 'submit' it like a key set change."),
		Example: lines("  admrl control delegate new --delegate ci.signer.json --classes config,release --scope prod --days 30",
			"  admrl control delegate new --delegate eng.signer.json --classes command,session --scope '*' --days 7"),
		Args: posArgs(0, 0),
		RunE: func(cmd *cobra.Command, _ []string) error { return e.delegateNew(cmd.Context(), keys, &dF) },
	}
	dF.df.bind(dNew.Flags(), flagsDoc)
	nameFlag(dNew, &dF.name)
	dNew.Flags().StringVar(&dF.delegate, "delegate", "", "public signer `FILE` of the delegate (required)")
	dNew.Flags().StringSliceVar(&dF.classes, "classes", nil, "classes it may approve, comma separated (required)")
	dNew.Flags().StringSliceVar(&dF.scope, "scope", nil, "fleet names or ids, comma separated, or * (required)")
	dNew.Flags().IntVar(&dF.days, "days", 0, "lifetime in days, 1 to 90 (required)")
	dNew.Flags().StringVar(&dF.out, "out", "", "proposal `FILE` (default NAME-delegation-ID.proposal.json)")
	enum(dNew, "classes", core.Classes()...)
	var dlF ctlReadFlags
	dList := &cobra.Command{
		Use: "list [--name NAME] [--json]", Short: "list the stored delegations",
		Example: lines("  admrl control delegate list", "  admrl control delegate list --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.delegateList(cmd.Context(), keys, &dlF) },
	}
	dlF.bind(dList)
	var dsF ctlReadFlags
	dShow := &cobra.Command{
		Use: "show ID [--name NAME] [--json]", Short: "show one delegation, verified against the local chain",
		Example: "  admrl control delegate show 0123456789abcdef0123456789abcdef",
		Args:    posArgs(1, 1, "id"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.delegateShow(cmd.Context(), keys, &dsF, a[0]) },
	}
	dsF.bind(dShow)
	cmds = append(cmds, group("delegate", "create and list delegations", "",
		lines("  admrl control delegate new --delegate ci.signer.json --classes config --scope prod --days 30", "  admrl control delegate list"),
		dNew, dList, dShow))

	// ---- status, verify ----
	var stF ctlReadFlags
	status := &cobra.Command{
		Use:   "status [--name NAME] [--json]",
		Short: "show the newest key set, the fleets following it and its delegations",
		Long: lines("Shows the newest version, mode, threshold, signers and fingerprint, verified against this",
			"machine's chain (which it brings up to date). Without a local chain it shows what the API says",
			"and marks it not verified locally."),
		Example: lines("  admrl control status", "  admrl control status --name pilot --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.controlStatus(cmd.Context(), keys, &stF) },
	}
	stF.bind(status)
	var vF ctlReadFlags
	verify := &cobra.Command{
		Use:   "verify [--name NAME] [--json]",
		Short: "compare what each device reports with the local verified chain",
		Long: lines("Lists every device of the fleets that follow the key set with what it reports (organisation,",
			"version, fingerprint, mode, refused counts, conditions) and compares the fingerprint with this",
			"machine's verified chain, not with the API's opinion. Exits 1 when a device reports another",
			"key set or organisation. Needs organisation admin."),
		Example: lines("  admrl control verify", "  admrl control verify --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.controlVerify(cmd.Context(), keys, &vF) },
	}
	vF.bind(verify)
	cmds = append(cmds, status, verify)

	// ---- follow, unfollow, export ----
	var fF ctlReadFlags
	follow := &cobra.Command{
		Use:   "follow FLEET [--name NAME]",
		Short: "make a fleet follow the key set",
		Long: lines("Switches the fleet to the key set; its online devices receive it at once and pin it.",
			"Following an enforcing key set asks you to confirm by typing its name."),
		Example: lines("  admrl control follow prod", "  admrl control follow pilot-fleet --name pilot"),
		Args:    posArgs(1, 1, "fleet"),
		RunE: func(cmd *cobra.Command, a []string) error {
			return e.controlFollow(cmd.Context(), keys, &fF, a[0], true)
		},
	}
	fF.df.bind(follow.Flags(), flagsDoc)
	nameFlag(follow, &fF.name)
	var ufF ctlReadFlags
	unfollow := &cobra.Command{
		Use:   "unfollow FLEET",
		Short: "stop a fleet following a key set",
		Long: lines("Clears the fleet's key set. Devices keep the key set they pinned: only a key set change",
			"to observe relaxes an enforcing device."),
		Example: "  admrl control unfollow prod",
		Args:    posArgs(1, 1, "fleet"),
		RunE: func(cmd *cobra.Command, a []string) error {
			return e.controlFollow(cmd.Context(), keys, &ufF, a[0], false)
		},
	}
	ufF.df.bind(unfollow.Flags(), flagsDoc)
	var exF ctlReadFlags
	var exOut string
	export := &cobra.Command{
		Use:   "export [--name NAME] --out FILE",
		Short: "write the verified chain as the file a device takes",
		Long: lines("Writes the newest verified versions (at most 16) as the chain a device enrols from at the",
			"device ('admrl org-control enrol FILE', or the installer's preload/org-control.cbor), and",
			"prints the fingerprint the device shows."),
		Example: "  admrl control export --out org-control.cbor",
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.controlExport(cmd.Context(), keys, &exF, exOut) },
	}
	exF.df.bind(export.Flags(), flagsDoc)
	nameFlag(export, &exF.name)
	export.Flags().StringVar(&exOut, "out", "", "chain `FILE` to write (required)")
	cmds = append(cmds, follow, unfollow, export)

	g := group("control", "hold control of your devices with your own keys (key sets, delegations)", controlLong,
		lines("  admrl control signer new --kid alice",
			"  admrl control init --threshold 2 --signer alice.signer.json --signer bob.signer.json --signer carol.signer.json",
			"  admrl control sign default-v1.proposal.json",
			"  admrl control submit default-v1.proposal.json",
			"  admrl control follow prod",
			"  admrl control verify"), cmds...)
	g.PersistentFlags().StringVar(&keys, "keys", "", "keys `DIR` (default $ADMRL_CONTROL_KEYS, then ~/.admrl-control)")
	return g
}

func nameFlag(c *cobra.Command, name *string) {
	c.Flags().StringVar(name, "name", "default", "key set `NAME` within the organisation")
}

type ctlInitFlags struct {
	df              docFlags
	name, mode, out string
	threshold       int
	signers         stringList
}

type ctlChangeFlags struct {
	df                  docFlags
	name, mode, out     string
	threshold           int
	add, remove, revoke stringList
}

type ctlDelegateFlags struct {
	df                  docFlags
	name, delegate, out string
	classes, scope      []string
	days                int
}

type ctlSubmitFlags struct {
	df         docFlags
	acceptDocs string
}

type ctlReadFlags struct {
	df   docFlags
	name string
	json bool
}

func (f *ctlReadFlags) bind(c *cobra.Command) {
	f.df.bind(c.Flags(), flagsDoc)
	nameFlag(c, &f.name)
	c.Flags().BoolVar(&f.json, "json", false, "print JSON")
}

// ---- signer ----

func (e *Env) signerNew(keysFlag, kid, out string) error {
	if !kidRe.MatchString(kid) {
		return usageErr("--kid %q: use up to 64 letters, digits and ._@+- (required)", kid)
	}
	dir, err := e.controlKeys(keysFlag, true)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(keyPath(dir, kid)); err == nil {
		return fmt.Errorf("a signer key %q exists already in %s", kid, dir)
	}
	if out == "" {
		out = kid + ".signer.json"
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s already exists: choose another file with --out", out)
	}
	k, err := core.GenerateSigner(kid, nil)
	if err != nil {
		return err
	}
	if err := writePrivate(keyPath(dir, kid), k.MarshalFile()); err != nil {
		return err
	}
	if err := writeNew(out, signerJSON(k.Signer())); err != nil {
		return fmt.Errorf("the key is stored, but the public signer file was not written (%w): 'admrl control signer show %s > FILE' writes it", err, kid)
	}
	fmt.Fprintf(e.stdout, "Private key:   %s (stays on this machine; back it up offline)\n", keyPath(dir, kid))
	fmt.Fprintf(e.stdout, "Public signer: %s (hand it to whoever builds the key set)\n", out)
	printSignerKeys(e.stdout, k.Signer())
	return nil
}

func printSignerKeys(w io.Writer, s core.Signer) {
	for _, k := range s.Keys {
		fmt.Fprintf(w, "  %-10s %s\n", k.Alg, keyFP(k))
	}
}

func (e *Env) signerList(keysFlag string) error {
	dir, err := e.controlKeys(keysFlag, false)
	if err != nil {
		return err
	}
	kids, err := signerKIDs(dir)
	if err != nil {
		return err
	}
	if len(kids) == 0 {
		fmt.Fprintf(e.stderr, "No signer keys in %s. Create one with 'admrl control signer new --kid NAME'.\n", dir)
		return nil
	}
	rows := [][]string{{"KID", "ED25519", "ML-DSA-87"}}
	for _, kid := range kids {
		k, err := readSignerKey(dir, kid)
		if err != nil {
			return err
		}
		s := k.Signer()
		rows = append(rows, []string{kid, keyFP(s.Keys[0])[:16], keyFP(s.Keys[1])[:16]})
	}
	return ui.Table(e.stdout, 2, rows, nil)
}

func (e *Env) signerShow(keysFlag, kid string) error {
	dir, err := e.controlKeys(keysFlag, false)
	if err != nil {
		return err
	}
	k, err := readSignerKey(dir, kid)
	if err != nil {
		return err
	}
	if _, err := e.stdout.Write(signerJSON(k.Signer())); err != nil {
		return err
	}
	printSignerKeys(e.stderr, k.Signer())
	return nil
}

// ---- proposals ----

func (e *Env) controlInit(ctx context.Context, keysFlag string, f *ctlInitFlags) error {
	if f.threshold < 1 {
		return usageErr("--threshold M is required (1 or more)")
	}
	if len(f.signers) == 0 {
		return usageErr("--signer FILE is required (repeat it for each signer)")
	}
	if f.mode != core.ModeObserve && f.mode != core.ModeEnforce {
		return usageErr("--mode %q: use observe or enforce", f.mode)
	}
	org, err := e.currentOrg(&f.df)
	if err != nil {
		return err
	}
	ctl, err := controlID(org, f.name)
	if err != nil {
		return err
	}
	keys, err := e.controlKeys(keysFlag, false)
	if err != nil {
		return err
	}
	lc, err := loadChain(keys, ctl)
	if err != nil {
		return err
	}
	if lc.set != nil {
		return fmt.Errorf("this machine already holds version %d of %s: use 'admrl control change'", lc.set.Version, ctl)
	}
	var signers []core.Signer
	for _, p := range f.signers {
		s, err := readSignerFile(p)
		if err != nil {
			return err
		}
		signers = append(signers, s)
	}
	ks := &core.KeySet{Schema: core.KeySetSchema, Org: ctl, Version: 1, Threshold: f.threshold, Signers: signers,
		Enforce: f.mode, NotBefore: e.now().UTC().Truncate(time.Second)}
	doc, err := core.EncodeKeySet(ks)
	if err != nil {
		return usageErr("%v", err)
	}
	cp := &controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalKeySet, Document: doc}, ks: ks}
	if f.mode == core.ModeEnforce {
		if err := e.confirmEnforce(ctx, ctl, ks.Threshold, "Version 1"); err != nil {
			return err
		}
	}
	return e.writeProposal(cp, f.out, fmt.Sprintf("%s-v1.proposal.json", controlNameOf(f.name)), "")
}

func controlNameOf(name string) string {
	if name == "" {
		return "default"
	}
	return name
}

func (e *Env) controlChange(cmd *cobra.Command, keysFlag string, f *ctlChangeFlags) error {
	ctx := cmd.Context()
	if f.mode != "" && f.mode != core.ModeObserve && f.mode != core.ModeEnforce {
		return usageErr("--mode %q: use observe or enforce", f.mode)
	}
	if len(f.add)+len(f.remove)+len(f.revoke) == 0 && f.threshold == 0 && f.mode == "" {
		return usageErr("nothing to change: give --add-signer, --remove-signer, --threshold, --mode or --revoke")
	}
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, true)
	if err != nil {
		return err
	}
	if lc.set == nil {
		return noKeySet(ctl)
	}
	cur := lc.set
	next := *cur
	next.Version = cur.Version + 1
	next.NotBefore = e.now().UTC().Truncate(time.Second)
	next.Signers = append([]core.Signer(nil), cur.Signers...)
	for _, kid := range f.remove {
		i := slices.IndexFunc(next.Signers, func(s core.Signer) bool { return s.KID == kid })
		if i < 0 {
			return usageErr("--remove-signer %q: not a signer of version %d", kid, cur.Version)
		}
		next.Signers = slices.Delete(next.Signers, i, i+1)
	}
	for _, p := range f.add {
		s, err := readSignerFile(p)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(next.Signers, func(x core.Signer) bool { return x.KID == s.KID }) {
			return usageErr("--add-signer %s: %q is a signer already (to replace its keys, also --remove-signer %s)", p, s.KID, s.KID)
		}
		next.Signers = append(next.Signers, s)
	}
	if f.threshold != 0 {
		next.Threshold = f.threshold
	}
	if f.mode != "" {
		next.Enforce = f.mode
	}
	if len(f.revoke) > 0 {
		for _, id := range f.revoke {
			if len(id) != 2*core.IDSize || strings.Trim(id, "0123456789abcdef") != "" {
				return usageErr("--revoke %q: a delegation id is 32 lowercase hex characters", id)
			}
		}
		next.RevokedDelegations = sortedUnique(append(append([]string(nil), cur.RevokedDelegations...), f.revoke...))
	}
	doc, err := core.EncodeKeySet(&next)
	if err != nil {
		return usageErr("%v", err)
	}
	if next.Enforce == core.ModeEnforce && cur.Enforce != core.ModeEnforce {
		if err := e.confirmEnforce(ctx, ctl, next.Threshold, fmt.Sprintf("Version %d", next.Version)); err != nil {
			return err
		}
	}
	cp := &controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalKeySet, Document: doc, Previous: lc.one(cur.Version)},
		ks: &next, prev: &lc.elems[cur.Version-1], prevSet: cur}
	return e.writeProposal(cp, f.out, fmt.Sprintf("%s-v%d.proposal.json", controlNameOf(f.name), next.Version), "verified against this machine's chain")
}

func (e *Env) delegateNew(ctx context.Context, keysFlag string, f *ctlDelegateFlags) error {
	if f.delegate == "" || len(f.classes) == 0 || len(f.scope) == 0 || f.days == 0 {
		return usageErr("--delegate, --classes, --scope and --days are required")
	}
	if f.days < 1 || f.days > 90 {
		return usageErr("--days %d: 1 to 90", f.days)
	}
	classes := sortedUnique(f.classes)
	for _, cl := range classes {
		if !slices.Contains(core.Classes(), cl) {
			return usageErr("--classes %q: use %s", cl, strings.Join(core.Classes(), ", "))
		}
	}
	del, err := readSignerFile(f.delegate)
	if err != nil {
		return err
	}
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	scope := []string{core.ScopeAll}
	if !slices.Contains(f.scope, core.ScopeAll) {
		scope = nil
		for _, s := range f.scope {
			id, err := resolve(ctx, c, "fleets", s)
			if err != nil {
				return err
			}
			scope = append(scope, id)
		}
		scope = sortedUnique(scope)
	} else if len(f.scope) > 1 {
		return usageErr("--scope '*' covers every fleet: give it alone")
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, true)
	if err != nil {
		return err
	}
	if lc.set == nil {
		return noKeySet(ctl)
	}
	var id [core.IDSize]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	now := e.now().UTC().Truncate(time.Second)
	d := &core.Delegation{Schema: core.DelegationSchema, ID: hex.EncodeToString(id[:]), Org: ctl, SetVersion: lc.set.Version,
		Delegate: del, Classes: classes, Scope: scope, NotBefore: now, NotAfter: now.Add(time.Duration(f.days) * 24 * time.Hour)}
	doc, err := core.EncodeDelegation(d)
	if err != nil {
		return usageErr("%v", err)
	}
	cp := &controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalDelegation, Document: doc, Previous: lc.one(lc.set.Version)},
		deleg: d, prev: &lc.elems[lc.set.Version-1], prevSet: lc.set}
	return e.writeProposal(cp, f.out, fmt.Sprintf("%s-delegation-%s.proposal.json", controlNameOf(f.name), d.ID[:8]), "verified against this machine's chain")
}

func (e *Env) writeProposal(cp *controlProposal, out, def, prevNote string) error {
	if out == "" {
		out = def
	}
	e.describe(cp, prevNote)
	if err := writeNew(out, cp.encode()); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "\nWrote %s. Next: each signer runs 'admrl control sign %s' (pass the file on), then 'admrl control submit %s'.\n", out, out, out)
	return nil
}

// describe prints a proposal in plain words.
func (e *Env) describe(cp *controlProposal, prevNote string) {
	w := e.stdout
	row := func(k, v string) { fmt.Fprintf(w, "  %-12s %s\n", k, v) }
	if cp.ks != nil {
		ks := cp.ks
		fmt.Fprintf(w, "Key set %s, version %d\n", ks.Org, ks.Version)
		row("fingerprint", docFP(cp.p.Document))
		prev := cp.prevSet
		if prev == nil {
			row("mode", ks.Enforce)
			row("threshold", fmt.Sprintf("%d of %d signers", ks.Threshold, len(ks.Signers)))
			for i, s := range ks.Signers {
				row(map[bool]string{true: "signers"}[i == 0], signerLine(s))
			}
			return
		}
		change := func(a, b string) string {
			if a == b {
				return b + " (unchanged)"
			}
			return a + " -> " + b
		}
		row("replaces", fmt.Sprintf("version %d, fingerprint %s (%s)", prev.Version, docFP(cp.prev.Doc), prevNote))
		row("mode", change(prev.Enforce, ks.Enforce))
		row("threshold", change(fmt.Sprintf("%d of %d", prev.Threshold, len(prev.Signers)), fmt.Sprintf("%d of %d", ks.Threshold, len(ks.Signers))))
		first := true
		line := func(mark string, s core.Signer) {
			row(map[bool]string{true: "signers"}[first], mark+" "+signerLine(s))
			first = false
		}
		for _, s := range ks.Signers {
			i := slices.IndexFunc(prev.Signers, func(p core.Signer) bool { return p.KID == s.KID })
			switch {
			case i < 0:
				line("added  ", s)
			case !sameSigner(prev.Signers[i], s):
				line("new keys", s)
			default:
				line("kept   ", s)
			}
		}
		for _, s := range prev.Signers {
			if !slices.ContainsFunc(ks.Signers, func(x core.Signer) bool { return x.KID == s.KID }) {
				line("removed", s)
			}
		}
		var added []string
		for _, id := range ks.RevokedDelegations {
			if !prev.Revoked(id) {
				added = append(added, id)
			}
		}
		if len(added) > 0 {
			row("revokes", strings.Join(added, ", "))
		}
		if ks.Enforce == core.ModeEnforce && prev.Enforce != core.ModeEnforce {
			fmt.Fprintln(w, "  This turns enforcement ON: devices refuse what your keys have not approved.")
		}
		return
	}
	d := cp.deleg
	fmt.Fprintf(w, "Delegation %s of %s\n", d.ID, d.Org)
	row("delegate", signerLine(d.Delegate))
	row("classes", strings.Join(d.Classes, ", "))
	if d.Scope[0] == core.ScopeAll {
		row("scope", "* (every fleet of the key set)")
	} else {
		row("scope", "fleets "+strings.Join(d.Scope, ", "))
	}
	row("valid", fmt.Sprintf("%s to %s (%.0f days)", d.NotBefore.Format(time.RFC3339), d.NotAfter.Format(time.RFC3339), d.NotAfter.Sub(d.NotBefore).Hours()/24))
	row("key set", fmt.Sprintf("version %d, fingerprint %s (%s)", cp.prevSet.Version, docFP(cp.prev.Doc), prevNote))
}

func (e *Env) controlSign(ctx context.Context, keysFlag, kid, path string) error {
	cp, err := readProposal(path)
	if err != nil {
		return err
	}
	if cp.st != nil {
		return usageErr("%s is an approval proposal: sign it with '%s approve sign %s'", path, e.name(), path)
	}
	dir, err := e.controlKeys(keysFlag, false)
	if err != nil {
		return err
	}
	if kid == "" {
		kids, err := signerKIDs(dir)
		if err != nil {
			return err
		}
		if len(kids) != 1 {
			return usageErr("%d signer keys in %s: name one with --kid", len(kids), dir)
		}
		kid = kids[0]
	}
	k, err := readSignerKey(dir, kid)
	if err != nil {
		return err
	}
	note, err := checkPrevious(dir, cp)
	if err != nil {
		return err
	}
	e.describe(cp, note)
	before, _ := cp.sigState()
	fmt.Fprintf(e.stdout, "  %-12s %s\n", "signatures", before)
	if cp.ks != nil && cp.ks.Enforce == core.ModeEnforce && (cp.prevSet == nil || cp.prevSet.Enforce != core.ModeEnforce) {
		if err := e.confirmEnforce(ctx, cp.ks.Org, cp.ks.Threshold, fmt.Sprintf("Signing version %d", cp.ks.Version)); err != nil {
			return err
		}
	}
	changed, err := cp.sign(k)
	if err != nil {
		return err
	}
	after, ready := cp.sigState()
	if !changed {
		fmt.Fprintf(e.stdout, "\nAlready signed by %s; %s unchanged.\n", kid, path)
	} else {
		if err := replaceFile(path, cp.encode(), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "\nSigned by %s. %s\n", kid, after)
	}
	if ready {
		fmt.Fprintf(e.stdout, "Enough signatures: 'admrl control submit %s'.\n", path)
	} else {
		fmt.Fprintf(e.stdout, "Pass %s to the next signer.\n", path)
	}
	return nil
}

// checkPrevious checks the proposal's previous element against this
// machine's chain and says how far it could.
func checkPrevious(keys string, cp *controlProposal) (string, error) {
	if cp.prev == nil {
		return "", nil
	}
	lc, err := loadChain(keys, cp.org())
	if err != nil {
		return "", err
	}
	v := cp.prevSet.Version
	switch {
	case lc.set != nil && v <= lc.set.Version:
		if !bytes.Equal(lc.elems[v-1].Doc, cp.prev.Doc) {
			return "", fmt.Errorf("REFUSED: the proposal's key set version %d is not the version %d of your verified chain: it was built on another history. Do not sign it", v, v)
		}
		if cp.ks != nil && v < lc.set.Version {
			return fmt.Sprintf("verified against your local chain, which is already at version %d: this proposal is out of date", lc.set.Version), nil
		}
		return "verified against your local chain", nil
	case lc.set != nil:
		return fmt.Sprintf("NOT verified: your local chain is at version %d; 'admrl control status' brings it up to date", lc.set.Version), nil
	}
	// Advance(nil) and not VerifyFirst: a version made by a rotation may
	// carry the signatures of two thresholds (2 x MaxSigs).
	if _, err := core.Advance(nil, cp.p.Previous); err != nil {
		return "", fmt.Errorf("the proposal's key set version %d is not signed by its own threshold: %w", v, err)
	}
	return "taken from the proposal file: this machine holds no chain to check it against", nil
}

// confirmEnforce asks for the control name before a step that turns
// enforcement on (the lock-out risk of C-D4).
func (e *Env) confirmEnforce(ctx context.Context, ctl string, threshold int, what string) error {
	_, name := splitControl(ctl)
	fmt.Fprintf(e.stderr, "%s turns ENFORCEMENT on for %s.\n", what, ctl)
	fmt.Fprintln(e.stderr, "Devices that follow it will refuse every action your keys have not approved.")
	fmt.Fprintln(e.stderr, "Admiral cannot undo this: only a key set change signed by your keys can.")
	fmt.Fprintf(e.stderr, "If fewer than %d of its signers keep their keys, these devices can only be recovered at the device.\n", threshold)
	return e.typeName(ctx, name, "not confirmed: nothing was written or signed")
}

// setPut is the body of PUT /v1/control/sets/{name}. The acknowledgement is
// sent only after the API asked for it, so an API that does not know the
// field (it rejects unknown fields) never sees it.
type setPut struct {
	Chain           []byte   `json:"chain"`
	Acknowledgement *docsAck `json:"acknowledgement,omitempty"`
}

type docsAck struct {
	DocsVersion string `json:"docs_version"`
}

// controlDocsURL is the page named when the API's answer carries none.
const controlDocsURL = "https://docs.admrl.co/core-concepts/customer-held-control"

// ackRequired returns the API's refusal of a first upload that carries no
// (or an out-of-date) documentation acknowledgement, else nil.
func ackRequired(err error) *api.Error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity && errorCode(ae) == "acknowledgement_required" {
		return ae
	}
	return nil
}

// acknowledgeDocs answers the API's acknowledgement_required: it prints the
// documentation address and the three points, then takes the typed key set
// name, or --accept-docs naming the version the API asked for. A refused
// answer or a terminal-less run without the flag is an error carrying the
// address.
func (e *Env) acknowledgeDocs(ctx context.Context, ae *api.Error, ctl, accepted string) (*docsAck, error) {
	version, _ := ae.Data["docs_version"].(string)
	docsURL, _ := ae.Data["docs_url"].(string)
	if docsURL == "" {
		docsURL = controlDocsURL
	}
	if version == "" {
		return nil, fmt.Errorf("refused (acknowledgement_required): %s", ae.Message)
	}
	if accepted != "" {
		if accepted != version {
			return nil, fmt.Errorf("--accept-docs %s is not the current documentation version %s: read %s, then pass --accept-docs %s", accepted, version, docsURL, version)
		}
		return &docsAck{DocsVersion: version}, nil
	}
	if !e.interactive() {
		return nil, fmt.Errorf("read %s first, then pass --accept-docs %s to continue", docsURL, version)
	}
	_, name := splitControl(ctl)
	w := e.stderr
	fmt.Fprintf(w, "Read %s before using customer-held control (documentation version %s).\n", docsURL, version)
	fmt.Fprintln(w, "  1. You hold the keys and Admiral cannot recover them.")
	fmt.Fprintln(w, "  2. Enforcing fleets need your approval for configuration changes, commands, updates, trust changes and remote sessions.")
	fmt.Fprintf(w, "  3. Leaving Admiral is device exit ('%s device exit'), and under enforce it needs your approval too: see docs.admrl.co/leaving-admiral.\n", e.name())
	if err := e.typeName(ctx, name, "not confirmed: nothing was uploaded"); err != nil {
		return nil, err
	}
	return &docsAck{DocsVersion: version}, nil
}

// typeName asks for the key set name and returns refusal unless the answer
// is exactly it.
func (e *Env) typeName(ctx context.Context, name, refusal string) error {
	fmt.Fprintf(e.stderr, "Type the key set name (%s) to continue: ", name)
	ch := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(e.stdin).ReadString('\n')
		ch <- strings.TrimSpace(s)
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(e.stderr)
		return ctx.Err()
	case s := <-ch:
		if s != name {
			if s == "" {
				fmt.Fprintln(e.stderr)
			}
			return errors.New(refusal)
		}
	}
	return nil
}

// ---- API ----

// controlSetup is the client, the keys directory and the control id of a
// command that talks to the API.
func (e *Env) controlSetup(df *docFlags, keysFlag, name string) (*api.Client, string, string, error) {
	c, err := e.docClient(df)
	if err != nil {
		return nil, "", "", err
	}
	ctl, err := controlID(c.OrgID, name)
	if err != nil {
		return nil, "", "", err
	}
	keys, err := e.controlKeys(keysFlag, true)
	return c, keys, ctl, err
}

func setPath(ctl string) string {
	_, name := splitControl(ctl)
	return "/v1/control/sets/" + url.PathEscape(name)
}

func ctlDo(ctx context.Context, c *api.Client, method, path string, q url.Values, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	resp, err := c.Raw(ctx, &api.Request{Method: method, Path: path, Query: q, Body: body})
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(api.Unwrap(resp.Body), out); err != nil {
		return fmt.Errorf("unexpected answer from %s: %w", path, err)
	}
	return nil
}

// controlRefusals explains the API's 422 error_code values.
var controlRefusals = map[string]string{
	"malformed":            "the API could not read it",
	"no_key_set":           "no key set is stored",
	"org":                  "it names another organisation or key set",
	"set_version":          "it names a key set version the API does not hold",
	"version":              "it is not the next version after the stored one: someone submitted a change first; run 'admrl control status' and build on the newest version",
	"threshold":            "it has fewer signatures of the new set than the new threshold",
	"previous":             "it has fewer signatures of the current set than the current threshold",
	"revoked":              "the delegation is revoked by the newest key set",
	"delegation_threshold": "the delegation has fewer signatures than the newest key set's threshold",
	"control_id":           "the key set's organisation field does not match this organisation and --name",
	"too_many_controls":    "the organisation already has 16 key sets",
	"history":              "the first upload must start at version 1",
	"too_many_delegations": "256 delegations are live already: revoke some or let them expire",
	"delegation_id":        "the delegation id does not match the document",
	"unknown_control":      "no key set is stored for it: submit one first",
	"microcontroller":      "the fleet holds microcontroller devices, which cannot verify a key set",
}

func controlAPIError(err error, what string) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	code, _ := ae.Data["error_code"].(string)
	switch {
	case ae.Status == http.StatusPaymentRequired:
		return fmt.Errorf("%s: this Admiral API does not offer customer-held control to this organisation yet (402); it is available to every organisation once the API is updated", what)
	case ae.Status == http.StatusConflict:
		return &exitErr{code: exitConflict, err: fmt.Errorf("%s: the API holds another document for this version or id: someone submitted a different change first. Run 'admrl control status' and start again from the newest version", what)}
	case ae.Status == http.StatusUnprocessableEntity:
		if m, ok := controlRefusals[code]; ok {
			return fmt.Errorf("%s: refused (%s): %s", what, code, m)
		}
		return fmt.Errorf("%s: refused (%s): %s", what, code, ae.Message)
	}
	return docAPIError(err, what)
}

func noKeySet(ctl string) error {
	return fmt.Errorf("no key set for %s: create one with 'admrl control init'", ctl)
}

func forkError(ctl string, err error) error {
	return fmt.Errorf("REFUSED: the API serves a key set history for %s that does not follow your verified local chain (%v). Nothing was taken. Do not sign, follow or export until you know why: compare 'admrl control status' with the other signers", ctl, err)
}

type chainView struct {
	ControlID string `json:"control_id"`
	From      int64  `json:"from"`
	To        int64  `json:"to"`
	Newest    int64  `json:"newest"`
	Chain     []byte `json:"chain"`
}

type setView struct {
	ControlID   string `json:"control_id"`
	Name        string `json:"name"`
	Version     int64  `json:"version"`
	Mode        string `json:"mode"`
	Threshold   int    `json:"threshold"`
	Fingerprint string `json:"fingerprint"`
	Signers     []struct {
		KID  string `json:"kid"`
		Keys []struct {
			Alg         string `json:"alg"`
			Fingerprint string `json:"fingerprint"`
		} `json:"keys"`
	} `json:"signers"`
	RevokedDelegations []string `json:"revoked_delegations"`
}

// syncChain brings this machine's chain of ctl up to the API's newest: every
// version the API serves is verified on top of the local newest (Advance)
// before it is stored. With no local chain and adopt it takes the API's
// history from version 1, verified on its signatures, and says so; without
// adopt it leaves the chain empty. Another history is an error.
func (e *Env) syncChain(ctx context.Context, c *api.Client, keys, ctl string, adopt bool) (*localChain, error) {
	lc, err := loadChain(keys, ctl)
	if err != nil {
		return nil, err
	}
	if lc.set == nil && !adopt {
		return lc, nil
	}
	first := lc.set == nil
	from := max(int64(len(lc.elems)), 1)
	for {
		var cv chainView
		err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/chain", url.Values{"from": {strconv.FormatInt(from, 10)}}, nil, &cv)
		if api.IsStatus(err, http.StatusNotFound) {
			return lc, e.apiBehind(ctx, c, lc)
		}
		if err != nil {
			return nil, controlAPIError(err, "read the key set chain of "+ctl)
		}
		if cv.ControlID != ctl || cv.From != from || cv.To < from || cv.To > cv.Newest {
			return nil, forkError(ctl, fmt.Errorf("the API answered versions %d-%d of %q for %d", cv.From, cv.To, cv.ControlID, from))
		}
		if _, err := lc.advance(cv.Chain); err != nil {
			return nil, forkError(ctl, err)
		}
		if int64(len(lc.elems)) < cv.To {
			return nil, forkError(ctl, fmt.Errorf("the chain served for versions %d-%d ends at %d", cv.From, cv.To, len(lc.elems)))
		}
		if cv.To >= cv.Newest {
			break
		}
		if cv.To <= from {
			return nil, fmt.Errorf("the API serves no versions after %d of %s while saying %d is the newest", cv.To, ctl, cv.Newest)
		}
		from = cv.To
	}
	if first && lc.set != nil {
		fmt.Fprintf(e.stderr, "%s: this machine had no chain of %s: took the API's versions 1-%d, verified on their signatures from version 1.\n", e.name(), ctl, lc.set.Version)
		fmt.Fprintf(e.stderr, "Compare the fingerprint %s with a signer who holds the chain.\n", lc.fingerprint(lc.set.Version))
	}
	return lc, nil
}

// apiBehind handles a chain request past the API's newest: the API holds
// no key set, or fewer versions than this machine. Its newest must then be
// the same document as the local one of that version.
func (e *Env) apiBehind(ctx context.Context, c *api.Client, lc *localChain) error {
	var sv setView
	err := ctlDo(ctx, c, http.MethodGet, setPath(lc.ctl), nil, nil, &sv)
	if api.IsStatus(err, http.StatusNotFound) {
		if lc.set != nil {
			fmt.Fprintf(e.stderr, "%s: the API holds no key set for %s; this machine holds version %d (submit it again).\n", e.name(), lc.ctl, lc.set.Version)
		}
		return nil
	}
	if err != nil {
		return controlAPIError(err, "read the key set "+lc.ctl)
	}
	if lc.set == nil || sv.Version < 1 || sv.Version >= int64(len(lc.elems)) {
		return forkError(lc.ctl, fmt.Errorf("the API says its newest is version %d but serves no chain for it", sv.Version))
	}
	var cv chainView
	if err := ctlDo(ctx, c, http.MethodGet, setPath(lc.ctl)+"/chain", url.Values{"from": {strconv.FormatInt(sv.Version, 10)}}, nil, &cv); err != nil {
		return controlAPIError(err, "read the key set chain of "+lc.ctl)
	}
	ch, err := core.ParseChain(cv.Chain)
	if err != nil {
		return forkError(lc.ctl, err)
	}
	if !bytes.Equal(ch.Sets[0].Doc, lc.elems[sv.Version-1].Doc) {
		return forkError(lc.ctl, fmt.Errorf("another document for version %d", sv.Version))
	}
	fmt.Fprintf(e.stderr, "%s: the API holds version %d of %s; this machine holds version %d.\n", e.name(), sv.Version, lc.ctl, lc.set.Version)
	return nil
}

func (e *Env) controlSubmit(ctx context.Context, keysFlag string, f *ctlSubmitFlags, path string) error {
	df := &f.df
	cp, err := readProposal(path)
	if err != nil {
		return err
	}
	if cp.st != nil {
		return usageErr("%s is an approval proposal: upload it with '%s approve submit %s'", path, e.name(), path)
	}
	if state, ok := cp.sigState(); !ok {
		return fmt.Errorf("not enough signatures yet: %s", state)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	ctl := cp.org()
	if org, _ := splitControl(ctl); !strings.EqualFold(org, c.OrgID) {
		return usageErr("the proposal is for organisation %s, the current one is %s: pass --org %s", org, c.OrgID, org)
	}
	keys, err := e.controlKeys(keysFlag, true)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, true)
	if err != nil {
		return err
	}
	if cp.deleg != nil {
		return e.submitDelegation(ctx, c, lc, cp)
	}
	ks, el := cp.ks, core.SignedKeySet{Doc: cp.p.Document, Signatures: cp.p.Signatures}
	if lc.set != nil && ks.Version <= lc.set.Version {
		if bytes.Equal(lc.elems[ks.Version-1].Doc, el.Doc) {
			fmt.Fprintf(e.stdout, "Version %d of %s is stored already (fingerprint %s).\n", ks.Version, ctl, docFP(el.Doc))
			return nil
		}
		return fmt.Errorf("version %d of %s exists already with another document: this proposal is out of date; build a new one with 'admrl control change'", ks.Version, ctl)
	}
	var chain []core.SignedKeySet
	if ks.Version == 1 {
		if _, err := core.VerifyFirst(el.Doc, el.Signatures); err != nil {
			return fmt.Errorf("refused on this machine: %w", err)
		}
		chain = []core.SignedKeySet{el}
	} else {
		if lc.set == nil || lc.set.Version != ks.Version-1 {
			have := uint64(0)
			if lc.set != nil {
				have = lc.set.Version
			}
			return fmt.Errorf("the proposal follows version %d, but the verified chain of %s is at version %d", ks.Version-1, ctl, have)
		}
		if !bytes.Equal(lc.elems[ks.Version-2].Doc, cp.prev.Doc) {
			return forkError(ctl, fmt.Errorf("the proposal's version %d is not the verified one", ks.Version-1))
		}
		if _, err := core.VerifyNext(lc.set, el.Doc, el.Signatures); err != nil {
			return fmt.Errorf("refused on this machine: %w", err)
		}
		chain = []core.SignedKeySet{lc.elems[ks.Version-2], el}
	}
	b, err := core.EncodeChain(&core.Chain{Sets: chain})
	if err != nil {
		return err
	}
	var res struct {
		Version     uint64  `json:"version"`
		Fingerprint string  `json:"fingerprint"`
		Stored      []int64 `json:"stored"`
	}
	what := "submit version " + strconv.FormatUint(ks.Version, 10) + " of " + ctl
	body := setPut{Chain: b}
	err = ctlDo(ctx, c, http.MethodPut, setPath(ctl), nil, body, &res)
	if ae := ackRequired(err); ae != nil {
		if body.Acknowledgement, err = e.acknowledgeDocs(ctx, ae, ctl, f.acceptDocs); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		err = ctlDo(ctx, c, http.MethodPut, setPath(ctl), nil, body, &res)
	}
	if err != nil {
		return controlAPIError(err, what)
	}
	if err := lc.push(el); err != nil {
		return fmt.Errorf("stored by the API, but not kept on this machine: %w", err)
	}
	fp := docFP(el.Doc)
	fmt.Fprintf(e.stdout, "Stored version %d of %s.\n  fingerprint  %s\n  mode         %s\n", ks.Version, ctl, fp, ks.Enforce)
	if res.Fingerprint != fp || res.Version != ks.Version {
		fmt.Fprintf(e.stderr, "%s: WARNING: the API reports version %d with fingerprint %s; run 'admrl control status'.\n", e.name(), res.Version, res.Fingerprint)
	}
	if ks.Version == 1 {
		fmt.Fprintf(e.stdout, "Next: 'admrl control follow FLEET' to deliver it to a fleet's devices.\n")
	} else {
		fmt.Fprintf(e.stdout, "Devices of the fleets that follow it receive it when online; check with 'admrl control verify'.\n")
	}
	return nil
}

type delegationView struct {
	ID         string    `json:"id"`
	ControlID  string    `json:"control_id"`
	Delegate   string    `json:"delegate"`
	Classes    []string  `json:"classes"`
	Scope      []string  `json:"scope"`
	SetVersion int64     `json:"set_version"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Expired    bool      `json:"expired"`
	Revoked    bool      `json:"revoked"`
	CreatedAt  time.Time `json:"created_at"`
	Delegation []byte    `json:"delegation,omitempty"`
}

func (e *Env) submitDelegation(ctx context.Context, c *api.Client, lc *localChain, cp *controlProposal) error {
	if lc.set == nil {
		return noKeySet(cp.org())
	}
	d, err := core.VerifyDelegation(lc.set, cp.p.Document, cp.p.Signatures)
	if err != nil {
		return fmt.Errorf("refused on this machine against key set version %d: %w", lc.set.Version, err)
	}
	if !e.now().Before(d.NotAfter) {
		return fmt.Errorf("the delegation expired at %s", d.NotAfter.Format(time.RFC3339))
	}
	signed, err := cborDet.Marshal(&core.SignedDelegation{Doc: cp.p.Document, Signatures: cp.p.Signatures})
	if err != nil {
		return err
	}
	var v delegationView
	if err := ctlDo(ctx, c, http.MethodPut, setPath(d.Org)+"/delegations/"+d.ID, nil, map[string][]byte{"delegation": signed}, &v); err != nil {
		return controlAPIError(err, "submit delegation "+d.ID)
	}
	fmt.Fprintf(e.stdout, "Stored delegation %s: %s may approve %s for %s until %s.\n", d.ID, d.Delegate.KID,
		strings.Join(d.Classes, ", "), scopeText(d.Scope), d.NotAfter.Format(time.RFC3339))
	return nil
}

func scopeText(scope []string) string {
	if len(scope) == 1 && scope[0] == core.ScopeAll {
		return "every fleet"
	}
	return "fleets " + strings.Join(scope, ", ")
}

// ---- read commands ----

func delegationState(v delegationView, local *core.KeySet, now time.Time) string {
	switch {
	case local != nil && local.Revoked(v.ID), local == nil && v.Revoked:
		return "revoked"
	case !now.Before(v.NotAfter):
		return "expired"
	}
	return "live"
}

func (e *Env) delegateList(ctx context.Context, keysFlag string, f *ctlReadFlags) error {
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, false)
	if err != nil {
		return err
	}
	var list []delegationView
	if err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/delegations", nil, nil, &list); err != nil {
		return controlAPIError(err, "list the delegations of "+ctl)
	}
	now := e.now()
	if f.json {
		for i := range list {
			st := delegationState(list[i], lc.set, now)
			list[i].Revoked, list[i].Expired = st == "revoked", !now.Before(list[i].NotAfter)
		}
		return writeJSON(e.stdout, list)
	}
	if len(list) == 0 {
		fmt.Fprintf(e.stderr, "No delegations for %s.\n", ctl)
		return nil
	}
	return ui.Table(e.stdout, 2, delegationRows(list, lc.set, now), nil)
}

func delegationRows(list []delegationView, local *core.KeySet, now time.Time) [][]string {
	rows := [][]string{{"ID", "DELEGATE", "CLASSES", "SCOPE", "NOT AFTER", "STATE"}}
	for _, v := range list {
		scope := strings.Join(v.Scope, ",")
		rows = append(rows, dashed([]string{v.ID, v.Delegate, strings.Join(v.Classes, ","), scope,
			v.NotAfter.UTC().Format(time.RFC3339), delegationState(v, local, now)}))
	}
	return rows
}

func writeJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func (e *Env) delegateShow(ctx context.Context, keysFlag string, f *ctlReadFlags, id string) error {
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, false)
	if err != nil {
		return err
	}
	var v delegationView
	if err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/delegations/"+url.PathEscape(id), nil, nil, &v); err != nil {
		return controlAPIError(err, "read delegation "+id)
	}
	verdict, d := "as the API says, not verified locally: this machine holds no chain of "+ctl, (*core.Delegation)(nil)
	if lc.set != nil {
		sd, err := parseSignedDelegation(v.Delegation)
		if err == nil {
			d, err = core.VerifyDelegation(lc.set, sd.Doc, sd.Signatures)
		}
		if err == nil && d.ID != id {
			err = fmt.Errorf("the API answered delegation %s", d.ID)
		}
		if err != nil {
			verdict, d = "NOT VALID against your verified key set version "+strconv.FormatUint(lc.set.Version, 10)+": "+err.Error(), nil
		} else {
			verdict = "verified against your local chain (key set version " + strconv.FormatUint(lc.set.Version, 10) + ")"
		}
	}
	if d != nil { // show what was verified, not the API's summary
		v.Delegate, v.Classes, v.Scope, v.NotBefore, v.NotAfter = d.Delegate.KID, d.Classes, d.Scope, d.NotBefore, d.NotAfter
		v.SetVersion = int64(min(d.SetVersion, 1<<62))
	}
	state := delegationState(v, lc.set, e.now())
	if f.json {
		v.Delegation = nil
		return writeJSON(e.stdout, struct {
			delegationView
			State    string `json:"state"`
			Verified bool   `json:"verified"`
			Verdict  string `json:"verification"`
		}{v, state, d != nil, verdict})
	}
	w := e.stdout
	fmt.Fprintf(w, "Delegation %s of %s\n", v.ID, ctl)
	fmt.Fprintf(w, "  %-12s %s\n", "delegate", v.Delegate)
	if d != nil {
		fmt.Fprintf(w, "  %-12s %s\n", "keys", signerLine(d.Delegate))
	}
	fmt.Fprintf(w, "  %-12s %s\n", "classes", strings.Join(v.Classes, ", "))
	fmt.Fprintf(w, "  %-12s %s\n", "scope", scopeText(v.Scope))
	fmt.Fprintf(w, "  %-12s %s to %s\n", "valid", v.NotBefore.UTC().Format(time.RFC3339), v.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "  %-12s %s\n", "state", state)
	fmt.Fprintf(w, "  %-12s %s\n", "checked", verdict)
	return nil
}

type devicesView struct {
	ControlID string   `json:"control_id"`
	Newest    int64    `json:"newest"`
	Fleets    []string `json:"fleets"`
	Devices   []struct {
		DeviceID        string `json:"device_id"`
		Name            string `json:"name"`
		FleetID         string `json:"fleet_id"`
		AgentVersion    string `json:"agent_version,omitempty"`
		AgentTooOld     bool   `json:"agent_too_old"`
		Microcontroller bool   `json:"microcontroller"`
		// TrustPending is the device's open pending trust item while the
		// key set enforces (absent from an older API).
		TrustPending string `json:"trust_pending,omitempty"`
		Reported     *struct {
			Org         string            `json:"org"`
			SetVersion  uint64            `json:"set_version"`
			Fingerprint string            `json:"fingerprint"`
			Mode        string            `json:"mode"`
			Refused     map[string]uint64 `json:"refused,omitempty"`
		} `json:"reported"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"devices"`
	Pagination struct {
		Page       int `json:"page"`
		TotalPages int `json:"totalPages"`
	} `json:"pagination"`
}

type ctlStatusOut struct {
	ControlID   string           `json:"control_id"`
	Name        string           `json:"name"`
	Version     uint64           `json:"version"`
	Fingerprint string           `json:"fingerprint"`
	Mode        string           `json:"mode"`
	Threshold   int              `json:"threshold"`
	Signers     []ctlSignerOut   `json:"signers"`
	Revoked     []string         `json:"revoked_delegations"`
	Verified    bool             `json:"verified"`
	Verdict     string           `json:"verification"`
	Fleets      []string         `json:"fleets"`
	Delegations []delegationView `json:"delegations"`
	// PendingItems is the number of items waiting for approval, when the
	// API serves the list.
	PendingItems *int64 `json:"pending_items,omitempty"`
}

type ctlSignerOut struct {
	KID     string `json:"kid"`
	Ed25519 string `json:"ed25519"`
	MLDSA87 string `json:"ml_dsa_87"`
}

func (e *Env) controlStatus(ctx context.Context, keysFlag string, f *ctlReadFlags) error {
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, false)
	if err != nil {
		return err
	}
	var sv setView
	err = ctlDo(ctx, c, http.MethodGet, setPath(ctl), nil, nil, &sv)
	noRemote := api.IsStatus(err, http.StatusNotFound)
	if err != nil && !noRemote {
		return controlAPIError(err, "read the key set "+ctl)
	}
	if noRemote && lc.set == nil {
		return noKeySet(ctl)
	}
	_, name := splitControl(ctl)
	out := ctlStatusOut{ControlID: ctl, Name: name, Fleets: []string{}, Delegations: []delegationView{}}
	if lc.set != nil {
		s := lc.set
		out.Version, out.Fingerprint, out.Mode, out.Threshold, out.Revoked = s.Version, lc.fingerprint(s.Version), s.Enforce, s.Threshold, s.RevokedDelegations
		for _, sg := range s.Signers {
			out.Signers = append(out.Signers, ctlSignerOut{sg.KID, keyFP(sg.Keys[0]), keyFP(sg.Keys[1])})
		}
		out.Verified, out.Verdict = true, "verified against your local chain"
		if noRemote {
			out.Verdict += "; the API holds no key set for it"
		}
	} else {
		out.Version, out.Fingerprint, out.Mode, out.Threshold, out.Revoked = uint64(max(sv.Version, 0)), sv.Fingerprint, sv.Mode, sv.Threshold, sv.RevokedDelegations
		for _, sg := range sv.Signers {
			so := ctlSignerOut{KID: sg.KID}
			for _, k := range sg.Keys {
				if k.Alg == "Ed25519" {
					so.Ed25519 = k.Fingerprint
				} else {
					so.MLDSA87 = k.Fingerprint
				}
			}
			out.Signers = append(out.Signers, so)
		}
		out.Verdict = "as the API says, not verified locally: this machine holds no chain of " + ctl
	}
	if out.Revoked == nil {
		out.Revoked = []string{}
	}
	fleetsNote := ""
	if !noRemote {
		var dv devicesView
		switch err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/devices", url.Values{"page": {"1"}, "limit": {"1"}}, nil, &dv); {
		case api.IsStatus(err, http.StatusForbidden):
			fleetsNote = "(listing fleets needs organisation admin)"
		case err != nil:
			return controlAPIError(err, "list the fleets that follow "+ctl)
		default:
			out.Fleets = append(out.Fleets, dv.Fleets...)
		}
		if err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/delegations", nil, nil, &out.Delegations); err != nil {
			return controlAPIError(err, "list the delegations of "+ctl)
		}
		if n, ok := pendingCount(ctx, c, ctl); ok {
			out.PendingItems = &n
		}
	}
	now := e.now()
	for i := range out.Delegations {
		st := delegationState(out.Delegations[i], lc.set, now)
		out.Delegations[i].Revoked, out.Delegations[i].Expired = st == "revoked", !now.Before(out.Delegations[i].NotAfter)
	}
	if f.json {
		return writeJSON(e.stdout, out)
	}
	w := e.stdout
	row := func(k, v string) { fmt.Fprintf(w, "%-12s %s\n", k, v) }
	row("Key set", ctl+" (name "+name+")")
	row("Version", fmt.Sprintf("%d   %s", out.Version, out.Verdict))
	row("Fingerprint", out.Fingerprint)
	row("Mode", out.Mode)
	row("Threshold", fmt.Sprintf("%d of %d signers", out.Threshold, len(out.Signers)))
	for i, s := range out.Signers {
		row(map[bool]string{true: "Signers"}[i == 0], fmt.Sprintf("%s  Ed25519 %.16s  ML-DSA-87 %.16s", s.KID, s.Ed25519, s.MLDSA87))
	}
	if len(out.Revoked) > 0 {
		row("Revoked", strings.Join(out.Revoked, ", "))
	}
	switch {
	case fleetsNote != "":
		row("Fleets", fleetsNote)
	case len(out.Fleets) == 0:
		row("Fleets", "none follow it ('admrl control follow FLEET')")
	default:
		row("Fleets", strings.Join(out.Fleets, ", "))
	}
	if out.PendingItems != nil {
		row("Pending", fmt.Sprintf("%d items wait for approval ('%s approve list')", *out.PendingItems, e.name()))
	}
	if len(out.Delegations) == 0 {
		row("Delegations", "none")
		return nil
	}
	fmt.Fprintln(w, "Delegations")
	return ui.Table(w, 2, delegationRows(out.Delegations, lc.set, now), nil)
}

type verifyRow struct {
	DeviceID        string            `json:"device_id"`
	Name            string            `json:"name"`
	FleetID         string            `json:"fleet_id"`
	Org             string            `json:"org,omitempty"`
	Version         uint64            `json:"version,omitempty"`
	Fingerprint     string            `json:"fingerprint,omitempty"`
	Mode            string            `json:"mode,omitempty"`
	Refused         map[string]uint64 `json:"refused,omitempty"`
	Conditions      []string          `json:"conditions"`
	AgentTooOld     bool              `json:"agent_too_old"`
	Microcontroller bool              `json:"microcontroller"`
	// TrustPending is the device's pending trust item, as the API says.
	TrustPending string `json:"trust_pending,omitempty"`
	// Result: match, behind (an older verified version), none (nothing
	// reported), other_org, unknown_version, wrong_fingerprint.
	Result string `json:"result"`
}

func (e *Env) controlVerify(ctx context.Context, keysFlag string, f *ctlReadFlags) error {
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, true)
	if err != nil {
		return err
	}
	if lc.set == nil {
		return noKeySet(ctl)
	}
	var rows []verifyRow
	var fleets []string
	bad := 0
	for page := 1; ; page++ {
		var dv devicesView
		q := url.Values{"page": {strconv.Itoa(page)}, "limit": {"200"}}
		if err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/devices", q, nil, &dv); err != nil {
			return controlAPIError(err, "read what the devices of "+ctl+" report")
		}
		fleets = dv.Fleets
		for _, d := range dv.Devices {
			r := verifyRow{DeviceID: d.DeviceID, Name: d.Name, FleetID: d.FleetID, AgentTooOld: d.AgentTooOld,
				Microcontroller: d.Microcontroller, Conditions: []string{}, Result: "none", TrustPending: d.TrustPending}
			for _, cnd := range d.Conditions {
				r.Conditions = append(r.Conditions, cnd.Type)
			}
			if rep := d.Reported; rep != nil {
				r.Org, r.Version, r.Fingerprint, r.Mode, r.Refused = rep.Org, rep.SetVersion, rep.Fingerprint, rep.Mode, rep.Refused
				local := lc.fingerprint(rep.SetVersion)
				switch {
				case rep.Org != ctl:
					r.Result = "other_org"
				case local == "":
					r.Result = "unknown_version"
				case !strings.EqualFold(rep.Fingerprint, local):
					r.Result = "wrong_fingerprint"
				case rep.SetVersion < lc.set.Version:
					r.Result = "behind"
				default:
					r.Result = "match"
				}
			}
			if r.Result == "other_org" || r.Result == "unknown_version" || r.Result == "wrong_fingerprint" {
				bad++
			}
			rows = append(rows, r)
		}
		// 10000 pages of 200: far beyond any organisation; stops a runaway answer.
		if page >= dv.Pagination.TotalPages || len(dv.Devices) == 0 || page >= 10000 {
			break
		}
	}
	if f.json {
		if rows == nil {
			rows = []verifyRow{}
		}
		if err := writeJSON(e.stdout, struct {
			ControlID   string      `json:"control_id"`
			Version     uint64      `json:"version"`
			Fingerprint string      `json:"fingerprint"`
			Fleets      []string    `json:"fleets"`
			Devices     []verifyRow `json:"devices"`
			Mismatches  int         `json:"mismatches"`
		}{ctl, lc.set.Version, lc.fingerprint(lc.set.Version), fleets, rows, bad}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(e.stdout, "Key set %s version %d, fingerprint %s (verified locally)\n", ctl, lc.set.Version, lc.fingerprint(lc.set.Version))
		if len(rows) == 0 {
			fmt.Fprintln(e.stdout, "No devices in fleets that follow it.")
		} else {
			t := [][]string{{"DEVICE", "FLEET", "VERSION", "MODE", "FINGERPRINT", "RESULT", "REFUSED", "CONDITIONS", "NOTES"}}
			for _, r := range rows {
				var refused, notes []string
				for k, n := range r.Refused {
					refused = append(refused, k+"="+strconv.FormatUint(n, 10))
				}
				slices.Sort(refused)
				if r.AgentTooOld {
					notes = append(notes, "agent too old")
				}
				if r.Microcontroller {
					notes = append(notes, "microcontroller")
				}
				if r.Org != "" && r.Org != ctl {
					notes = append(notes, "org "+r.Org)
				}
				ver := ""
				if r.Version > 0 {
					ver = strconv.FormatUint(r.Version, 10)
				}
				t = append(t, dashed([]string{r.Name, r.FleetID, ver, r.Mode, fmt.Sprintf("%.16s", r.Fingerprint), r.Result,
					strings.Join(refused, ","), strings.Join(r.Conditions, ","), strings.Join(notes, ", ")}))
			}
			if err := ui.Table(e.stdout, 2, t, nil); err != nil {
				return err
			}
			_, name := splitControl(ctl)
			for _, r := range rows {
				if r.TrustPending != "" {
					fmt.Fprintf(e.stdout, "Trust material for %s waits for approval (item %s; the device takes it within about 10 minutes): %s approve sign %s --name %s\n",
						inert(orDefault(r.Name, r.DeviceID)), inert(r.TrustPending), e.name(), inert(r.TrustPending), name)
				}
			}
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d device(s) report another key set or organisation than your verified chain", bad)
	}
	return nil
}

type policyBody struct {
	RequireTPM               bool    `json:"require_tpm"`
	RequireSecureBoot        bool    `json:"require_secure_boot"`
	RequireDiskEncryption    bool    `json:"require_disk_encryption"`
	RequireRecoveryKeyEscrow bool    `json:"require_recovery_key_escrow"`
	Control                  *string `json:"control,omitempty"`
}

func (e *Env) controlFollow(ctx context.Context, keysFlag string, f *ctlReadFlags, fleet string, on bool) error {
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "fleets", fleet)
	if err != nil {
		return err
	}
	var lc *localChain
	if on {
		if lc, err = e.syncChain(ctx, c, keys, ctl, true); err != nil {
			return err
		}
		if lc.set == nil {
			return noKeySet(ctl)
		}
		if lc.set.Enforce == core.ModeEnforce {
			if err := e.confirmEnforce(ctx, ctl, lc.set.Threshold, "Following "+ctl+" with fleet "+fleet); err != nil {
				return err
			}
		}
	}
	path := fleetPolicyPath(id)
	var pol policyBody
	if err := ctlDo(ctx, c, http.MethodGet, path, nil, nil, &pol); err != nil {
		return controlAPIError(err, "read the security policy of fleet "+fleet)
	}
	want := ""
	if on {
		want = ctl
	}
	pol.Control = &want
	if err := ctlDo(ctx, c, http.MethodPut, path, nil, &pol, nil); err != nil {
		return controlAPIError(err, "switch fleet "+fleet)
	}
	if !on {
		fmt.Fprintf(e.stdout, "Fleet %s follows no key set now. Its devices keep the key set they pinned; only a key set change to observe relaxes an enforcing device.\n", fleet)
		return nil
	}
	fmt.Fprintf(e.stdout, "Fleet %s follows %s: version %d, mode %s, fingerprint %s.\nIts online devices receive it now; check with 'admrl control verify'.\n",
		fleet, ctl, lc.set.Version, lc.set.Enforce, lc.fingerprint(lc.set.Version))
	return nil
}

func (e *Env) controlExport(ctx context.Context, keysFlag string, f *ctlReadFlags, out string) error {
	if out == "" {
		return usageErr("--out FILE is required")
	}
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	lc, err := e.syncChain(ctx, c, keys, ctl, true)
	if err != nil {
		return err
	}
	if lc.set == nil {
		return noKeySet(ctl)
	}
	b, err := lc.export()
	if err != nil {
		return err
	}
	// What a device with nothing pinned takes from this file.
	got, err := core.Advance(nil, b)
	if err != nil || got.Version != lc.set.Version {
		return fmt.Errorf("the exported chain does not verify: %v", err)
	}
	if err := replaceFile(filepath.Clean(out), b, 0o644); err != nil {
		return err
	}
	ch, _ := core.ParseChain(b)
	fmt.Fprintf(e.stdout, "Wrote %s: versions %d-%d of %s (mode %s).\n", out, got.Version-uint64(len(ch.Sets))+1, got.Version, ctl, got.Enforce)
	fmt.Fprintf(e.stdout, "fingerprint %s\n", lc.fingerprint(got.Version))
	fmt.Fprintln(e.stdout, "The device shows this fingerprint after 'admrl org-control enrol FILE' (or the installer's preload/org-control.cbor): compare them.")
	return nil
}
