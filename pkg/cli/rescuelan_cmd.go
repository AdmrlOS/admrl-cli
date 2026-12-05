package cli

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

// rescueApps maps the --app names of `rescue lan issue` to rescue
// applications.
var rescueApps = map[string]string{"exec": "workload-exec", "dev": "workload-dev", "files": "workload-files"}

// AddRescueApp lets `rescue lan issue --app name` ask for the rescue
// application app (for programs that embed the tree; call it from Extend).
func (e *Env) AddRescueApp(name, app string) {
	if e.rescueApps == nil {
		e.rescueApps = map[string]string{}
	}
	e.rescueApps[name] = app
}

func (e *Env) rescueApp(s string) (string, error) {
	if a, ok := rescueApps[s]; ok {
		return a, nil
	}
	if a, ok := e.rescueApps[s]; ok {
		return a, nil
	}
	for _, a := range rescueApps {
		if s == a {
			return a, nil
		}
	}
	return "", usageErr("--app %q: use exec, dev or files", s)
}

// rescueLANFlags are the flags of `rescue lan issue`.
type rescueLANFlags struct {
	df                    docFlags
	devices, fleets, apps stringList
	services              stringList
	ttl                   time.Duration
}

const rescueLANLong = `Rescue LAN credentials let exec, cp and dev reach a device over the local network while the
Admiral API cannot be reached. One is stored on this machine automatically after an online
session (for that device and kind of session, renewed at most hourly), so most people never
need these commands. Use 'issue' before a planned visit to a site without internet, for a whole
fleet or for longer than the default.

A credential is bound to a key on this machine and to the organisation; it is checked by the
device itself. The device must have been online recently enough to hold its LAN certificate.
Stored under $ADMRL_LAN_DIR, else $ADMRL_CONFIG_DIR/lan, else the config directory's lan/.`

func (e *Env) rescueGroup() *cobra.Command {
	var f rescueLANFlags
	issue := &cobra.Command{
		Use:   "issue (--device <device>... | --fleet <fleet>...) --app <app>...",
		Short: "issue a rescue LAN credential and store it on this machine",
		Long: lines("Asks the API for a rescue LAN credential for the devices or fleets and the kinds of session",
			"(--app exec, dev or files; repeatable), and stores it on this machine. --service limits it to",
			"named services. --ttl: default 24h, at most 7d (the organisation may set a lower maximum)."),
		Example: lines(
			"  admrl rescue lan issue --device edge-1 --app exec --app files",
			"  admrl rescue lan issue --fleet site-a --app exec --ttl 72h",
			"  admrl rescue lan issue --device edge-1 --app dev --service web"),
		Args:              posArgs(0, 0),
		RunE:              func(cmd *cobra.Command, _ []string) error { return e.rescueLANIssue(cmd.Context(), &f) },
		ValidArgsFunction: cobra.NoFileCompletions,
	}
	f.df.bind(issue.Flags(), flagsDoc)
	issue.Flags().Var(&f.devices, "device", "device name or UUID (repeatable)")
	issue.Flags().Var(&f.fleets, "fleet", "fleet name or UUID: every device of the fleet (repeatable)")
	issue.Flags().Var(&f.apps, "app", "kind of session: exec, dev or files (repeatable)")
	issue.Flags().Var(&f.services, "service", "limit to this workload service (repeatable; default any)")
	issue.Flags().DurationVar(&f.ttl, "ttl", 0, "lifetime (default 24h, maximum 7d)")
	mustRegister(issue, "app", enumValues("exec", "dev", "files"))
	mustRegister(issue, "device", e.completeFlag("devices"))
	mustRegister(issue, "fleet", e.completeFlag("fleets"))

	var lf docFlags
	var localOnly bool
	list := &cobra.Command{
		Use:   "list",
		Short: "list rescue LAN credentials",
		Long: lines("Lists your unexpired rescue LAN credentials (an organisation admin sees the organisation's)",
			"and marks the ones stored on this machine. When the API cannot be reached it lists the stored",
			"ones only."),
		Example: lines("  admrl rescue lan list", "  admrl rescue lan list --local"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.rescueLANList(cmd.Context(), &lf, localOnly) },
	}
	lf.bind(list.Flags(), flagsDoc)
	list.Flags().BoolVar(&localOnly, "local", false, "list the credentials stored on this machine only (no API call)")

	var rf docFlags
	revoke := &cobra.Command{
		Use:     "revoke <id>",
		Short:   "revoke a rescue LAN credential and delete its stored copy",
		Long:    "Revokes the credential (rl_...) for every device and deletes it from this machine. Devices\nlearn of it when they are next online.",
		Example: "  admrl rescue lan revoke rl_0123456789abcdef0123",
		Args:    posArgs(1, 1, "id"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.rescueLANRevoke(cmd.Context(), &rf, a[0]) },
	}
	rf.bind(revoke.Flags(), flagsDoc)

	lan := group("lan", "offline access over the local network: rescue LAN credentials", rescueLANLong,
		lines("  admrl rescue lan issue --device edge-1 --app exec --ttl 72h", "  admrl rescue lan list", "  admrl rescue lan revoke <id>"),
		issue, list, revoke)
	return group("rescue", "offline access to devices while the API cannot be reached", rescueLANLong,
		lines("  admrl rescue lan issue --device edge-1 --app exec", "  admrl rescue lan list"), lan)
}

// completeFlag completes a flag value with resource names.
func (e *Env) completeFlag(plural string) cobra.CompletionFunc {
	args := e.completeArgs(plural)
	return func(cmd *cobra.Command, _ []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		return args(cmd, nil, toComplete)
	}
}

func (e *Env) rescueLANIssue(ctx context.Context, f *rescueLANFlags) error {
	if len(f.devices) == 0 && len(f.fleets) == 0 {
		return usageErr("give --device or --fleet")
	}
	if len(f.apps) == 0 {
		return usageErr("give --app (exec, dev or files)")
	}
	if f.ttl < 0 || f.ttl > 7*24*time.Hour {
		return usageErr("--ttl must be between 1s and 7d")
	}
	req := api.RescueLANRequest{TTLSeconds: int(f.ttl / time.Second), Services: f.services}
	for _, a := range f.apps {
		app, err := e.rescueApp(a)
		if err != nil {
			return err
		}
		req.Apps = append(req.Apps, app)
	}
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	for _, d := range f.devices {
		id, err := resolve(ctx, c, "devices", strings.TrimSuffix(d, ".admrl"))
		if err != nil {
			return err
		}
		req.Devices = append(req.Devices, id)
	}
	for _, fl := range f.fleets {
		id, err := resolve(ctx, c, "fleets", fl)
		if err != nil {
			return err
		}
		req.Fleets = append(req.Fleets, id)
	}
	store, err := e.lanStore(c.BaseURL)
	if err != nil {
		return err
	}
	ch, err := ewtrust.LoadTrust()
	if err != nil {
		return err
	}
	id, err := store.Issue(ctx, c, c.OrgID, req, ch)
	if err != nil {
		return e.rescueAPIError(err)
	}
	for _, en := range store.Load(c.OrgID, false) {
		if en.ID == id {
			fmt.Fprintf(e.stderr, "Stored rescue LAN credential %s (expires %s) for %s.\nRevoke with: %s rescue lan revoke %s\n",
				id, en.ExpiresAt.Local().Format("Mon 2 Jan 15:04"), strings.Join(append(append([]string{}, req.Devices...), req.Fleets...), ", "), e.name(), id)
		}
	}
	return nil
}

// rescueAPIError reports an API refusal by its message, with the reasons a
// person can act on spelled out.
func (e *Env) rescueAPIError(err error) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	switch ae.Code {
	case "control_enforced":
		return errLANEnforced
	case "no_device_certificate":
		return errors.New("the device has no LAN certificate yet: it gets one when it is next online with a current agent")
	case "ttl_too_long":
		return usageErr("--ttl is longer than allowed: %s", ae.Message)
	case "too_many_credentials":
		return errors.New("too many live rescue LAN credentials: revoke one ('" + e.name() + " rescue lan list')")
	case "unsupported_credential":
		return errors.New("rescue LAN credentials need a CLI login ('" + e.name() + " login'), not an API token")
	}
	return e.ewAPIError(err)
}

func (e *Env) rescueLANList(ctx context.Context, df *docFlags, localOnly bool) error {
	base := e.lanBase(df.api)
	store, err := e.lanStore(base)
	if err != nil {
		return err
	}
	local := map[string]*rescuelan.Entry{}
	for _, en := range store.Load("", true) {
		local[en.ID] = en
	}
	var remote []api.RescueLANListed
	var note string
	if !localOnly {
		c, err := e.docClient(df)
		if err != nil {
			return err
		}
		remote, err = c.ListRescueLAN(ctx, c.OrgID)
		switch {
		case err != nil && rescuelan.Unreachable(err):
			note = fmt.Sprintf("cannot reach %s: showing the credentials stored on this machine", hostOfURL(base))
			localOnly = true
		case err != nil:
			return e.rescueAPIError(err)
		}
	}
	rows := [][]string{{"ID", "EXPIRES", "SCOPE", "APPS", "STORED"}}
	now := time.Now()
	add := func(id string, exp time.Time, sc api.RescueLANScope, state string) {
		scope := append(append([]string{}, sc.Devices...), prefixAll("fleet:", sc.Fleets)...)
		apps := strings.Join(sc.Apps, ",")
		if len(sc.Services) > 0 {
			apps += " (" + strings.Join(sc.Services, ",") + ")"
		}
		rows = append(rows, dashed([]string{id, exp.Local().Format("Mon 2 Jan 15:04"), strings.Join(scope, ","), apps, state}))
	}
	if localOnly {
		ids := make([]string, 0, len(local))
		for id := range local {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			en := local[id]
			state := "yes"
			if !en.ExpiresAt.After(now) {
				state = "expired"
			}
			add(id, en.ExpiresAt, en.Scope, state)
		}
	} else {
		for _, r := range remote {
			state := "no"
			if _, ok := local[r.ID]; ok {
				state = "yes"
			}
			if r.RevokedAt != nil {
				state = "revoked"
			}
			add(r.ID, r.ExpiresAt, r.Scope(), state)
		}
	}
	if note != "" {
		fmt.Fprintln(e.stderr, e.name()+": "+note)
	}
	if len(rows) == 1 {
		fmt.Fprintln(e.stderr, "No rescue LAN credentials.")
		return nil
	}
	return ui.Table(e.stdout, 3, rows, nil)
}

func prefixAll(p string, v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = p + s
	}
	return out
}

func (e *Env) rescueLANRevoke(ctx context.Context, df *docFlags, id string) error {
	if !regexp.MustCompile(`^rl_[0-9a-f]{20}$`).MatchString(id) {
		return usageErr("%q is not a rescue LAN credential id (rl_ and 20 hex digits)", id)
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	if err := c.RevokeRescueLAN(ctx, c.OrgID, id); err != nil {
		return e.rescueAPIError(err)
	}
	if store, err := e.lanStore(c.BaseURL); err == nil {
		store.Remove(id)
	}
	fmt.Fprintf(e.stderr, "Revoked rescue LAN credential %s.\n", id)
	return nil
}
