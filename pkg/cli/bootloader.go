package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

// The fleet bootloader setting: which bootloader the devices of a fleet run.
// The API owns every rule and every text (the platform switch, the confirm
// step, the reason of each device); this file only sends and shows them.

// bootloaderStages are the values of --stage, in the order the API counts them.
var bootloaderStages = []string{"grub", "unsupported", "blocked", "pending", "hop", "record", "finalized", "failed"}

// bootloaderKinds are the values of --kind; none clears the setting.
var bootloaderKinds = []string{"grub", "admiral-boot", "none"}

type bootloaderCounts struct {
	Total       int `json:"total"`
	Grub        int `json:"grub"`
	Unsupported int `json:"unsupported"`
	Blocked     int `json:"blocked"`
	Pending     int `json:"pending"`
	Hop         int `json:"hop"`
	Record      int `json:"record"`
	Finalized   int `json:"finalized"`
	Failed      int `json:"failed"`
}

// String is "12 devices: 3 grub, 1 blocked": stages with no device are left out.
func (c bootloaderCounts) String() string {
	var parts []string
	for i, n := range []int{c.Grub, c.Unsupported, c.Blocked, c.Pending, c.Hop, c.Record, c.Finalized, c.Failed} {
		if n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+bootloaderStages[i])
		}
	}
	s := strconv.Itoa(c.Total) + " devices"
	if len(parts) > 0 {
		s += ": " + strings.Join(parts, ", ")
	}
	return s
}

type bootloaderSetting struct {
	Enabled    bool             `json:"enabled"`
	Bootloader string           `json:"bootloader"`
	Finalize   bool             `json:"finalize"`
	UpdatedAt  string           `json:"updated_at"`
	UpdatedBy  string           `json:"updated_by"`
	Counts     bootloaderCounts `json:"counts"`
}

type bootloaderPreview struct {
	Total          int `json:"total"`
	WillMove       int `json:"will_move"`
	WillFinalize   int `json:"will_finalize"`
	WillReturn     int `json:"will_return"`
	Blocked        int `json:"blocked"`
	Unsupported    int `json:"unsupported"`
	StaysFinalized int `json:"stays_finalized"`
}

type bootloaderDevice struct {
	DeviceID     string  `json:"device_id"`
	Name         string  `json:"name"`
	Stage        string  `json:"stage"`
	ReasonCode   string  `json:"reason_code"`
	Reason       string  `json:"reason"`
	AgentVersion string  `json:"agent_version"`
	LoaderBoots  int     `json:"loader_boots"`
	Attempts     int     `json:"attempts"`
	RetryAt      *string `json:"retry_at"`
	LastError    string  `json:"last_error"`
}

type bootloaderFlags struct {
	df       docFlags
	json     bool
	kind     string
	finalize bool
	yes      bool
	stage    string
	search   string
	page     int
	limit    int
}

func (f *bootloaderFlags) bind(c *cobra.Command) {
	f.df.bind(c.Flags(), flagsDoc)
	c.Flags().BoolVar(&f.json, "json", false, "print JSON")
}

func (e *Env) bootloaderGroup() *cobra.Command {
	var gf, sf, df bootloaderFlags
	get := &cobra.Command{
		Use:   "get FLEET [--json]",
		Short: "show the bootloader setting of a fleet and how its devices stand",
		Long: lines("Shows which bootloader the fleet asks its devices to run (nothing when it never set one),",
			"whether this platform enables the setting, and how many devices are in each stage."),
		Example:           lines("  admrl fleet bootloader get prod", "  admrl fleet bootloader get prod --json"),
		Args:              posArgs(1, 1, "fleet"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.bootloaderGet(cmd.Context(), &gf, a[0]) },
		ValidArgsFunction: e.completeArgs("fleets"),
	}
	gf.bind(get)

	set := &cobra.Command{
		Use:   "set FLEET --kind grub|admiral-boot|none [--finalize] [--yes] [--json]",
		Short: "set the bootloader the devices of a fleet run",
		Long: lines("admiral-boot moves each eligible device from GRUB to the admiral-boot loader by itself,",
			"at an allowed reboot, and keeps GRUB as the fallback. --finalize also makes the loader the",
			"boot file once it has proved itself; that removes the firmware's own fallback to GRUB.",
			"grub returns devices that are not finalized to GRUB; a finalized device stays. none clears the",
			"setting: devices stay where they are.",
			"",
			"Without --yes nothing changes: the command prints what the change would do and exits 1."),
		Example: lines("  admrl fleet bootloader set prod --kind admiral-boot", "  admrl fleet bootloader set prod --kind admiral-boot --finalize --yes",
			"  admrl fleet bootloader set prod --kind grub --yes"),
		Args:              posArgs(1, 1, "fleet"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.bootloaderSet(cmd.Context(), &sf, a[0]) },
		ValidArgsFunction: e.completeArgs("fleets"),
	}
	sf.bind(set)
	set.Flags().StringVar(&sf.kind, "kind", "", "`KIND`: grub, admiral-boot or none (required)")
	set.Flags().BoolVar(&sf.finalize, "finalize", false, "also remove the GRUB fallback once the loader has proved itself (with admiral-boot)")
	set.Flags().BoolVar(&sf.yes, "yes", false, "apply the change (without it only the preview is shown)")
	enum(set, "kind", bootloaderKinds...)

	devices := &cobra.Command{
		Use:   "devices FLEET [--stage STAGE] [--search TEXT] [--page N] [--limit N] [--json]",
		Short: "list the devices of a fleet with their bootloader stage and reason",
		Long: lines("One row per device: its stage, why it is not moving when it is not, the agent version, and the",
			"retry time and last error of a failed move. --stage is one of "+strings.Join(bootloaderStages, ", ")+".",
			"--search matches part of a device name or an id."),
		Example: lines("  admrl fleet bootloader devices prod", "  admrl fleet bootloader devices prod --stage blocked --limit 50",
			"  admrl fleet bootloader devices prod --search edge --page 2 --json"),
		Args:              posArgs(1, 1, "fleet"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.bootloaderDevices(cmd, &df, a[0]) },
		ValidArgsFunction: e.completeArgs("fleets"),
	}
	df.bind(devices)
	devices.Flags().StringVar(&df.stage, "stage", "", "only devices in this `stage`")
	devices.Flags().StringVar(&df.search, "search", "", "only devices whose name or id contains `TEXT`")
	devices.Flags().IntVar(&df.page, "page", 0, "page `number` (default 1)")
	devices.Flags().IntVar(&df.limit, "limit", 0, "devices per page (default 10, at most 200)")
	enum(devices, "stage", bootloaderStages...)

	return group("bootloader", "the bootloader setting of a fleet (get, set, devices)", "",
		lines("  admrl fleet bootloader get prod", "  admrl fleet bootloader set prod --kind admiral-boot --yes", "  admrl fleet bootloader devices prod --stage blocked"),
		get, set, devices)
}

func bootloaderPath(fleetID string) string {
	return "/v1/fleets/" + url.PathEscape(fleetID) + "/bootloader"
}

// bootloaderAPIError words the answers specific to this setting and leaves
// the rest to the shared mapping.
func bootloaderAPIError(err error, what string) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusServiceUnavailable && ae.Data["error_code"] == "bootloader_policy_disabled" {
		return fmt.Errorf("%s: the bootloader setting is not enabled on this platform", what)
	}
	return docAPIError(err, what)
}

// bootloaderDo calls the route and returns the raw data object.
func (e *Env) bootloaderDo(ctx context.Context, df *docFlags, fleet, method, suffix string, q url.Values, body any) (json.RawMessage, string, error) {
	c, err := e.docClient(df)
	if err != nil {
		return nil, "", err
	}
	id, err := resolve(ctx, c, "fleets", fleet)
	if err != nil {
		return nil, "", err
	}
	var raw json.RawMessage
	err = ctlDo(ctx, c, method, bootloaderPath(id)+suffix, q, body, &raw)
	return raw, id, err
}

func printRawJSON(e *Env, raw json.RawMessage) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	return writeJSON(e.stdout, v)
}

func (e *Env) bootloaderGet(ctx context.Context, f *bootloaderFlags, fleet string) error {
	raw, _, err := e.bootloaderDo(ctx, &f.df, fleet, http.MethodGet, "", nil, nil)
	if err != nil {
		return bootloaderAPIError(err, "read the bootloader setting of fleet "+fleet)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var s bootloaderSetting
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	fmt.Fprintf(e.stdout, "Fleet %s\n", inert(fleet))
	writeRow(e.stdout, "bootloader", bootloaderWords(s.Bootloader, s.Finalize))
	if s.UpdatedAt != "" {
		writeRow(e.stdout, "set", s.UpdatedAt+" by "+s.UpdatedBy)
	}
	if !s.Enabled {
		writeRow(e.stdout, "platform", "the bootloader setting is not enabled on this platform: admiral-boot cannot be set")
	}
	writeRow(e.stdout, "devices", s.Counts.String())
	return nil
}

// bootloaderWords says a setting in words.
func bootloaderWords(kind string, finalize bool) string {
	switch {
	case kind == "":
		return "not set (devices stay as they are)"
	case finalize:
		return kind + ", finalize on"
	}
	return kind
}

func (e *Env) bootloaderSet(ctx context.Context, f *bootloaderFlags, fleet string) error {
	kind := f.kind
	switch kind {
	case "":
		return usageErr("--kind grub|admiral-boot|none is required")
	case "grub", "admiral-boot", "none":
	default:
		return usageErr("--kind %q: use grub, admiral-boot or none", kind)
	}
	if f.finalize && kind != "admiral-boot" {
		return usageErr("--finalize needs --kind admiral-boot")
	}
	wire := kind
	if kind == "none" {
		wire = ""
	}
	what := "set the bootloader of fleet " + fleet
	raw, _, err := e.bootloaderDo(ctx, &f.df, fleet, http.MethodPut, "", nil,
		map[string]any{"bootloader": wire, "finalize": f.finalize, "confirm": f.yes})
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity && ae.Data["error_code"] == "confirmation_required" && !f.yes {
		return e.bootloaderPreview(f, fleet, kind, ae)
	}
	if err != nil {
		return bootloaderAPIError(err, what)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var s bootloaderSetting
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	fmt.Fprintf(e.stdout, "Fleet %s: bootloader %s.\n", inert(fleet), bootloaderWords(s.Bootloader, s.Finalize))
	switch kind {
	case "admiral-boot":
		fmt.Fprintf(e.stdout, "Eligible devices move at their next allowed reboot; follow them with '%s fleet bootloader devices %s'.\n", e.name(), inert(fleet))
	case "grub":
		fmt.Fprintln(e.stdout, "Devices that moved and are not finalized return to GRUB; finalized devices stay.")
	default:
		fmt.Fprintln(e.stdout, "Devices stay where they are.")
	}
	fmt.Fprintf(e.stdout, "%s\n", s.Counts)
	return nil
}

// bootloaderPreview shows what the API says the change would do and ends the
// command with an error: nothing was changed.
func (e *Env) bootloaderPreview(f *bootloaderFlags, fleet, kind string, ae *api.Error) error {
	var p bootloaderPreview
	if b, err := json.Marshal(ae.Data["preview"]); err != nil || json.Unmarshal(b, &p) != nil {
		return fmt.Errorf("unexpected answer: the preview is missing")
	}
	notChanged := fmt.Errorf("not changed: run again with --yes to apply it")
	if f.json {
		if err := writeJSON(e.stdout, map[string]any{"changed": false, "preview": ae.Data["preview"]}); err != nil {
			return err
		}
		return notChanged
	}
	w := e.stdout
	fmt.Fprintf(w, "Setting the bootloader of fleet %s to %s changes the boot path of its devices.\n", inert(fleet), bootloaderWords(kind, f.finalize))
	rows := []struct {
		n    int
		text string
	}{
		{p.WillMove, "will move to admiral-boot"},
		{p.WillFinalize, "will finalize: GRUB stops being the firmware's fallback"},
		{p.WillReturn, "will return to GRUB"},
		{p.StaysFinalized, "are finalized and stay on the loader"},
		{p.Blocked, "are blocked or failed and will not move"},
		{p.Unsupported, "cannot take the setting"},
	}
	fmt.Fprintf(w, "  %-6d devices in the fleet\n", p.Total)
	for _, r := range rows {
		if r.n > 0 {
			fmt.Fprintf(w, "  %-6d %s\n", r.n, r.text)
		}
	}
	return notChanged
}

func (e *Env) bootloaderDevices(cmd *cobra.Command, f *bootloaderFlags, fleet string) error {
	q := url.Values{}
	if cmd.Flags().Changed("page") {
		if f.page < 1 {
			return usageErr("--page %d: use 1 or more", f.page)
		}
		q.Set("page", strconv.Itoa(f.page))
	}
	if cmd.Flags().Changed("limit") {
		if f.limit < 1 || f.limit > 200 {
			return usageErr("--limit %d: use 1 to 200", f.limit)
		}
		q.Set("limit", strconv.Itoa(f.limit))
	}
	if f.stage != "" {
		q.Set("stage", f.stage)
	}
	if f.search != "" {
		q.Set("search", f.search)
	}
	raw, _, err := e.bootloaderDo(cmd.Context(), &f.df, fleet, http.MethodGet, "/devices", q, nil)
	if err != nil {
		return bootloaderAPIError(err, "list the bootloader stage of the devices of fleet "+fleet)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var out struct {
		Devices []bootloaderDevice `json:"devices"`
		Total   int                `json:"total"`
		Counts  bootloaderCounts   `json:"counts"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	if len(out.Devices) == 0 {
		fmt.Fprintf(e.stdout, "No devices match. Fleet %s: %s\n", inert(fleet), out.Counts)
		return nil
	}
	t := [][]string{{"DEVICE", "STAGE", "REASON", "AGENT", "BOOTS", "ATTEMPTS", "RETRY AT", "LAST ERROR"}}
	for _, d := range out.Devices {
		reason := d.Reason
		if reason == "" {
			reason = d.ReasonCode
		}
		retry := ""
		if d.RetryAt != nil {
			retry = *d.RetryAt
		}
		t = append(t, dashed(inertAll([]string{orDefault(d.Name, d.DeviceID), d.Stage, reason, d.AgentVersion,
			strconv.Itoa(d.LoaderBoots), strconv.Itoa(d.Attempts), retry, d.LastError})))
	}
	if err := ui.Table(e.stdout, 2, t, nil); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "%d of %d matching devices shown. Fleet %s: %s\n", len(out.Devices), out.Total, inert(fleet), out.Counts)
	return nil
}
