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
	"github.com/spf13/cobra"
)

// Boot attestation: the fleet setting (off, report, enforce) and the
// per-device waiver. The API owns every rule and every text (the reason of a
// verdict, the confirm step, the refusals); this file only sends and shows
// them.
//
//	GET|PUT /v1/fleets/{id}/security-policy      attestation, confirm
//	GET     /v1/devices/{id}                     attestation, restricted
//	POST    /v1/devices/{id}/attestation/waiver  {reason, minutes?}
//	DELETE  /v1/devices/{id}/attestation/waiver

// attestationModes are the values of --mode.
var attestationModes = []string{"off", "report", "enforce"}

// attestationClasses are the keys of attestation_counts, in display order.
// restricted is not one of them: it counts devices that are also under their
// verdict.
var attestationClasses = []string{"attested", "waived", "failed", "cannot_verify", "unattestable", "not_asked"}

// attestationPut is the PUT body of the setting: the four requirements read
// back unchanged (the API sets an omitted boolean to false) and the new mode.
// Everything else the policy carries (workload_host_access, identity,
// control) stays omitted, which keeps it.
type attestationPut struct {
	policyBody
	Attestation string `json:"attestation"`
	Confirm     bool   `json:"confirm,omitempty"`
}

// attestationView is what the policy answer says about attestation. A pointer
// and a nil map tell an API that does not have the setting from one that has
// it switched off.
type attestationView struct {
	Attestation  *string          `json:"attestation"`
	Counts       map[string]int64 `json:"attestation_counts"`
	DevicesTotal int64            `json:"devices_total"`
}

// attestationPreview is the data.preview of the 422 that asks for a confirm.
type attestationPreview struct {
	Direction     string `json:"direction"`
	WouldRestrict int    `json:"would_restrict"`
	Attested      int    `json:"attested"`
	Waived        int    `json:"waived"`
	CannotVerify  int    `json:"cannot_verify"`
	Unattestable  int    `json:"unattestable"`
	NotAsked      int    `json:"not_asked"`
	Restricted    int    `json:"restricted"`
	DevicesTotal  int    `json:"devices_total"`
}

type attestationFlags struct {
	df      docFlags
	json    bool
	mode    string
	yes     bool
	reason  string
	minutes int
}

func (f *attestationFlags) bind(c *cobra.Command) {
	f.df.bind(c.Flags(), flagsDoc)
	c.Flags().BoolVar(&f.json, "json", false, "print JSON")
}

func (e *Env) fleetAttestationGroup() *cobra.Command {
	var gf, sf attestationFlags
	get := &cobra.Command{
		Use:   "get FLEET [--json]",
		Short: "show the boot attestation setting of a fleet and how its devices stand",
		Long: lines("Shows whether the fleet asks its devices to attest what they booted (off, report or enforce)",
			"and how many devices are attested, waived, failed, cannot be verified, cannot be attested or were never asked,",
			"and how many of them are restricted."),
		Example:           lines("  admrl fleet attestation get prod", "  admrl fleet attestation get prod --json"),
		Args:              posArgs(1, 1, "fleet"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.attestationGet(cmd.Context(), &gf, a[0]) },
		ValidArgsFunction: e.completeArgs("fleets"),
	}
	gf.bind(get)

	set := &cobra.Command{
		Use:   "set FLEET --mode off|report|enforce [--yes] [--json]",
		Short: "set the boot attestation setting of a fleet",
		Long: lines("off asks nothing. report asks the devices to attest and only records the answer.",
			"enforce also restricts a device whose boot did not verify: it keeps running its workloads and is sent",
			"no configuration, secrets, SSH keys or EdgeWire sessions until its next attestation verifies or you waive it",
			"(see 'admrl device attestation waive').",
			"",
			"A change to or from enforce needs --yes: without it nothing changes, the command prints how many devices",
			"it would affect and exits 1. The other requirements of the fleet's security policy are kept as they are."),
		Example: lines("  admrl fleet attestation set prod --mode report", "  admrl fleet attestation set prod --mode enforce",
			"  admrl fleet attestation set prod --mode enforce --yes"),
		Args:              posArgs(1, 1, "fleet"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.attestationSet(cmd.Context(), &sf, a[0]) },
		ValidArgsFunction: e.completeArgs("fleets"),
	}
	sf.bind(set)
	set.Flags().StringVar(&sf.mode, "mode", "", "`MODE`: off, report or enforce (required)")
	set.Flags().BoolVar(&sf.yes, "yes", false, "apply a change to or from enforce (without it only the preview is shown)")
	enum(set, "mode", attestationModes...)

	return group("attestation", "the boot attestation setting of a fleet (get, set)", "",
		lines("  admrl fleet attestation get prod", "  admrl fleet attestation set prod --mode report", "  admrl fleet attestation set prod --mode enforce --yes"),
		get, set)
}

func (e *Env) deviceAttestationGroup() *cobra.Command {
	var showF, waiveF, unwaiveF attestationFlags
	show := &cobra.Command{
		Use:   "show <id|name> [--json]",
		Short: "show the boot attestation of a device",
		Long: lines("Shows the verdict of the device's last boot attestation with the reason, the release it matched, when it was",
			"checked and until when it stands, whether the device is restricted, and its waiver. A device that was",
			"never asked shows no verdict."),
		Example:           lines("  admrl device attestation show edge-1", "  admrl device attestation show edge-1 --json"),
		Args:              posArgs(1, 1, "id|name"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.attestationShow(cmd.Context(), &showF, a[0]) },
		ValidArgsFunction: e.completeArgs("devices"),
	}
	showF.bind(show)

	waive := &cobra.Command{
		Use:   "waive <id|name> --reason TEXT [--minutes N] [--json]",
		Short: "treat a device as attested for a while",
		Long: lines("A waived device counts as attested until the waiver ends, so a fleet that enforces attestation gives it its",
			"full credential at its next renew. A new waiver replaces the old one. It never covers a device whose release",
			"was refused. The reason is recorded in the audit log. --minutes is how long it lasts; leave it out for the",
			"API's default. Needs the recover permission on the device."),
		Example:           lines("  admrl device attestation waive edge-1 --reason \"firmware update in progress\"", "  admrl device attestation waive edge-1 --reason \"lab bring-up\" --minutes 240"),
		Args:              posArgs(1, 1, "id|name"),
		RunE:              func(cmd *cobra.Command, a []string) error { return e.attestationWaive(cmd, &waiveF, a[0]) },
		ValidArgsFunction: e.completeArgs("devices"),
	}
	waiveF.bind(waive)
	waive.Flags().StringVar(&waiveF.reason, "reason", "", "why the device is waived, recorded in the audit log (required)")
	waive.Flags().IntVar(&waiveF.minutes, "minutes", 0, "how long the waiver lasts, in minutes (default set by the API)")

	unwaive := &cobra.Command{
		Use:   "unwaive <id|name> [--json]",
		Short: "end the waiver of a device",
		Long: lines("The device is judged by its stored verdict again at its next renew. Ending a waiver that is not there is not an error.",
			"Needs the recover permission on the device."),
		Example: lines("  admrl device attestation unwaive edge-1"),
		Args:    posArgs(1, 1, "id|name"),
		RunE: func(cmd *cobra.Command, a []string) error {
			return e.attestationUnwaive(cmd.Context(), &unwaiveF, a[0])
		},
		ValidArgsFunction: e.completeArgs("devices"),
	}
	unwaiveF.bind(unwaive)

	return group("attestation", "the boot attestation of a device (show, waive, unwaive)", "",
		lines("  admrl device attestation show edge-1", "  admrl device attestation waive edge-1 --reason \"lab bring-up\"", "  admrl device attestation unwaive edge-1"),
		show, waive, unwaive)
}

// attestationAPIError prints what the API said for the answers specific to
// this setting (a platform without enforce, a waiver that is not available)
// and leaves the rest to the shared mapping.
func attestationAPIError(err error, what string) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusServiceUnavailable && !ae.NoEnvelope && ae.Message != "" {
		return fmt.Errorf("%s: %s", what, ae.Message)
	}
	return docAPIError(err, what)
}

func fleetPolicyPath(id string) string {
	return "/v1/fleets/" + url.PathEscape(id) + "/security-policy"
}

func (e *Env) attestationGet(ctx context.Context, f *attestationFlags, fleet string) error {
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "fleets", fleet)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := ctlDo(ctx, c, http.MethodGet, fleetPolicyPath(id), nil, nil, &raw); err != nil {
		return attestationAPIError(err, "read the attestation setting of fleet "+fleet)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var v attestationView
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	fmt.Fprintf(e.stdout, "Fleet %s\n", inert(fleet))
	if v.Attestation == nil && v.Counts == nil {
		writeRow(e.stdout, "attestation", "not reported by this API")
		return nil
	}
	writeRow(e.stdout, "attestation", orDefault(deref(v.Attestation), "off"))
	writeRow(e.stdout, "devices", attestationCounts(v.DevicesTotal, v.Counts))
	if n := v.Counts["restricted"]; n > 0 {
		writeRow(e.stdout, "restricted", strconv.FormatInt(n, 10))
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// attestationCounts is "12 devices: 8 attested, 1 failed": classes with no
// device are left out.
func attestationCounts(total int64, counts map[string]int64) string {
	var parts []string
	for _, k := range attestationClasses {
		if n := counts[k]; n > 0 {
			parts = append(parts, strconv.FormatInt(n, 10)+" "+strings.ReplaceAll(k, "_", " "))
		}
	}
	s := strconv.FormatInt(total, 10) + " devices"
	if len(parts) > 0 {
		s += ": " + strings.Join(parts, ", ")
	}
	return s
}

func (e *Env) attestationSet(ctx context.Context, f *attestationFlags, fleet string) error {
	switch f.mode {
	case "":
		return usageErr("--mode off|report|enforce is required")
	case "off", "report", "enforce":
	default:
		return usageErr("--mode %q: use off, report or enforce", f.mode)
	}
	what := "set the attestation setting of fleet " + fleet
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "fleets", fleet)
	if err != nil {
		return err
	}
	path := fleetPolicyPath(id)
	var cur policyBody
	if err := ctlDo(ctx, c, http.MethodGet, path, nil, nil, &cur); err != nil {
		return attestationAPIError(err, "read the security policy of fleet "+fleet)
	}
	cur.Control = nil // omitted keeps the key set the fleet follows
	var raw json.RawMessage
	err = ctlDo(ctx, c, http.MethodPut, path, nil, &attestationPut{policyBody: cur, Attestation: f.mode, Confirm: f.yes}, &raw)
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity && errorCode(ae) == "confirmation_required" && !f.yes {
		return e.attestationPreview(f, fleet, ae)
	}
	if err != nil {
		return attestationAPIError(err, what)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var v attestationView
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	fmt.Fprintf(e.stdout, "Fleet %s: attestation %s.\n", inert(fleet), orDefault(deref(v.Attestation), "off"))
	if v.Counts != nil {
		fmt.Fprintf(e.stdout, "%s\n", attestationCounts(v.DevicesTotal, v.Counts))
	}
	return nil
}

// attestationPreview shows what the API says the change would do and ends the
// command with an error: nothing was changed.
func (e *Env) attestationPreview(f *attestationFlags, fleet string, ae *api.Error) error {
	var p attestationPreview
	if b, err := json.Marshal(ae.Data["preview"]); err != nil || json.Unmarshal(b, &p) != nil || ae.Data["preview"] == nil {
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
	fmt.Fprintf(w, "Setting the attestation of fleet %s to %s changes how its devices are treated.\n", inert(fleet), f.mode)
	rows := []struct {
		n    int
		text string
	}{
		{p.WouldRestrict, "would be restricted"},
		{p.Restricted, "are restricted now"},
		{p.Attested, "are attested"},
		{p.Waived, "are waived"},
		{p.CannotVerify, "cannot be verified yet"},
		{p.Unattestable, "cannot be attested"},
		{p.NotAsked, "were never asked"},
	}
	fmt.Fprintf(w, "  %-6d devices in the fleet\n", p.DevicesTotal)
	for _, r := range rows {
		if r.n > 0 {
			fmt.Fprintf(w, "  %-6d %s\n", r.n, r.text)
		}
	}
	return notChanged
}

// ---- devices ----

func deviceAttestationPath(id string) string {
	return "/v1/devices/" + url.PathEscape(id) + "/attestation/waiver"
}

type attestationWaiver struct {
	Until  string `json:"until"`
	Reason string `json:"reason"`
	By     string `json:"by"`
}

type deviceAttestation struct {
	Verdict        string             `json:"verdict"`
	Reason         string             `json:"reason"`
	ReasonText     string             `json:"reason_text"`
	ReleaseVersion string             `json:"release_version"`
	CheckedAt      string             `json:"checked_at"`
	ValidUntil     string             `json:"valid_until"`
	EKVendor       string             `json:"ek_vendor"`
	Waiver         *attestationWaiver `json:"waiver"`
}

type deviceRestricted struct {
	Reason     string `json:"reason"`
	ReasonText string `json:"reason_text"`
	Since      string `json:"since"`
}

func (e *Env) attestationShow(ctx context.Context, f *attestationFlags, device string) error {
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", device)
	if err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := ctlDo(ctx, c, http.MethodGet, "/v1/devices/"+url.PathEscape(id), nil, nil, &raw); err != nil {
		return attestationAPIError(err, "read the attestation of device "+device)
	}
	if f.json {
		out := map[string]any{"device_id": id, "attestation": nil, "restricted": nil}
		for _, k := range []string{"attestation", "restricted"} {
			if v, ok := raw[k]; ok {
				out[k] = v
			}
		}
		return writeJSON(e.stdout, out)
	}
	var att *deviceAttestation
	var res *deviceRestricted
	if err := errors.Join(unmarshalOpt(raw["attestation"], &att), unmarshalOpt(raw["restricted"], &res)); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	w := e.stdout
	fmt.Fprintf(w, "Device %s\n", inert(device))
	if att == nil || att.Verdict == "" {
		writeRow(w, "verdict", "not asked")
	} else {
		writeRow(w, "verdict", att.Verdict)
		if att.Reason != "" || att.ReasonText != "" {
			writeRow(w, "reason", orDefault(att.ReasonText, att.Reason))
		}
		for _, r := range [][2]string{{"release", att.ReleaseVersion}, {"checked", att.CheckedAt}, {"valid until", att.ValidUntil}, {"lab root", labRoot(att.EKVendor)}} {
			if r[1] != "" {
				writeRow(w, r[0], r[1])
			}
		}
	}
	if res != nil {
		writeRow(w, "restricted", strings.TrimSpace(orDefault(res.ReasonText, res.Reason)+" since "+res.Since))
	} else {
		writeRow(w, "restricted", "no")
	}
	if att != nil && att.Waiver != nil {
		wv := att.Waiver
		writeRow(w, "waiver", "until "+wv.Until+" by "+wv.By+": "+wv.Reason)
	} else {
		writeRow(w, "waiver", "none")
	}
	return nil
}

// labRoot is the lab tag of a verdict whose EK chain ended in a lab root: a
// lab verdict is never to be mistaken for a vendor one.
func labRoot(vendor string) string {
	if vendor == "lab" {
		return "lab"
	}
	return ""
}

// unmarshalOpt decodes raw into v unless it is absent or null.
func unmarshalOpt(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func (e *Env) attestationWaive(cmd *cobra.Command, f *attestationFlags, device string) error {
	if strings.TrimSpace(f.reason) == "" {
		return usageErr("--reason TEXT is required")
	}
	if cmd.Flags().Changed("minutes") && f.minutes < 1 {
		return usageErr("--minutes %d: use 1 or more", f.minutes)
	}
	body := map[string]any{"reason": f.reason}
	if cmd.Flags().Changed("minutes") {
		body["minutes"] = f.minutes
	}
	ctx := cmd.Context()
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", device)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := ctlDo(ctx, c, http.MethodPost, deviceAttestationPath(id), nil, body, &raw); err != nil {
		return attestationAPIError(err, "waive the attestation of device "+device)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	var out struct {
		Waiver attestationWaiver `json:"waiver"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	fmt.Fprintf(e.stdout, "Device %s: boot attestation waived until %s.\n", inert(device), inert(out.Waiver.Until))
	return nil
}

func (e *Env) attestationUnwaive(ctx context.Context, f *attestationFlags, device string) error {
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", device)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := ctlDo(ctx, c, http.MethodDelete, deviceAttestationPath(id), nil, nil, &raw); err != nil {
		return attestationAPIError(err, "end the attestation waiver of device "+device)
	}
	if f.json {
		return printRawJSON(e, raw)
	}
	fmt.Fprintf(e.stdout, "Device %s: attestation waiver ended.\n", inert(device))
	return nil
}
