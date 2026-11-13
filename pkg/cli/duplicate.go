package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/spf13/pflag"
)

// dupFlags are the flags of `fleets|configurations duplicate`.
type dupFlags struct {
	df      docFlags
	name    string
	desc    string
	noCfg   bool
	version int
}

func (f *dupFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.StringVarP(&f.df.output, "output", "o", "", "output: yaml|json (default: summary)")
	fs.StringVar(&f.name, "name", "", "name of the copy (required)")
	fs.StringVar(&f.desc, "description", "", "description of the copy (default: the source's)")
	fs.BoolVar(&f.noCfg, "no-configuration", false, "fleets: do not copy the fleet's configuration")
	fs.IntVar(&f.version, "version", 0, "configurations: source version to copy (default: latest)")
}

// duplicateCmd handles `admrl fleets|configurations duplicate <id|name> --name N`.
func (e *Env) duplicateCmd(ctx context.Context, plural string, f *dupFlags, source string) error {
	word := singular(plural)
	df := &f.df
	pos := []string{source}
	if strings.TrimSpace(f.name) == "" {
		return usageErr("--name is required: admrl %s duplicate <id|name> --name N", plural)
	}
	if plural == "fleets" && f.version != 0 {
		return usageErr("--version applies to configurations")
	}
	if plural == "configurations" && f.noCfg {
		return usageErr("--no-configuration applies to fleets")
	}
	if f.version < 0 {
		return usageErr("--version must be a positive version number")
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, plural, pos[0])
	if err != nil {
		return err
	}
	req := map[string]any{"name": strings.TrimSpace(f.name)}
	if f.desc != "" {
		req["description"] = f.desc
	}
	switch plural {
	case "fleets":
		req["copyConfiguration"] = !f.noCfg
	case "configurations":
		if f.version > 0 {
			req["version"] = f.version
		}
	}
	body, _ := json.Marshal(req)
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: "/v1/" + plural + "/" + url.PathEscape(id) + "/duplicate", Body: body})
	if err != nil {
		return docAPIError(err, "duplicate "+word+" "+pos[0])
	}
	m, err := documents.DecodeJSON(api.Unwrap(resp.Body))
	if err != nil {
		return fmt.Errorf("decode duplicate answer: %w", err)
	}
	if df.output != "" {
		return e.printValue(m, df.output)
	}
	printDuplicate(e.stdout, plural, pos[0], m)
	return nil
}

func printDuplicate(out io.Writer, plural, src string, m map[string]any) {
	word := singular(plural)
	n, _ := m[word].(map[string]any)
	fmt.Fprintf(out, "%s/%s created from %s (id %s)\n", word, orDash(str(n, "name")), src, orDash(str(n, "id")))
	if v := str(m, "sourceVersion"); v != "" {
		fmt.Fprintf(out, "Copied configuration version %s (new latest version %s)\n", v, orDash(str(n, "latestVersion")))
	}
	if copied, _ := m["copied"].([]any); len(copied) > 0 {
		parts := make([]string, 0, len(copied))
		for _, c := range copied {
			parts = append(parts, documents.Compact(c))
		}
		fmt.Fprintf(out, "Copied:  %s\n", strings.Join(parts, ", "))
	}
	skipped, _ := m["skipped"].([]any)
	if len(skipped) == 0 {
		return
	}
	fmt.Fprintln(out, "Skipped:")
	for _, s := range skipped {
		sm, ok := s.(map[string]any)
		if !ok {
			fmt.Fprintf(out, "  - %s\n", documents.Compact(s))
			continue
		}
		fmt.Fprintf(out, "  - %s: %s\n", orDash(str(sm, "field")), orDash(str(sm, "reason")))
	}
}

// printSchedule prints the diagnosis `schedule` block: when the device
// checks in next and when it would restart if it stays offline.
func printSchedule(out io.Writer, p documents.Palette, v any) {
	s, ok := v.(map[string]any)
	if !ok || len(s) == 0 {
		return
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, p.Bold("Schedule"))
	if iv := msDuration(s["heartbeatIntervalMs"]); iv != "" {
		fmt.Fprintf(out, "Check-in every: %s", iv)
		if src := str(s, "source"); src != "" {
			fmt.Fprintf(out, " (%s)", src)
		}
		fmt.Fprintln(out)
	}
	if t := str(s, "lastCheckInAt"); t != "" {
		fmt.Fprintf(out, "Last check-in:  %s\n", t)
	}
	if t := str(s, "nextCheckInDueAt"); t != "" {
		fmt.Fprintf(out, "Next check-in:  %s", t)
		if str(s, "overdue") == "true" {
			fmt.Fprintf(out, " %s", p.Level("warn", "(overdue)"))
		}
		fmt.Fprintln(out)
	}
	if t := str(s, "offlineAfter"); t != "" {
		fmt.Fprintf(out, "Offline after:  %s\n", t)
	}
	if r, ok := s["restart"].(map[string]any); ok && len(r) > 0 {
		basis := ""
		if str(r, "basis") == "projected" {
			basis = " (expected)"
		}
		line := fmt.Sprintf("Restarts at %s%s: %s", orDash(str(r, "at")), basis, orDash(str(r, "reason")))
		fmt.Fprintf(out, "%s\n", p.Level("warn", line))
		if d := str(r, "detail"); d != "" {
			fmt.Fprintf(out, "  %s\n", d)
		}
		if every := msDuration(r["thenEveryMs"]); every != "" {
			fmt.Fprintf(out, "  then every %s until it reconnects\n", every)
		}
	} else if _, present := s["restart"]; present {
		fmt.Fprintln(out, "Restart:        none scheduled")
	}
	if l, ok := s["limits"].(map[string]any); ok {
		var parts []string
		for _, f := range []struct{ key, label string }{{"maxOfflineMs", "max offline"}, {"bootBudgetMs", "boot budget"}, {"watchdogStallMs", "watchdog stall"}} {
			if d := msDuration(l[f.key]); d != "" {
				parts = append(parts, f.label+" "+d)
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(out, "Limits:         %s\n", strings.Join(parts, ", "))
		}
	}
}

// msDuration renders a millisecond count as a short duration ("" when absent).
func msDuration(v any) string {
	s := documents.Compact(v)
	if s == "" || s == "null" {
		return ""
	}
	var ms int64
	if _, err := fmt.Sscan(s, &ms); err != nil || ms <= 0 {
		return ""
	}
	d := time.Duration(ms) * time.Millisecond
	switch {
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.Round(time.Second).String()
}
