package documents

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Change is one entry of a :render diff.
type Change struct {
	Path string
	From any
	To   any
	// HasFrom/HasTo distinguish an absent side from an explicit null.
	HasFrom, HasTo bool
}

// RenderResult is the answer of POST .../document:render?dryRun=1:
// {bundle, revision, diff:[{path,from,to}]} for a device, and for a fleet
// additionally per-device diffs (rollout preview).
type RenderResult struct {
	Revision string
	Diff     []Change
	Devices  []DeviceDiff
	Raw      map[string]any
}

// DeviceDiff is one device's part of a fleet render.
type DeviceDiff struct {
	ID, Name, Revision string
	Diff               []Change
}

// ParseRender decodes a render answer. Fleet answers may carry the per
// device list as "devices" or "diffs"; both are accepted.
func ParseRender(b []byte) (*RenderResult, error) {
	m, err := DecodeJSON(b)
	if err != nil {
		return nil, fmt.Errorf("decode render result: %w", err)
	}
	r := &RenderResult{Raw: m}
	r.Revision = scalarString(m["revision"])
	r.Diff = parseChanges(m["diff"])
	for _, key := range []string{"devices", "diffs"} {
		list, ok := m[key].([]any)
		if !ok {
			continue
		}
		for _, it := range list {
			dm, ok := it.(map[string]any)
			if !ok {
				continue
			}
			id := scalarString(dm["deviceId"])
			if id == "" {
				id = scalarString(dm["id"])
			}
			r.Devices = append(r.Devices, DeviceDiff{
				ID: id, Name: scalarString(dm["name"]), Revision: scalarString(dm["revision"]),
				Diff: parseChanges(dm["diff"]),
			})
		}
	}
	return r, nil
}

func parseChanges(v any) []Change {
	list, _ := v.([]any)
	var out []Change
	for _, it := range list {
		cm, ok := it.(map[string]any)
		if !ok {
			continue
		}
		c := Change{Path: scalarString(cm["path"])}
		c.From, c.HasFrom = cm["from"]
		c.To, c.HasTo = cm["to"]
		if c.HasFrom && c.From == nil {
			c.HasFrom = false
		}
		if c.HasTo && c.To == nil {
			c.HasTo = false
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Palette colours diff and probe output; the zero value prints plain text.
type Palette struct{ On bool }

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiBold   = "\x1b[1m"
)

func (p Palette) wrap(code, s string) string {
	if !p.On {
		return s
	}
	return code + s + ansiReset
}

// Red, Green, Yellow, Blue and Bold colour s when the palette is on.
func (p Palette) Red(s string) string    { return p.wrap(ansiRed, s) }
func (p Palette) Green(s string) string  { return p.wrap(ansiGreen, s) }
func (p Palette) Yellow(s string) string { return p.wrap(ansiYellow, s) }
func (p Palette) Blue(s string) string   { return p.wrap(ansiBlue, s) }
func (p Palette) Bold(s string) string   { return p.wrap(ansiBold, s) }

// Level colours a probe/diagnose level (ok|info|warn|error, also
// critical/high/medium/low severities).
func (p Palette) Level(level, s string) string {
	switch strings.ToLower(level) {
	case "ok":
		return p.Green(s)
	case "warn", "warning", "medium":
		return p.Yellow(s)
	case "error", "critical", "high", "fail", "failed":
		return p.Red(s)
	case "info", "low":
		return p.Blue(s)
	}
	return s
}

// PrintChanges writes "~ path: from -> to", "+ path: to", "- path: from".
func PrintChanges(w io.Writer, changes []Change, indent string, p Palette) {
	if len(changes) == 0 {
		fmt.Fprintf(w, "%sNo changes.\n", indent)
		return
	}
	for _, c := range changes {
		switch {
		case !c.HasFrom && c.HasTo:
			fmt.Fprintln(w, indent+p.Green("+ "+c.Path+": "+Compact(c.To)))
		case c.HasFrom && !c.HasTo:
			fmt.Fprintln(w, indent+p.Red("- "+c.Path+": "+Compact(c.From)))
		default:
			fmt.Fprintln(w, indent+p.Yellow("~ "+c.Path+": "+Compact(c.From)+" -> "+Compact(c.To)))
		}
	}
}

// PrintRender writes a render result for humans.
func PrintRender(w io.Writer, ref string, r *RenderResult, p Palette) {
	head := ref
	if r.Revision != "" {
		head += " (revision " + shortRev(r.Revision) + ")"
	}
	fmt.Fprintln(w, p.Bold(head))
	if len(r.Devices) == 0 || len(r.Diff) > 0 {
		PrintChanges(w, r.Diff, "  ", p)
	}
	for _, d := range r.Devices {
		name := d.Name
		if name == "" {
			name = d.ID
		}
		fmt.Fprintf(w, "  device/%s:\n", name)
		PrintChanges(w, d.Diff, "    ", p)
	}
}

// Changed reports whether a render would change anything.
func (r *RenderResult) Changed() bool {
	if len(r.Diff) > 0 {
		return true
	}
	for _, d := range r.Devices {
		if len(d.Diff) > 0 {
			return true
		}
	}
	return false
}

func shortRev(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// Compact renders a value on one line (JSON for objects/lists).
func Compact(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case json.Number:
		return x.String()
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
