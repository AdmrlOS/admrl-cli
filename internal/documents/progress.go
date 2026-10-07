package documents

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Operation is the typed view of one state.progress.operations entry
// (admrl-core api/state/progress.go, JSON tags).
type Operation struct {
	ID, Kind, Target, Phase string
	BytesDone, BytesTotal   int64
	ItemsDone, ItemsTotal   int64
	RateBps, EtaSeconds     int64
	Message, Error          string
	Attempt                 int64
}

// ParseOperation reads an Operation from its JSON object.
func ParseOperation(m map[string]any) Operation {
	return Operation{
		ID: scalarString(m["id"]), Kind: scalarString(m["kind"]), Target: scalarString(m["target"]),
		Phase:     scalarString(m["phase"]),
		BytesDone: Int(m["bytesDone"]), BytesTotal: Int(m["bytesTotal"]),
		ItemsDone: Int(m["itemsDone"]), ItemsTotal: Int(m["itemsTotal"]),
		RateBps: Int(m["rateBps"]), EtaSeconds: Int(m["etaSeconds"]),
		Message: scalarString(m["message"]), Error: scalarString(m["error"]),
		Attempt: Int(m["attempt"]),
	}
}

// Operations returns the operations of a state.progress object. It accepts
// the Progress object itself ({operations:[...]}) or a bare list.
func Operations(progress any) []Operation {
	var list []any
	switch x := progress.(type) {
	case map[string]any:
		list, _ = x["operations"].([]any)
	case []any:
		list = x
	}
	out := make([]Operation, 0, len(list))
	for _, it := range list {
		if m, ok := it.(map[string]any); ok {
			out = append(out, ParseOperation(m))
		}
	}
	return out
}

// Int reads a JSON number (json.Number, float64 or numeric string) as int64.
func Int(v any) int64 {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return int64(f)
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	}
	return 0
}

// Float reads a JSON number as float64.
func Float(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	return 0, false
}

// Percent is the operation's completion (bytes when known, else items),
// and false when neither total is known.
func (o Operation) Percent() (int, bool) {
	var done, total int64
	switch {
	case o.BytesTotal > 0:
		done, total = o.BytesDone, o.BytesTotal
	case o.ItemsTotal > 0:
		done, total = o.ItemsDone, o.ItemsTotal
	default:
		return 0, false
	}
	if done < 0 {
		done = 0
	}
	pct := int(done * 100 / total)
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

func itemNoun(kind string) string {
	switch kind {
	case "image_pull", "image_extract":
		return "layer"
	case "secrets_apply":
		return "secret"
	case "modules_install":
		return "module"
	}
	return "item"
}

// Line renders the operation on one line:
//
//	image_pull  41%  12 MB/s  eta 20s  layer 3/5  registry/app:1.2
//
// Failed operations carry their error; paused ones their message.
func (o Operation) Line() string {
	parts := []string{orUnknown(o.Kind)}
	switch o.Phase {
	case "done":
		parts = append(parts, "done")
	case "failed":
		e := o.Error
		if e == "" {
			e = o.Message
		}
		parts = append(parts, "failed")
		if e != "" {
			parts = append(parts, e)
		}
	case "queued":
		parts = append(parts, "queued")
	case "paused":
		parts = append(parts, "paused")
	}
	running := o.Phase == "" || o.Phase == "running"
	if running {
		if pct, ok := o.Percent(); ok {
			parts = append(parts, fmt.Sprintf("%d%%", pct))
		}
		if o.RateBps > 0 {
			parts = append(parts, HumanBytes(o.RateBps)+"/s")
		}
		if o.EtaSeconds > 0 {
			parts = append(parts, "eta "+ShortDuration(time.Duration(o.EtaSeconds)*time.Second))
		}
	}
	items := ""
	if o.ItemsTotal > 0 && (o.BytesTotal > 0 || !running) {
		items = fmt.Sprintf("%s %d/%d", itemNoun(o.Kind), o.ItemsDone, o.ItemsTotal)
	}
	msg := o.Message
	if o.Phase == "failed" && o.Error == "" {
		msg = "" // already printed as the error
	}
	if items != "" && !strings.Contains(msg, fmt.Sprintf("%d/%d", o.ItemsDone, o.ItemsTotal)) {
		parts = append(parts, items)
	}
	if msg != "" {
		parts = append(parts, msg)
	}
	if o.Attempt > 1 {
		parts = append(parts, fmt.Sprintf("attempt %d", o.Attempt))
	}
	if o.Target != "" {
		parts = append(parts, o.Target)
	}
	return strings.Join(parts, "  ")
}

func orUnknown(s string) string {
	if s == "" {
		return "operation"
	}
	return s
}

// HumanBytes formats n with SI units: 950 B, 1.5 kB, 12 MB, 1.2 GB.
func HumanBytes(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"kB", "MB", "GB", "TB", "PB"}
	f := float64(n)
	i := -1
	for f >= unit && i < len(units)-1 {
		f /= unit
		i++
	}
	if f < 10 {
		return fmt.Sprintf("%.1f %s", math.Floor(f*10)/10, units[i])
	}
	return fmt.Sprintf("%d %s", int64(f), units[i])
}

// ShortDuration renders 20s, 3m10s, 1h2m.
func ShortDuration(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		m := int(d / time.Minute)
		s := int((d % time.Minute) / time.Second)
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

// ProgressWatcher remembers what was last printed for each operation and
// reports only meaningful changes (phase, whole percent, items, message,
// error); rate/ETA-only updates are not reprinted.
type ProgressWatcher struct {
	last map[string]string
}

// NewProgressWatcher returns an empty watcher.
func NewProgressWatcher() *ProgressWatcher { return &ProgressWatcher{last: map[string]string{}} }

// Observe returns the operations of progress that changed since the last
// call. Operations that left the set are forgotten.
func (w *ProgressWatcher) Observe(progress any) []Operation {
	var out []Operation
	seen := map[string]bool{}
	for _, o := range Operations(progress) {
		key := o.ID
		if key == "" {
			key = o.Kind + "|" + o.Target
		}
		seen[key] = true
		pct, _ := o.Percent()
		sig := fmt.Sprintf("%s|%d|%d|%s|%s|%d", o.Phase, pct, o.ItemsDone, o.Message, o.Error, o.Attempt)
		if w.last[key] == sig {
			continue
		}
		w.last[key] = sig
		out = append(out, o)
	}
	for k := range w.last {
		if !seen[k] {
			delete(w.last, k)
		}
	}
	return out
}

// ProgressOf finds state.progress in a stream payload: the state's
// "progress" key, or a top-level "progress" next to kind: progress.
func ProgressOf(state map[string]any) (any, bool) {
	p, ok := state["progress"]
	if !ok || p == nil {
		return nil, false
	}
	return p, true
}
