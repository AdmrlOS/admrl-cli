package documents

import (
	"bufio"
	"io"
	"strings"
	"time"
)

// Event is one Server-Sent Event.
type Event struct {
	Name string // "event:" field, "message" when absent
	ID   string
	Data string
}

// ReadSSE calls fn for every event on r until EOF, a read error, or fn
// returning false. Comment lines (":keepalive") are skipped.
func ReadSSE(r io.Reader, fn func(Event) bool) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	var ev Event
	var data []string
	flush := func() bool {
		if len(data) == 0 {
			ev = Event{}
			return true
		}
		ev.Data = strings.Join(data, "\n")
		if ev.Name == "" {
			ev.Name = "message"
		}
		cont := fn(ev)
		ev, data = Event{}, nil
		return cont
	}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			if !flush() {
				return nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			ev.Name = value
		case "data":
			data = append(data, value)
		case "id":
			ev.ID = value
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	flush()
	return nil
}

// StateFromEvent extracts the DeviceState object from an SSE data payload.
// The stream may carry the state itself, an update envelope
// {deviceId, kind, state}, or a document {status:{conditions,...}}.
func StateFromEvent(data []byte) (map[string]any, string) {
	m, err := DecodeJSON(data)
	if err != nil {
		return nil, ""
	}
	kind := scalarString(m["kind"])
	if s, ok := m["state"].(map[string]any); ok {
		return s, kind
	}
	if s, ok := m["status"].(map[string]any); ok {
		if _, has := s["conditions"]; has {
			return s, kind
		}
	}
	return m, kind
}

// Line is one printed watch transition.
type Line struct {
	At                   time.Time
	What                 string // "condition" | "workload"
	Type, Status, Reason string
	Message, Previous    string
}

type condSnap struct{ status, reason, message string }

// Watcher remembers the last seen conditions and workload state and
// reports what changed.
type Watcher struct {
	conds    map[string]condSnap
	workload string
}

// NewWatcher returns an empty watcher; the first Observe reports every
// condition as a transition from nothing.
func NewWatcher() *Watcher { return &Watcher{conds: map[string]condSnap{}} }

// Observe diffs state against the previous one.
func (w *Watcher) Observe(state map[string]any, now time.Time) []Line {
	var out []Line
	list, _ := state["conditions"].([]any)
	for _, it := range list {
		c, ok := it.(map[string]any)
		if !ok {
			continue
		}
		typ := scalarString(c["type"])
		if typ == "" {
			continue
		}
		snap := condSnap{scalarString(c["status"]), scalarString(c["reason"]), scalarString(c["message"])}
		prev, seen := w.conds[typ]
		if seen && prev.status == snap.status && prev.reason == snap.reason {
			continue
		}
		w.conds[typ] = snap
		at := now
		if t, err := time.Parse(time.RFC3339Nano, scalarString(c["lastTransition"])); err == nil && !t.IsZero() && t.Year() > 1 {
			at = t
		}
		out = append(out, Line{At: at, What: "condition", Type: typ, Status: snap.status,
			Reason: snap.reason, Message: snap.message, Previous: prev.status})
	}
	if wl, ok := state["workload"].(map[string]any); ok {
		st := scalarString(wl["state"])
		desc := st
		msg := scalarString(wl["error"])
		if tr, ok := wl["transition"].(map[string]any); ok {
			if ts := scalarString(tr["state"]); ts != "" {
				desc += " (" + ts + ")"
			}
			if tm := scalarString(tr["message"]); tm != "" && msg == "" {
				msg = tm
			}
		}
		if desc != "" && desc != w.workload {
			out = append(out, Line{At: now, What: "workload", Type: "Workload", Status: desc,
				Message: msg, Previous: w.workload})
			w.workload = desc
		}
	}
	return out
}
