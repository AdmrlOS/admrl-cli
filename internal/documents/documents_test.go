package documents

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseMultiDocAndMeta(t *testing.T) {
	docs, err := Parse([]byte(`# leading comment
---
apiVersion: admrl.co/v1
kind: Device
metadata:
  id: d1
  name: edge-1
  generation: 12
  resourceVersion: 42
spec: {fleet: f1}
---
{"apiVersion":"admrl.co/v1","kind":"Fleet","metadata":{"name":"prod","generation":"3"}}
---
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 {
		t.Fatalf("%d docs", len(docs))
	}
	m := docs[0].Meta()
	if m.Kind != "Device" || m.ID != "d1" || m.Name != "edge-1" || m.Generation != 12 || m.ResourceVersion != "42" || m.APIVersion != APIVersion {
		t.Fatalf("meta = %+v", m)
	}
	if docs[1].Ref() != "fleet/prod" || docs[1].Meta().Generation != 3 {
		t.Fatalf("fleet = %+v", docs[1].Meta())
	}
	if _, err := Parse([]byte("# only comments\n---\n")); err == nil {
		t.Fatal("empty input accepted")
	}
}

func TestYAMLRoundTripKeepsBigIntsAndUnknownFields(t *testing.T) {
	d, err := FromJSON([]byte(`{"kind":"Device","metadata":{"generation":9007199254740993},"spec":{"future":{"x":[1,2]}},"status":{"a":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	y, _ := d.YAML()
	if !strings.Contains(string(y), "9007199254740993") || !strings.Contains(string(y), "future:") {
		t.Fatalf("yaml:\n%s", y)
	}
	back, err := Parse(y)
	if err != nil || !Equal(d, back[0]) {
		t.Fatalf("round trip changed the document: %v", err)
	}
	if _, has := d.WithoutStatus().Object["status"]; has {
		t.Fatal("status kept")
	}
	if _, has := d.Object["status"]; !has {
		t.Fatal("WithoutStatus mutated the original")
	}
}

func TestOverridePatch(t *testing.T) {
	now := time.Date(2026, 10, 5, 1, 0, 0, 0, time.UTC)
	p, err := OverridePatch([]string{"env.A=1", "environment.B.C=x=y", "desiredState=stopped", "options.tty=true", "image=app:2"},
		[]string{"env.OLD"}, 2*time.Hour, false, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	want := `{"spec":{"workload":{"expiresAt":"2026-10-05T03:00:00Z","override":{"desiredState":"stopped","environment":{"A":"1","B.C":"x=y","OLD":null},"image":"app:2","options":{"tty":true}}}}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	p, _ = OverridePatch(nil, nil, 0, true, now)
	if b, _ := json.Marshal(p); string(b) != `{"spec":{"workload":{"expiresAt":null,"override":null}}}` {
		t.Fatalf("clear = %s", b)
	}
	for _, c := range []struct {
		sets    []string
		expires time.Duration
		clear   bool
	}{{nil, 0, false}, {[]string{"a=b"}, 0, true}, {[]string{"=b"}, 0, false}, {[]string{"a"}, 0, false}, {nil, -time.Hour, false}, {[]string{"a=1", "a.b=2"}, 0, false}} {
		if _, err := OverridePatch(c.sets, nil, c.expires, c.clear, now); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if b, _ := json.Marshal(MovePatch("f2")); string(b) != `{"spec":{"fleet":"f2"}}` {
		t.Fatalf("move = %s", b)
	}
}

func TestReadSSE(t *testing.T) {
	in := ": keepalive\n\nevent: state\nid: 7\ndata: {\"a\":\ndata: 1}\n\ndata: tail-without-blank-line"
	var got []Event
	if err := ReadSSE(strings.NewReader(in), func(e Event) bool { got = append(got, e); return true }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "state" || got[0].ID != "7" || got[0].Data != "{\"a\":\n1}" || got[1].Name != "message" || got[1].Data != "tail-without-blank-line" {
		t.Fatalf("%+v", got)
	}
}

func TestStateFromEventShapes(t *testing.T) {
	for _, in := range []string{
		`{"conditions":[{"type":"X"}]}`,
		`{"deviceId":"d","kind":"state","state":{"conditions":[{"type":"X"}]}}`,
		`{"kind":"Device","status":{"conditions":[{"type":"X"}]}}`,
	} {
		s, _ := StateFromEvent([]byte(in))
		if l, _ := s["conditions"].([]any); len(l) != 1 {
			t.Errorf("%s -> %v", in, s)
		}
	}
	if s, _ := StateFromEvent([]byte("not json")); s != nil {
		t.Error("garbage parsed")
	}
}

func TestWatcherTransitions(t *testing.T) {
	w := NewWatcher()
	now := time.Date(2026, 10, 5, 1, 0, 0, 0, time.UTC)
	st := func(status, reason, wl string) map[string]any {
		m, _ := DecodeJSON([]byte(`{"conditions":[{"type":"Converged","status":"` + status + `","reason":"` + reason + `"}],"workload":{"state":"` + wl + `"}}`))
		return m
	}
	if l := w.Observe(st("True", "", "RUNNING"), now); len(l) != 2 || l[0].At != now || l[0].Previous != "" {
		t.Fatalf("initial: %+v", l)
	}
	if l := w.Observe(st("True", "", "RUNNING"), now); len(l) != 0 {
		t.Fatalf("repeat: %+v", l)
	}
	l := w.Observe(st("False", "workload", "RUNNING"), now)
	if len(l) != 1 || l[0].Previous != "True" || l[0].Status != "False" || l[0].Reason != "workload" {
		t.Fatalf("flip: %+v", l)
	}
	// A reason change with the same status is a transition too.
	if l := w.Observe(st("False", "network", "STOPPED"), now); len(l) != 2 {
		t.Fatalf("reason+workload: %+v", l)
	}
}

func TestParseRenderAndPrint(t *testing.T) {
	r, err := ParseRender([]byte(`{"revision":"0123456789abcdef","bundle":{},"diff":[
	  {"path":"workload.image","from":"a:1","to":"a:2"},
	  {"path":"network","from":null,"to":{"x":1}},
	  {"path":"secrets.0","from":"s"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Changed() || len(r.Diff) != 3 {
		t.Fatalf("%+v", r)
	}
	var b strings.Builder
	PrintRender(&b, "device/edge-1", r, Palette{})
	out := b.String()
	for _, want := range []string{"device/edge-1 (revision 0123456789ab)", `+ network: {"x":1}`, "- secrets.0: s", "~ workload.image: a:1 -> a:2"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	b.Reset()
	PrintRender(&b, "x", r, Palette{On: true})
	if !strings.Contains(b.String(), "\x1b[32m+ network") {
		t.Errorf("no colour: %q", b.String())
	}
	empty, _ := ParseRender([]byte(`{"revision":"r","diff":[]}`))
	if empty.Changed() {
		t.Error("empty diff reported a change")
	}
}

func TestResource(t *testing.T) {
	for in, want := range map[string]string{"device": "devices", "Devices": "devices", "Fleet": "fleets", "config": "configurations", "Configuration": "configurations"} {
		if p, _, ok := Resource(in); !ok || p != want {
			t.Errorf("%s -> %s", in, p)
		}
	}
	if _, _, ok := Resource("widget"); ok {
		t.Error("widget accepted")
	}
}

func TestOverridePatchServices(t *testing.T) {
	now := time.Date(2026, 10, 5, 1, 0, 0, 0, time.UTC)
	p, err := OverridePatch(
		[]string{"services.web.environment.LOG_LEVEL=debug", "services.web.env.PORT=8080", "services.web.env.A.B=x=y", "services.db.image=postgres:16", "services.db.tty=true", "services.web.environment.EMPTY="},
		[]string{"services.web.env.OLD", "services.db.command"}, 0, false, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	want := `{"spec":{"workload":{"override":{"services":{` +
		`"db":{"command":null,"image":"postgres:16","tty":true},` +
		`"web":{"environment":{"A.B":"x=y","EMPTY":"","LOG_LEVEL":"debug","OLD":null,"PORT":"8080"}}}}}}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	// A service name that is not followed by a field is a plain path, not an env.
	if _, err := OverridePatch([]string{"services.web=1", "services.web.image=x"}, nil, 0, false, now); err == nil {
		t.Error("value and object on services.web accepted")
	}
}

func TestWatcherServices(t *testing.T) {
	now := time.Date(2026, 10, 5, 1, 0, 0, 0, time.UTC)
	w := NewWatcher()
	st := func(js string) map[string]any {
		m, err := DecodeJSON([]byte(js))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	l := w.Observe(st(`{"workload":{"state":"RUNNING","services":[{"name":"web","state":"RUNNING","health":{"status":"healthy"}},{"name":"db","state":"STARTING"}]}}`), now)
	if len(l) != 3 || l[0].What != "workload" || l[1].Service != "web" || l[1].Status != "RUNNING (healthy)" || l[2].Service != "db" || l[2].Status != "STARTING" {
		t.Fatalf("first: %+v", l)
	}
	if l := w.Observe(st(`{"workload":{"state":"RUNNING","services":[{"name":"web","state":"RUNNING","health":{"status":"healthy"}},{"name":"db","state":"STARTING"}]}}`), now); len(l) != 0 {
		t.Fatalf("unchanged: %+v", l)
	}
	l = w.Observe(st(`{"workload":{"state":"DEGRADED","services":[{"name":"web","state":"RUNNING","health":{"status":"unhealthy"}},{"name":"db","state":"STARTING"}]}}`), now)
	if len(l) != 2 || l[0].Status != "DEGRADED" || l[1].Service != "web" || l[1].Previous != "RUNNING (healthy)" || l[1].Status != "RUNNING (unhealthy)" {
		t.Fatalf("health change: %+v", l)
	}
	// A single-service workload (no services[]) reports nothing per service.
	w2 := NewWatcher()
	if l := w2.Observe(st(`{"workload":{"state":"RUNNING"}}`), now); len(l) != 1 || l[0].What != "workload" {
		t.Fatalf("single: %+v", l)
	}
}
