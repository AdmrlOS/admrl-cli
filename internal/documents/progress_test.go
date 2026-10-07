package documents

import (
	"strings"
	"testing"
	"time"
)

func TestOperationLine(t *testing.T) {
	cases := []struct {
		op   map[string]any
		want string
	}{
		{map[string]any{"kind": "image_pull", "phase": "running", "bytesDone": 410, "bytesTotal": 1000,
			"itemsDone": 3, "itemsTotal": 5, "rateBps": 12_000_000, "etaSeconds": 20, "target": "registry.example/app:1.2"},
			"image_pull  41%  12 MB/s  eta 20s  layer 3/5  registry.example/app:1.2"},
		// Message already says the items: not repeated.
		{map[string]any{"kind": "image_pull", "phase": "running", "bytesDone": 1, "bytesTotal": 3,
			"itemsDone": 1, "itemsTotal": 2, "message": "layer 1/2"}, "image_pull  33%  layer 1/2"},
		// Items only: the percentage comes from items.
		{map[string]any{"kind": "secrets_apply", "phase": "running", "itemsDone": 1, "itemsTotal": 4}, "secrets_apply  25%"},
		{map[string]any{"kind": "rootfs_download", "phase": "running", "bytesDone": 5, "rateBps": 1_500_000}, "rootfs_download  1.5 MB/s"},
		{map[string]any{"kind": "image_pull", "phase": "done", "itemsDone": 5, "itemsTotal": 5}, "image_pull  done  layer 5/5"},
		{map[string]any{"kind": "rootfs_install", "phase": "failed", "error": "short write", "attempt": 2}, "rootfs_install  failed  short write  attempt 2"},
		{map[string]any{"kind": "staged_waiting_window", "phase": "paused", "message": "waiting for 01:00 window"},
			"staged_waiting_window  paused  waiting for 01:00 window"},
		{map[string]any{"kind": "container_start", "phase": "queued"}, "container_start  queued"},
	}
	for _, c := range cases {
		if got := ParseOperation(c.op).Line(); got != c.want {
			t.Errorf("Line(%v)\n got %q\nwant %q", c.op, got, c.want)
		}
	}
}

func TestHumanBytesAndShortDuration(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1500: "1.5 kB", 12_000_000: "12 MB", 1_234_000_000: "1.2 GB"} {
		if got := HumanBytes(n); got != want {
			t.Errorf("HumanBytes(%d) = %q, want %q", n, got, want)
		}
	}
	for d, want := range map[time.Duration]string{20 * time.Second: "20s", 190 * time.Second: "3m10s",
		30 * time.Minute: "30m", 62 * time.Minute: "1h2m", 2 * time.Hour: "2h"} {
		if got := ShortDuration(d); got != want {
			t.Errorf("ShortDuration(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestProgressWatcherSkipsRateOnlyChanges(t *testing.T) {
	w := NewProgressWatcher()
	mk := func(done, rate int64, phase string) map[string]any {
		return map[string]any{"operations": []any{map[string]any{"id": "op1", "kind": "image_pull", "phase": phase,
			"bytesDone": done, "bytesTotal": 1000, "rateBps": rate}}}
	}
	if got := w.Observe(mk(100, 5, "running")); len(got) != 1 {
		t.Fatalf("first: %v", got)
	}
	if got := w.Observe(mk(104, 9, "running")); len(got) != 0 {
		t.Fatalf("same percent, new rate: %v", got)
	}
	if got := w.Observe(mk(200, 9, "running")); len(got) != 1 {
		t.Fatalf("new percent: %v", got)
	}
	if got := w.Observe(mk(1000, 0, "done")); len(got) != 1 || !strings.Contains(got[0].Line(), "done") {
		t.Fatalf("done: %v", got)
	}
	// Operation dropped from the set, then a new one with the same id.
	if got := w.Observe(map[string]any{"operations": []any{}}); len(got) != 0 {
		t.Fatalf("empty: %v", got)
	}
	if got := w.Observe(mk(0, 0, "running")); len(got) != 1 {
		t.Fatalf("restarted op: %v", got)
	}
}
