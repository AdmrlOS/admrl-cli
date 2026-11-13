package devsync

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

func TestImageWaitsLongerForReady(t *testing.T) {
	var mu sync.Mutex
	var notes []string
	run := func(image string) error {
		d := newFakeDevice(t)
		d.readyDelay = 400 * time.Millisecond
		c := NewClient(Config{Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev, Image: image, Mounts: []wire.HelloMount{{Dest: mnt}}},
			ControlTimeout: 100 * time.Millisecond, ReadyTimeout: 5 * time.Second, PullNoteAfter: 100 * time.Millisecond,
			Notice: func(m string) { mu.Lock(); notes = append(notes, m); mu.Unlock() }})
		t.Cleanup(c.Close)
		_, err := c.Connect(testCtx(t))
		return err
	}
	if err := run(""); err == nil {
		t.Fatal("without --image the short control timeout must apply")
	}
	if err := run("reg/app:1"); err != nil {
		t.Fatalf("with --image the READY wait must be long: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notes) != 1 || !strings.Contains(notes[0], "pulling reg/app:1 on the device...") {
		t.Fatalf("notes = %q", notes)
	}
}
