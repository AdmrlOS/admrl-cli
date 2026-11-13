//go:build linux

package cli

import (
	"context"
	"reflect"
	"testing"
)

func TestOnboardCaptureStopsRuntimeSocketsBeforeServices(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	units := []string{"docker.socket", "docker.service", "containerd.service"}
	var stopped []string
	onboardStopUnit = func(_ context.Context, u string) error {
		if l.calls != 0 {
			t.Fatal("stopped after capture began")
		}
		stopped = append(stopped, u)
		return nil
	}
	// Use the full command path so confirmation and kit setup stay realistic.
	args := []string{"--token", obToken, "--api", f.api.srv.URL, "--yes"}
	for _, u := range units {
		args = append(args, "--capture-stop", u)
	}
	_, _, _ = f.run(t, "", args...)
	if !reflect.DeepEqual(stopped, units) || l.calls != 1 {
		t.Fatalf("stopped %v capture calls %d", stopped, l.calls)
	}
}
