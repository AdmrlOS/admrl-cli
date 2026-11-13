//go:build !linux

package cli

import (
	"strings"
	"testing"
)

func TestOnboardRefusedOffLinux(t *testing.T) {
	var out, errb lockedBuf
	code := run([]string{"onboard", "--token", "aot_x", "--yes"}, emptyStdin(), &out, &errb)
	if code != 2 || !strings.Contains(errb.String(), "admrl onboard runs on the machine you are onboarding (Linux)") || out.String() != "" {
		t.Fatalf("code %d out %q err %q", code, out.String(), errb.String())
	}
}
