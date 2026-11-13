package cli

import (
	"strings"
	"testing"
)

// refusalWarnings is what the backend dry run answers for a save that the
// fleet prod refuses (configuration_compose_roundtrip.go, host access).
func refusalWarnings() []any {
	return []any{
		map[string]any{"path": "services.frigate.privileged",
			"message": "fleet prod does not allow privileged: saving is refused (host_access_not_allowed); allow it in the fleet security policy (workload_host_access)"},
		map[string]any{"path": "services.frigate.devices",
			"message": "fleet prod does not allow device /dev/apex_0: saving is refused (host_access_not_allowed); allow it in the fleet security policy (workload_host_access)"},
	}
}

func TestApplyComposeDryRunReportsRefusalAndExits3(t *testing.T) {
	check := updateResult(map[string]any{"warnings": refusalWarnings(),
		"diff": []any{map[string]any{"path": "services.web.image", "from": "a", "to": "b"}}})
	d := updateAPI(t, 7, check, nil)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	code, out, e := cli(t, "apply", "--compose", "-f", p, "--dry-run")
	if code != 3 {
		t.Fatalf("code %d, want 3\nstdout: %s\nstderr: %s", code, out, e)
	}
	for _, w := range []string{"dry run: saving configuration/shop would be refused (host_access_not_allowed) by fleet prod; nothing was saved.",
		"services.frigate.privileged: fleet prod does not allow privileged", "services.frigate.devices: fleet prod does not allow device /dev/apex_0"} {
		if !strings.Contains(e, w) {
			t.Errorf("stderr lacks %q:\n%s", w, e)
		}
	}
	if strings.Contains(out, "would create version") || strings.Contains(out, "Applying would") {
		t.Errorf("dry run still says it would apply:\n%s", out)
	}
	if n := len(d.requests("POST", cfgPath+":importCompose")); n != 1 {
		t.Errorf("%d posts, want the check only", n)
	}
}

func TestApplyComposeRefusalDoesNotPrompt(t *testing.T) {
	check := updateResult(map[string]any{"warnings": refusalWarnings(),
		"diff": []any{map[string]any{"path": "services.web.image", "from": "a", "to": "b"}}})
	d := updateAPI(t, 7, check, nil)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	// Answering yes must not save: the refusal is known before the prompt.
	var out strings.Builder
	code, e := runWith(t, stdinOf("y\n"), &out, "apply", "--compose", "-f", p)
	if code != 3 {
		t.Fatalf("code %d, want 3\n%s %s", code, out.String(), e)
	}
	if strings.Contains(e, "[y/N]") || strings.Contains(out.String(), "Save as") {
		t.Errorf("prompted for a save that is refused:\n%s", e)
	}
	if !strings.Contains(e, "would be refused (host_access_not_allowed) by fleet prod") {
		t.Errorf("stderr: %s", e)
	}
	if n := len(d.requests("POST", cfgPath+":importCompose")); n != 1 {
		t.Errorf("%d posts, want the check only", n)
	}
}

func TestApplyComposeRefusalUnderYesSavesNothing(t *testing.T) {
	check := updateResult(map[string]any{"warnings": refusalWarnings()})
	d := updateAPI(t, 7, check, nil)
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	code, _, e := cli(t, "apply", "--compose", "-f", p, "--yes")
	if code != 3 || !strings.Contains(e, "nothing was saved") {
		t.Fatalf("%d %s", code, e)
	}
	for _, r := range d.requests("POST", cfgPath+":importCompose") {
		if queryOf(t, r).Get("dryRun") != "true" {
			t.Errorf("a save was sent for a refused configuration: %+v", r)
		}
	}
}

func TestApplyComposeNonRefusalWarningsStillPrompt(t *testing.T) {
	check := updateResult(map[string]any{"warnings": []any{
		map[string]any{"path": "services.db.healthcheck", "message": "needs agent features health; devices whose agent lacks them refuse it"}},
		"diff": []any{map[string]any{"path": "services.web.image", "from": "a", "to": "b"}}})
	updateAPI(t, 7, check, updateResult(map[string]any{"version": 8, "currentVersion": 8}))
	p := writeFile(t, t.TempDir(), "shop.yml", exportedFile(7))

	code, out, e := cli(t, "apply", "--compose", "-f", p, "--dry-run")
	if code != 0 || !strings.Contains(out, "Applying would create version 8.") || strings.Contains(e, "refused") {
		t.Fatalf("%d %s %s", code, out, e)
	}
}

func TestSaveRefusalsParsesOnlyMarkedWarnings(t *testing.T) {
	got := saveRefusals([]composeIssue{
		{Path: "services.a.privileged", Message: "fleet lab does not allow privileged: saving is refused (host_access_not_allowed); h"},
		{Path: "services.a.dependsOn", Message: "needs agent features health; devices whose agent lacks them refuse it"},
		{Path: "services.b.cap_add", Message: "fleet lab does not allow capability NET_ADMIN: saving is refused (unsupported_by_agent); h"},
	})
	if len(got) != 2 || got[0].fleet != "fleet lab" || got[0].code != "host_access_not_allowed" || got[1].code != "unsupported_by_agent" {
		t.Fatalf("%+v", got)
	}
}
