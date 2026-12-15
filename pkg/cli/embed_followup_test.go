package cli

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/sshproxy"
	"github.com/spf13/cobra"
)

// Every command picks --api, $ADMRL_API_URL, $ADMRL_API, the saved login, the
// embedding program's Config.APIURL, then production. Build, board check and
// onboard once skipped the saved login: a staff member signed in to staging
// checked and built against production media and keys while board try used
// staging.
func TestAPIPrecedence(t *testing.T) {
	const flag, apiURL, admrlAPI, savedAPI, cfgAPI = "https://flag.example", "https://url.example", "https://env.example", "https://saved.example", "https://cfg.example"
	for _, tc := range []struct {
		name                 string
		flag, envURL, envAPI string
		saved, cfg           string
		want                 string
	}{
		{"flag wins", flag + "/", apiURL, admrlAPI, savedAPI, cfgAPI, flag},
		{"ADMRL_API_URL", "", apiURL, admrlAPI, savedAPI, cfgAPI, apiURL},
		{"ADMRL_API", "", "", admrlAPI, savedAPI, cfgAPI, admrlAPI},
		{"saved login", "", "", "", savedAPI, cfgAPI, savedAPI},
		{"Config.APIURL", "", "", "", "", cfgAPI, cfgAPI},
		{"production", "", "", "", "", "", api.DefaultBaseURL},
	} {
		dir := t.TempDir()
		t.Setenv("ADMRL_CONFIG_DIR", dir)
		t.Setenv("ADMRL_API_URL", tc.envURL)
		t.Setenv("ADMRL_API", tc.envAPI)
		if tc.saved != "" {
			writeCreds(t, dir, tc.saved, "admrl_cli_x", time.Now().Add(time.Hour))
		}
		e := &Env{cfg: Config{APIURL: tc.cfg}}
		if got := e.apiFor(tc.flag); got != tc.want {
			t.Errorf("%s: build, board and onboard use %q, want %q", tc.name, got, tc.want)
		}
		saved, _ := e.store.Load()
		if got := e.apiURL(tc.flag, saved); got != tc.want {
			t.Errorf("%s: signed-in commands use %q, want %q", tc.name, got, tc.want)
		}
	}
}

// saveLocalDevice pins testDevice as edge-1 in <config dir>/local, as
// `local trust` would, with no device behind it.
func saveLocalDevice(t *testing.T) {
	t.Helper()
	st, err := (&Env{}).localStore()
	if err != nil {
		t.Fatal(err)
	}
	k := mustv(identity.Generate())
	if err := st.Save(localstore.Devices{{Name: "edge-1", ID: testDevice, Pub: k.Public(), RootKID: "r1"}}); err != nil {
		t.Fatal(err)
	}
}

// An embedding program's own rescue application (no local target) opens
// online even for a device saved for local mode, and never touches the LAN.
func TestEmbeddedApplicationSkipsLocalDevice(t *testing.T) {
	f := newExecFixture(t, nil)
	f.forceApp, f.forceMode = rescue.ApplicationAdminDebug, "debug"
	saveLocalDevice(t)
	lan := noLAN(t)
	kind := &ExecSession{
		Issue: func(ctx context.Context, c *api.Client, deviceID, svc string, k api.SessionKeys) (*api.ExecSession, error) {
			return c.ExecSession(ctx, deviceID, k, svc)
		},
		Application: rescue.ApplicationAdminDebug, Target: "debug", Mode: "debug",
	}
	cfg := Config{ExecSession: func(*cobra.Command) *ExecSession { return kind }}
	var errb lockedBuf
	var out lockedBuf
	code := Run([]string{"exec", "edge-1", "--relay", "--", "ls"}, emptyStdin(), &out, &errb, cfg)
	if code != 3 || out.String() != "out\n" || lan.Load() != 0 {
		t.Fatalf("code=%d out=%q err=%q lan=%d", code, out.String(), errb.String(), lan.Load())
	}
}

// Env.OpenRescue, the entry of embedding programs, answers 409
// client_upgrade_required with the same one line as the built-in commands.
func TestOpenRescueClientUpgrade(t *testing.T) {
	f := newEWFixture(t)
	f.need.Store(99)
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: io.Discard, now: time.Now}
	_, err := e.OpenRescue(context.Background(), RescueOpen{
		Device: testDevice, Application: rescue.ApplicationWorkloadExec,
		Issue: func(c *api.Client) sshproxy.SessionFunc {
			return func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
				s, err := c.ExecSession(ctx, device, k, "")
				if err != nil {
					return nil, err
				}
				return &s.SSHSession, nil
			}
		},
		Options: sshproxy.Options{Mode: sshproxy.RelayOnly, Quiet: true},
	})
	if !errors.Is(err, errClientUpgrade) || err.Error() != errClientUpgrade.Error() {
		t.Fatalf("err = %v", err)
	}
}
