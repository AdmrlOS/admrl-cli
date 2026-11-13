package cli

import (
	"context"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"net/http"
	"testing"
)

func TestRescueLifecycleUsesCLIWithoutTokenExchange(t *testing.T) {
	d := newDocAPI(t)
	const sid = "wx_0123456789abcdef0123"
	for _, method := range []string{"POST", "DELETE"} {
		path := "/v1/cli/rescue/sessions/" + sid
		if method == "POST" {
			path += "/renew"
		}
		d.on(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer admrl_cli_t" {
				t.Errorf("wrong rescue credential: %q", r.Header.Get("Authorization"))
			}
			if r.Header.Get(api.OrgHeader) != testOrg {
				t.Errorf("missing retained grant tenancy: %q", r.Header.Get(api.OrgHeader))
			}
			reply(w, 200, "ok", map[string]any{"signed_grant": map[string]any{"kid": "renewed"}, "nats_jwt": "rotated"})
		})
	}
	s := newSrc(t, d)
	ctx := api.WithOrg(context.Background(), testOrg)
	sg, jwt, err := s.Renew(ctx, sid, rescue.SignedGrant{KID: "old"}, "UNATS")
	if err != nil || sg.KID != "renewed" || jwt != "rotated" {
		t.Errorf("renew: %v %q %v", sg.KID, jwt, err)
	}
	if err := s.End(ctx, sid); err != nil {
		t.Errorf("end: %v", err)
	}
	if n := len(d.requests("POST", "/v1/edgewire/token")); n != 0 {
		t.Errorf("rescue exchanged %d customer tokens", n)
	}
}
