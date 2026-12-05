package cli

// admrl approve, class session (specs/customer-held-control.md C-D9, C-D27):
// the item's bytes are the EdgeWire open request the device would get, the
// signed grant {kid, grant, sig_*}. The CLI decodes the grant with the
// EdgeWire platform's decoders (customer grants: platform/grant; rescue
// grants: platform/rescue), recomputes the content (sha256 of the grant
// bytes) and shows who opens what. The statement never outlives the grant,
// an expired grant is not signed, and the device takes one approval for one
// session.

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
)

// rescueGrantApps are the rescue applications a session item may name.
var rescueGrantApps = []string{rescue.ApplicationAdminSSH, rescue.ApplicationAdminDebug, rescue.ApplicationWorkloadExec,
	rescue.ApplicationWorkloadDev, rescue.ApplicationWorkloadFiles}

// sessionApps are the applications this version decodes.
var sessionApps = append([]string{grant.ApplicationWorkloadForward}, rescueGrantApps...)

// sessionInfo is a decoded grant: what the policy reads and the statement's
// end.
type sessionInfo struct {
	app, principal, sid, org, dev string
	targets                       []string
	nbf, exp                      time.Time
	clientKey                     string
}

// checkSession checks a session item (class session) of control id ctl.
func checkSession(ci *checkedItem, ctl string) {
	v := ci.v
	bad := func(f string, a ...any) { ci.problems = append(ci.problems, fmt.Sprintf(f, a...)) }
	if v.Subject != "cmd."+v.DeviceID+".ew.open" {
		bad("the API names subject %q, which is not the EdgeWire open of device %s", v.Subject, v.DeviceID)
	}
	if v.Kind != kindBody {
		bad("the API says kind %q; an EdgeWire open request is a message body", v.Kind)
	}
	app, ok := strings.CutPrefix(v.SubjectClass, "ew.")
	if !ok || !slices.Contains(sessionApps, app) {
		ci.refusal = fmt.Sprintf("subject class %q is not a session application this version can decode", v.SubjectClass)
		return
	}
	open, approval, g, err := core.SplitSessionOpen(v.Bytes)
	if err != nil {
		bad("the bytes are not an EdgeWire open request: %v", err)
		return
	}
	if approval != nil {
		bad("the open request already carries an approval")
		return
	}
	ci.content = core.SessionContent(g)
	s, signed, err := decodeGrant(app, open)
	if err != nil {
		bad("the bytes are not a %s grant: %v", app, err)
		return
	}
	if !bytes.Equal(signed, g) {
		bad("the open request's grant is not the grant the bytes carry")
	}
	org, _ := splitControl(ctl)
	switch {
	case s.app != app:
		bad("the API says subject class %s, the grant is for application %s", v.SubjectClass, s.app)
	case !strings.EqualFold(s.dev, v.DeviceID):
		bad("the grant is for device %s, the API says %s", s.dev, v.DeviceID)
	case !strings.EqualFold(s.org, org):
		bad("the grant is for organisation %s, the key set is %s's", s.org, org)
	}
	ci.session = s
	ci.op = app
	ci.lines = []string{
		fmt.Sprintf("session %s for %s on device %s, targets %s", s.app, s.principal, s.dev, orNone(strings.Join(s.targets, ", "))),
		fmt.Sprintf("client key hybrid SHA256:%s (the key of the program that asked; only it can use the session)", s.clientKey),
		fmt.Sprintf("grant %s valid %s to %s (local time); the approval never outlives it",
			s.sid, s.nbf.Local().Format("2006-01-02 15:04:05"), s.exp.Local().Format("2006-01-02 15:04:05 MST")),
		"one approval opens one session",
	}
	ci.full = s.json()
	ci.leafCheck()
}

// decodeGrant decodes an open request for application app with the
// platform decoder of its kind: structure and bounds, not signatures (the
// device verifies those; the approval only allows this exact grant).
func decodeGrant(app string, open []byte) (*sessionInfo, []byte, error) {
	if app == grant.ApplicationWorkloadForward {
		var sg grant.SignedGrant
		if err := grant.UnmarshalStrict(open, &sg); err != nil {
			return nil, nil, err
		}
		g, err := grant.DecodeSigned(sg)
		if err != nil {
			return nil, nil, err
		}
		return &sessionInfo{app: g.Application, principal: g.Principal, sid: g.SID, org: g.Org, dev: g.Dev, targets: g.Targets,
			nbf: time.Unix(g.NBF, 0), exp: time.Unix(g.EXP, 0), clientKey: fmt.Sprintf("%x", identity.Hash(g.ClientPub))}, sg.Grant, nil
	}
	var sg rescue.SignedGrant
	if err := rescue.UnmarshalStrict(open, &sg); err != nil {
		return nil, nil, err
	}
	g, err := rescue.DecodeSigned(sg)
	if err != nil {
		return nil, nil, err
	}
	return &sessionInfo{app: g.Application, principal: g.Principal, sid: g.SID, org: g.Org, dev: g.Dev, targets: g.Targets,
		nbf: time.Unix(g.NBF, 0), exp: time.Unix(g.EXP, 0), clientKey: fmt.Sprintf("%x", identity.Hash(g.ClientPub))}, sg.Grant, nil
}

func (s *sessionInfo) json() map[string]any {
	return map[string]any{"application": s.app, "principal": s.principal, "session_id": s.sid, "organisation": s.org, "device": s.dev,
		"targets": s.targets, "not_before": s.nbf.UTC(), "expires": s.exp.UTC(), "client_key_sha256": s.clientKey}
}

// sessionRefusal is why a session item cannot be signed at now, or "".
func sessionRefusal(ci *checkedItem, now time.Time) string {
	if ci.session == nil || ci.v.Class != core.ClassSession {
		return ""
	}
	if !now.Before(ci.session.exp) {
		return "the grant expired at " + ci.session.exp.Local().Format(time.RFC3339) + ": an approval never outlives its grant"
	}
	return ""
}

// timeLeft is the grant's remaining life for the outline.
func (s *sessionInfo) timeLeft(now time.Time) string {
	if d := s.exp.Sub(now); d > 0 {
		return d.Truncate(time.Second).String() + " left"
	}
	return "expired"
}
