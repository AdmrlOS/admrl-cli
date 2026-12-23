package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	api_device "github.com/qdynamicsco/admrl-core/api/device"
)

// Manual rollback of one device:
//
//	GET  /v1/devices/{id}/state            state.boot.rollback.{rootfs,initram}
//	POST /v1/devices/{id}/rollback         {component, expect_version, force}
//	  202 {status: accepted, component, from_version, to_version}
//	  409 {status: refused, reason, detail}

// rollbackComponent maps the CLI name to the wire component.
func rollbackComponent(name string) (string, error) {
	switch name {
	case "system":
		return "rootfs", nil
	case "agent":
		return "initram", nil
	}
	return "", usageErr("unknown component %q: use system (other A/B slot) or agent (previous agent binary)", name)
}

func (e *Env) rollbackCmd(ctx context.Context, df *docFlags, hf *heldFlags, to string, force, yes bool, dev, name string) error {
	component, err := rollbackComponent(name)
	if err != nil {
		return err
	}
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", dev)
	if err != nil {
		return err
	}
	base := "/v1/devices/" + url.PathEscape(id)

	from, target := "", to
	if target == "" {
		resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: base + "/state"})
		if err != nil {
			return docAPIError(err, "state of device "+dev)
		}
		m, err := documents.DecodeJSON(api.Unwrap(resp.Body))
		if err != nil {
			return fmt.Errorf("decode state: %w", err)
		}
		st, _ := documents.StateFromEvent(mustJSON(m))
		t, _ := dig(st, "boot", "rollback", component).(map[string]any)
		switch {
		case t == nil:
			return fmt.Errorf("device %s does not report a %s rollback target (agent too old, or state not yet reported); pass --to VERSION to ask the device directly", dev, name)
		case t["available"] != true:
			return fmt.Errorf("device %s cannot roll back %s: %s", dev, name, reasonLine(str(t, "reason"), str(t, "detail")))
		}
		from, target = str(t, "fromVersion"), str(t, "toVersion")
		if target == "" {
			return fmt.Errorf("device %s reports %s rollback as available but gives no target version; pass --to VERSION", dev, name)
		}
	}

	ref := "device/" + dev
	what := "Roll back " + name + " of " + ref + " to " + target
	if from != "" {
		what = "Roll back " + name + " of " + ref + " from " + from + " to " + target
	}
	if !yes && !confirm(e, what+"? "+map[string]string{"system": "The device restarts", "agent": "The agent restarts"}[name]+". [y/N] ") {
		fmt.Fprintln(e.stderr, "Not changed.")
		return nil
	}

	fields := map[string]any{"component": component, "expect_version": target}
	if force {
		fields["force"] = true
	}
	body, _ := json.Marshal(fields)
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: base + "/rollback", Body: body, Timeout: rollbackTimeout})
	req := &heldReq{what: "roll back " + name + " (" + component + ") of " + ref + " to " + target, device: id, match: matchRollback(component, target)}
	if ok, herr := e.held(ctx, c, hf, req, err); ok {
		return herr
	}
	if err != nil {
		var ae *api.Error
		if errors.As(err, &ae) && ae.Status == http.StatusConflict {
			if ae.Code == api_device.ReasonWorkloadHold {
				return &exitErr{code: exitConflict, err: fmt.Errorf("rollback refused: the workload holds updates (%s). Try again when it lets go, or use --force to interrupt it", orDash(ae.Detail))}
			}
			return &exitErr{code: exitConflict, err: fmt.Errorf("rollback refused: %s", reasonLine(ae.Code, ae.Detail))}
		}
		return docAPIError(err, "roll back "+name+" of device "+dev)
	}
	m, _ := documents.DecodeJSON(api.Unwrap(resp.Body))
	if v := str(m, "from_version"); v != "" {
		from = v
	}
	if v := str(m, "to_version"); v != "" {
		target = v
	}
	fmt.Fprintf(e.stdout, "%s rolling back %s from %s to %s\n", ref, name, orDash(from), target)
	if from != "" {
		fmt.Fprintf(e.stdout, "  %s will not be reinstalled until a forced update.\n", from)
	} else {
		fmt.Fprintln(e.stdout, "  The version left behind will not be reinstalled until a forced update.")
	}
	return nil
}

// rollbackTimeout covers the backend's wait (up to 60 s) for the device's
// verdict, with headroom; the client-wide 30 s would cut the call short.
const rollbackTimeout = 75 * time.Second

func reasonLine(reason, detail string) string {
	switch {
	case reason == "":
		return orDash(detail)
	case detail == "":
		return reason
	}
	return reason + ": " + detail
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// dig walks nested maps; nil when any step is missing.
func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}
