package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/documents"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// serviceInfo is one service of a device's workload set as the device
// reported it (state.workload.services[]).
type serviceInfo struct{ Name, State, Image string }

// servicesOf reads state.workload.services[] from a device state object.
func servicesOf(state map[string]any) []serviceInfo {
	wl, _ := state["workload"].(map[string]any)
	list, _ := wl["services"].([]any)
	var out []serviceInfo
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok || str(m, "name") == "" {
			continue
		}
		out = append(out, serviceInfo{Name: str(m, "name"), State: str(m, "state"), Image: str(m, "image")})
	}
	return out
}

// deviceServices lists the services of the device's workload. Any failure
// returns nil: the list only improves an error that is already being
// reported.
func (e *Env) deviceServices(ctx context.Context, df *docFlags, deviceArg string) []serviceInfo {
	if e.localFor(deviceArg) != nil {
		return nil // a local device: no cloud lookup, no sign-in
	}
	c, err := e.execAPIClient(ctx, df, deviceArg)
	if err != nil {
		return nil
	}
	id, err := resolve(ctx, c, "devices", strings.TrimSuffix(deviceArg, ".admrl"))
	if err != nil {
		return nil
	}
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(id) + "/state"})
	if err != nil {
		return nil
	}
	state, _ := documents.StateFromEvent(api.Unwrap(resp.Body))
	return servicesOf(state)
}

// serviceProblem turns service_required and unknown_service (from the exec
// session endpoint or the device's ERROR frame) into a usage error (exit 2)
// that lists the workload's services. It returns nil for any other code.
func (e *Env) serviceProblem(ctx context.Context, df *docFlags, deviceArg, service, code, msg string) error {
	if code != execproto.CodeServiceRequired && code != execproto.CodeUnknownService {
		return nil
	}
	return serviceListError(deviceArg, service, code, msg, e.deviceServices(ctx, df, deviceArg))
}

// serviceListError is the message shared by exec, shell and dev start.
func serviceListError(device, service, code, msg string, list []serviceInfo) error {
	var b strings.Builder
	if code == execproto.CodeUnknownService {
		fmt.Fprintf(&b, "%s has no service %q", device, service)
	} else {
		fmt.Fprintf(&b, "%s runs several services; choose one with --service <name>", device)
	}
	if len(list) == 0 {
		if msg != "" && msg != code {
			fmt.Fprintf(&b, " (%s)", msg)
		}
		return &exitErr{code: exitUsage, err: fmt.Errorf("%s", b.String())}
	}
	b.WriteString(":")
	w := 0
	for _, s := range list {
		w = max(w, len(s.Name))
	}
	for _, s := range list {
		fmt.Fprintf(&b, "\n  %-*s  %s", w, s.Name, strings.TrimSpace(orDash(s.State)+"  "+s.Image))
	}
	return &exitErr{code: exitUsage, err: fmt.Errorf("%s", b.String())}
}
