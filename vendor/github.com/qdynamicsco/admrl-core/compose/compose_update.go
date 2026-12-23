package compose

import (
	"fmt"
	"slices"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// ApplyComposeCarryOver implements decision D8 for an update from a compose
// file without a top-level x-admrl (hand-written): the Admiral-only fields
// compose cannot carry are kept from base (the base version, baseVersion).
// With x-admrl the file is the whole truth and nothing is carried. It
// records each carried field in res.CarriedOver and adds an error when a
// carried EdgeWire service names a service the file removed (res.Spec is
// then nil). The spec is re-validated.
func ApplyComposeCarryOver(res *ComposeResult, base *ConfigurationSpec, baseVersion int) {
	if res == nil || res.Spec == nil || base == nil || res.HasXAdmrl() {
		return
	}
	spec := res.Spec
	from := fmt.Sprintf("version %d", baseVersion)
	carry := func(p string) { res.CarriedOver = append(res.CarriedOver, ComposeCarriedOver{Path: p, From: from}) }

	if base.EdgeWire != nil && len(base.EdgeWire.Services) > 0 {
		spec.EdgeWire = &EdgeWireConfiguration{Services: slices.Clone(base.EdgeWire.Services), LAN: cloneLAN(base.EdgeWire.LAN)}
		carry("x-admrl.edgewire")
		for i, e := range spec.EdgeWire.Services {
			if e.Service != "" {
				if _, ok := spec.Services[e.Service]; !ok {
					res.Errors = append(res.Errors, ComposeIssue{Path: fmt.Sprintf("x-admrl.edgewire.services[%d].service", i),
						Message: fmt.Sprintf("the EdgeWire service %q of %s targets service %q, which this file removes: add x-admrl to replace EdgeWire, or keep the service", e.Name, from, e.Service)})
				}
			}
		}
	}
	if base.SignaturePolicy != nil {
		sp := *base.SignaturePolicy
		spec.SignaturePolicy = &sp
		carry("x-admrl.signaturePolicy")
	}
	if !isZeroOptions(base.Options) {
		dbus := spec.Options.ExposeDBus
		spec.Options = canonicalOptions(base.Options)
		spec.Options.ExposeDBus = spec.Options.ExposeDBus || dbus
		carry("x-admrl.options")
	}
	if base.DesiredState == DesiredStateStopped {
		spec.DesiredState = DesiredStateStopped
		carry("x-admrl.desiredState")
	}
	for _, n := range sortedKeys(spec.Volumes) {
		bv, ok := base.Volumes[n]
		if !ok {
			continue
		}
		v := spec.Volumes[n]
		changed := false
		if bv.Backup != nil {
			b := *bv.Backup
			v.Backup, changed = &b, true
		}
		if len(bv.Options) > 0 {
			v.Options, changed = slices.Clone(bv.Options), true
		}
		if bv.Source != "" {
			v.Source, changed = bv.Source, true
		}
		if changed {
			spec.Volumes[n] = v
			carry("volumes." + n + ".x-admrl")
		}
	}
	for _, n := range spec.ServiceNames() {
		bs, ok := base.Services[n]
		if !ok {
			continue
		}
		svc := spec.Services[n]
		p := "services." + n + ".x-admrl."
		if bs.RegistryCredentialID != "" {
			svc.RegistryCredentialID = bs.RegistryCredentialID
			carry(p + "registryCredentialId")
		}
		if len(bs.Secrets) == 1 && bs.Secrets[0] == SecretsAll && len(svc.Secrets) == 0 {
			svc.Secrets = []string{SecretsAll}
			carry(p + "secrets")
		}
		if bs.TTY {
			svc.TTY = true
			carry(p + "tty")
		}
		if bs.EphemeralRoot {
			svc.EphemeralRoot = true
			carry(p + "ephemeralRoot")
		}
		if bs.Systemd {
			svc.Systemd = true
			carry(p + "systemd")
		}
		if bs.Wifi != "" && svc.Wifi == "" {
			svc.Wifi = bs.Wifi
			carry(p + "wifi")
		}
		if bs.UpdateHold && !svc.UpdateHold {
			svc.UpdateHold = true
			carry(p + "updateHold")
		}
		if bs.GPURuntime != "" && svc.GPURuntime == "" {
			svc.GPURuntime = bs.GPURuntime
			carry(p + "gpuRuntime")
		}
		if bs.EffectiveProcessDefaults() != svc.EffectiveProcessDefaults() {
			svc.ProcessDefaults = bs.EffectiveProcessDefaults()
			carry(p + "processDefaults")
		}
		if bs.Healthcheck != nil && bs.Healthcheck.OnUnhealthy == container.OnUnhealthyNone && svc.Healthcheck != nil {
			hc := *svc.Healthcheck
			hc.OnUnhealthy = container.OnUnhealthyNone
			svc.Healthcheck = &hc
			carry(p + "onUnhealthy")
		}
		spec.Services[n] = svc
	}
	if len(res.Errors) > 0 {
		res.Spec = nil
		return
	}
	if err := spec.Validate(); err != nil {
		res.Errors = append(res.Errors, ComposeIssue{Path: "", Message: "with the fields carried over from " + from + ": " + err.Error()})
		res.Spec = nil
		return
	}
	spec.NormalizeForResponse()
}

func isZeroOptions(o SetOptions) bool {
	c := canonicalOptions(o)
	return !c.HostResolv && !c.HostHosts && !c.IsolateDevices && !c.ExposeDBus && !c.DisableHostBluetooth &&
		c.GPURuntime == "" &&
		c.ImageCleaning == nil && !c.NewPrivileges && !c.Privileged && !c.ParentCgroupDevices && c.Cgroup == "" &&
		c.MaskedPaths == nil && c.ReadonlyPaths == nil && c.Capabilities == nil && c.Devices == nil
}
