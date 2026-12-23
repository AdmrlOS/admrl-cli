package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// x-admrl (specs/compose-roundtrip.md section 2): everything compose cannot
// express, keyed by spec JSON keys and decoded with the spec's strict
// decoders. Version 1.

// ComposeXAdmrlVersion is the x-admrl schema version this backend writes and reads.
const ComposeXAdmrlVersion = 1

// composeXAdmrlConfiguration is the provenance block written by export.
type composeXAdmrlConfiguration struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Version int    `json:"version,omitempty"`
}

// composeXAdmrl is the top-level x-admrl block.
type composeXAdmrl struct {
	Version         int                         `json:"version"`
	Configuration   *composeXAdmrlConfiguration `json:"configuration,omitempty"`
	DesiredState    string                      `json:"desiredState,omitempty"`
	EdgeWire        *EdgeWireConfiguration      `json:"edgewire,omitempty"`
	SignaturePolicy *container.SignaturePolicy  `json:"signaturePolicy,omitempty"`
	Options         *SetOptions                 `json:"options,omitempty"`
}

// composeServiceXAdmrl is services.<s>.x-admrl.
type composeServiceXAdmrl struct {
	RegistryCredentialID string              `json:"registryCredentialId,omitempty"`
	Secrets              string              `json:"secrets,omitempty"`
	TTY                  bool                `json:"tty,omitempty"`
	EphemeralRoot        bool                `json:"ephemeralRoot,omitempty"`
	Systemd              bool                `json:"systemd,omitempty"`
	Wifi                 string              `json:"wifi,omitempty"`
	GPURuntime           string              `json:"gpuRuntime,omitempty"`
	UpdateHold           bool                `json:"updateHold,omitempty"`
	ProcessDefaults      string              `json:"processDefaults,omitempty"`
	OnUnhealthy          string              `json:"onUnhealthy,omitempty"`
	MountOptions         map[string][]string `json:"mountOptions,omitempty"`
	MountOrder           []string            `json:"mountOrder,omitempty"`
}

// composeVolumeXAdmrl is volumes.<n>.x-admrl.
type composeVolumeXAdmrl struct {
	Backup  *VolumeBackup `json:"backup,omitempty"`
	Options []string      `json:"options,omitempty"`
	Source  string        `json:"source,omitempty"`
}

// composeSecretsAll is x-admrl.secrets for secrets: ["*"].
const composeSecretsAll = "all"

// decodeX interpolates and strictly decodes an x-admrl block into dst,
// reporting errors at p. False on error.
func (c *composeConv) decodeX(p string, raw any, dst any) bool {
	if raw == nil {
		c.errorf(p, "must be a mapping")
		return false
	}
	if _, ok := raw.(map[string]any); !ok {
		c.errorf(p, "must be a mapping")
		return false
	}
	v, ok := c.interpolateTree(p, raw)
	if !ok {
		return false
	}
	b, err := json.Marshal(v)
	if err != nil {
		c.errorf(p, "cannot be read: %v", err)
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		c.errorf(xErrPath(p, err), "%s", xErrMessage(err))
		return false
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		c.errorf(p, "must be one mapping")
		return false
	}
	return true
}

func xErrPath(p string, err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return p + "." + te.Field
	}
	var fe *FieldError
	if errors.As(err, &fe) && fe.Field != "" {
		return p + "." + strings.TrimPrefix(fe.Field, "spec.")
	}
	msg := err.Error()
	if i := strings.Index(msg, "unknown field \""); i >= 0 {
		name := strings.TrimSuffix(msg[i+len("unknown field \""):], "\"")
		return p + "." + name
	}
	return p
}

func xErrMessage(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Sprintf("must be %s, got %s", te.Type, te.Value)
	}
	msg := strings.TrimPrefix(err.Error(), "json: ")
	if strings.HasPrefix(msg, "unknown field") {
		return "unknown x-admrl key (" + strings.TrimPrefix(msg, "unknown field ") + ")"
	}
	return msg
}

// topXAdmrl reads the top-level x-admrl block; nil on error.
func (c *composeConv) topXAdmrl(raw any) *composeXAdmrl {
	m, ok := raw.(map[string]any)
	if !ok {
		c.errorf("x-admrl", "must be a mapping")
		return nil
	}
	if _, ok := m["version"]; !ok {
		c.errorf("x-admrl.version", "is required (%d)", ComposeXAdmrlVersion)
		return nil
	}
	var x composeXAdmrl
	if !c.decodeX("x-admrl", raw, &x) {
		return nil
	}
	switch {
	case x.Version > ComposeXAdmrlVersion:
		c.errorf("x-admrl.version", "version %d was written by a newer Admiral (this one reads %d)", x.Version, ComposeXAdmrlVersion)
		return nil
	case x.Version < 1:
		c.errorf("x-admrl.version", "must be %d", ComposeXAdmrlVersion)
		return nil
	}
	if x.DesiredState != "" {
		x.DesiredState = strings.ToUpper(strings.TrimSpace(x.DesiredState))
		if x.DesiredState != DesiredStateRunning && x.DesiredState != DesiredStateStopped {
			c.errorf("x-admrl.desiredState", "must be %s or %s", DesiredStateRunning, DesiredStateStopped)
			return nil
		}
	}
	return &x
}
