package media

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

// CodedError carries a stable, secret-free error code (Shipwright reports it
// to the backend; `shipwright assemble` maps it to a Progress code).
type CodedError struct {
	Code string
	Err  error
}

func (e *CodedError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *CodedError) Unwrap() error { return e.Err }

// Coded wraps err with code.
func Coded(code string, err error) error { return &CodedError{Code: code, Err: err} }

// CodeOf returns the code of the first CodedError in err's chain, or fallback.
func CodeOf(err error, fallback string) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return fallback
}

// TokenFileName is the provisioning token file on DATA and in ISO assets.
const TokenFileName = "admrl-token"

// InstallPolicyFileName is the install policy file on DATA and in ISO assets.
const InstallPolicyFileName = "install-policy.json"

// DeviceKeyRequestFileName on DATA asks the agent to burn a device key into a
// Raspberry Pi's blank OTP key rows at boot and encrypt main with it (its
// presence is the consent; admiral-init internal/system/crypto reads it).
// Frozen: media in the field carry this name.
const DeviceKeyRequestFileName = "rpi-otp-key.provision"

// AgentFileName is the one agent binary the media carries.
const AgentFileName = "admrl-0000-installer"

// CompactInstallPolicy returns the policy as one compact JSON object line
// (unknown fields and numeric precision preserved), nil for an absent or
// null policy, or an error for anything that is not a JSON object.
func CompactInstallPolicy(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var compact bytes.Buffer
	if len(raw) == 0 || raw[0] != '{' || json.Compact(&compact, raw) != nil {
		return nil, errors.New("invalid install policy")
	}
	return append(compact.Bytes(), '\n'), nil
}

// WriteInstallPolicy writes dir/install-policy.json (0644) unless the policy is absent.
func WriteInstallPolicy(dir string, raw json.RawMessage) error {
	data, err := CompactInstallPolicy(raw)
	if err != nil || data == nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, InstallPolicyFileName), data, 0644)
}

// EndpointConfig returns the config.json bytes naming the device API
// (…/v1/device-auth/v2) and the pair URL, or nil when both are empty
// (production media carry none: the agent uses its built-in endpoints).
func EndpointConfig(api, pair string) ([]byte, error) {
	if api == "" && pair == "" {
		return nil, nil
	}
	for _, raw := range []string{api, pair} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("device endpoints must both be absolute HTTPS URLs without credentials, query or fragment")
		}
	}
	u, _ := url.Parse(api)
	if u.Path != "/v1/device-auth/v2" {
		return nil, errors.New("device API URL must end in /v1/device-auth/v2")
	}
	return json.Marshal(map[string]any{"network": map[string]string{"url": api, "pairURL": pair}})
}
