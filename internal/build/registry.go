package build

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// Registry credentials are resolved on the host, for exactly the
// registries the service set names, from the docker config (auths, then
// credHelpers / credsStore through docker-credential-<helper>) and, as a
// fallback, the podman/containers auth file. They go to the tools container
// on stdin and are never written to disk or printed.

// dockerHubKey is the docker config key and helper server URL of Docker Hub.
const dockerHubKey = "https://index.docker.io/v1/"

// RegistryOf returns the registry host of an image reference (docker.io
// for a reference without one).
func RegistryOf(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	i := strings.IndexByte(ref, '/')
	if i < 0 {
		return "docker.io"
	}
	first := ref[:i]
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return strings.ToLower(first)
	}
	return "docker.io"
}

// Registries returns the distinct registries of images, sorted.
func Registries(images []string) []string {
	set := map[string]bool{}
	for _, im := range images {
		set[RegistryOf(im)] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// isHub reports Docker Hub's aliases.
func isHub(host string) bool {
	switch host {
	case "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return true
	}
	return false
}

// configKeys are the keys a docker config may use for host.
func configKeys(host string) []string {
	if isHub(host) {
		return []string{dockerHubKey, "index.docker.io", "docker.io", "https://index.docker.io/v1", "registry-1.docker.io", "https://registry-1.docker.io"}
	}
	return []string{host, "https://" + host, "http://" + host, "https://" + host + "/v1/", "https://" + host + "/v2/"}
}

// dockerConfig is the part of ~/.docker/config.json (and containers
// auth.json) that holds credentials.
type dockerConfig struct {
	Auths       map[string]dockerAuth `json:"auths"`
	CredsStore  string                `json:"credsStore"`
	CredHelpers map[string]string     `json:"credHelpers"`
}

type dockerAuth struct {
	Auth          string `json:"auth"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	IdentityToken string `json:"identitytoken"`
	RegistryToken string `json:"registrytoken"`
}

func (a dockerAuth) entry() standalone.AuthEntry {
	e := standalone.AuthEntry{Username: a.Username, Password: a.Password, IdentityToken: a.IdentityToken, RegistryToken: a.RegistryToken}
	if a.Auth != "" {
		if b, err := base64.StdEncoding.DecodeString(a.Auth); err == nil {
			if u, p, ok := strings.Cut(string(b), ":"); ok {
				e.Username, e.Password = u, p
			}
		}
	}
	return e
}

func emptyEntry(e standalone.AuthEntry) bool {
	return e.Username == "" && e.Password == "" && e.IdentityToken == "" && e.RegistryToken == ""
}

// HelperFunc runs docker-credential-<helper> get with server on stdin and
// returns its stdout.
type HelperFunc func(ctx context.Context, helper, server string) ([]byte, error)

var helperName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ExecHelper runs the credential helper binary from PATH.
func ExecHelper(ctx context.Context, helper, server string) ([]byte, error) {
	if !helperName.MatchString(helper) {
		return nil, fmt.Errorf("credential helper name %q is not valid", helper)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// #nosec G204 -- the helper name is validated above; docker runs the same binary
	cmd := exec.CommandContext(ctx, "docker-credential-"+helper, "get")
	cmd.Stdin = strings.NewReader(server)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		// The helper's output is not echoed: it can hold anything.
		if strings.Contains(strings.ToLower(out.String()), "not found") {
			return nil, errHelperNotFound
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("docker-credential-%s failed (exit %d)", helper, ee.ExitCode())
		}
		return nil, fmt.Errorf("docker-credential-%s: %w", helper, err)
	}
	return out.Bytes(), nil
}

var errHelperNotFound = errors.New("no credentials stored")

// AuthSources are the files credentials are read from.
type AuthSources struct {
	// DockerConfig is the docker config.json path ("" = none).
	DockerConfig string
	// ContainersAuth are containers auth.json paths, in order.
	ContainersAuth []string
	Helper         HelperFunc
}

// DefaultAuthSources follows docker ($DOCKER_CONFIG, ~/.docker) and podman
// ($REGISTRY_AUTH_FILE, $XDG_RUNTIME_DIR/containers, ~/.config/containers).
func DefaultAuthSources() AuthSources {
	s := AuthSources{Helper: ExecHelper}
	home, _ := os.UserHomeDir()
	if d := os.Getenv("DOCKER_CONFIG"); d != "" {
		s.DockerConfig = filepath.Join(d, "config.json")
	} else if home != "" {
		s.DockerConfig = filepath.Join(home, ".docker", "config.json")
	}
	if f := os.Getenv("REGISTRY_AUTH_FILE"); f != "" {
		s.ContainersAuth = append(s.ContainersAuth, f)
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		s.ContainersAuth = append(s.ContainersAuth, filepath.Join(d, "containers", "auth.json"))
	}
	if home != "" {
		s.ContainersAuth = append(s.ContainersAuth, filepath.Join(home, ".config", "containers", "auth.json"))
	}
	return s
}

func readConfig(path string) (*dockerConfig, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c dockerConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	return &c, nil
}

// ResolveAuth returns credentials for exactly registries. Registries
// without credentials are left out (anonymous pull). notes say, without
// any secret, where a lookup failed.
func ResolveAuth(ctx context.Context, registries []string, src AuthSources) (standalone.RegistryAuth, []string) {
	out := standalone.RegistryAuth{Auths: map[string]standalone.AuthEntry{}}
	var notes []string
	dc, err := readConfig(src.DockerConfig)
	if err != nil {
		notes = append(notes, "docker config: "+err.Error())
	}
	var extra []*dockerConfig
	for _, p := range src.ContainersAuth {
		c, err := readConfig(p)
		if err != nil {
			notes = append(notes, "containers auth: "+err.Error())
			continue
		}
		if c != nil {
			extra = append(extra, c)
		}
	}
	for _, host := range registries {
		e, note := lookup(ctx, host, dc, src.Helper)
		if note != "" {
			notes = append(notes, note)
		}
		for i := 0; emptyEntry(e) && i < len(extra); i++ {
			e, _ = lookup(ctx, host, extra[i], nil)
		}
		if !emptyEntry(e) {
			out.Auths[host] = e
		}
	}
	return out, notes
}

func lookup(ctx context.Context, host string, c *dockerConfig, helper HelperFunc) (standalone.AuthEntry, string) {
	if c == nil {
		return standalone.AuthEntry{}, ""
	}
	keys := configKeys(host)
	h := c.CredsStore
	for _, k := range keys {
		if v, ok := c.CredHelpers[k]; ok {
			h = v
			break
		}
	}
	var note string
	if h != "" && helper != nil {
		server := host
		if isHub(host) {
			server = dockerHubKey
		}
		out, err := helper(ctx, h, server)
		switch {
		case err == nil:
			var r struct{ Username, Secret string }
			if json.Unmarshal(out, &r) == nil && r.Secret != "" {
				if r.Username == "<token>" {
					return standalone.AuthEntry{IdentityToken: r.Secret}, ""
				}
				return standalone.AuthEntry{Username: r.Username, Password: r.Secret}, ""
			}
		case errors.Is(err, errHelperNotFound):
		default:
			note = fmt.Sprintf("%s: credential helper: %v", host, err)
		}
	}
	for _, k := range keys {
		if a, ok := c.Auths[k]; ok {
			if e := a.entry(); !emptyEntry(e) {
				return e, note
			}
		}
	}
	return standalone.AuthEntry{}, note
}
