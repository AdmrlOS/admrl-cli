package onboard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Image config of the captured system (contract 1.5).

// Capture label keys.
const (
	LabelHostname   = "co.admrl.onboard.hostname"
	LabelOSRelease  = "co.admrl.onboard.os-release"
	LabelKernel     = "co.admrl.onboard.kernel"
	LabelCapturedAt = "co.admrl.onboard.captured-at"
	LabelCaptureID  = "co.admrl.onboard.capture-id"
)

// systemdStopSignal is what systemd as PID 1 shuts down on.
const systemdStopSignal = "SIGRTMIN+3"

// captureMeta is what the config says about the captured system.
type captureMeta struct {
	Arch       string
	Created    time.Time
	Systemd    bool
	Env        []string
	Hostname   string
	OSRelease  string
	Kernel     string
	CaptureID  string
	HistoryMsg string
}

type imageConfigFile struct {
	Architecture string         `json:"architecture"`
	OS           string         `json:"os"`
	Created      time.Time      `json:"created"`
	Config       imageRunConfig `json:"config"`
	RootFS       imageRootFS    `json:"rootfs"`
	History      []imageHistory `json:"history,omitempty"`
}

type imageRunConfig struct {
	Entrypoint []string          `json:"Entrypoint"`
	Env        []string          `json:"Env,omitempty"`
	Labels     map[string]string `json:"Labels,omitempty"`
	StopSignal string            `json:"StopSignal,omitempty"`
}

type imageRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type imageHistory struct {
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"created_by"`
}

// captureEntrypoint is /sbin/init under systemd, else a shell that waits.
func captureEntrypoint(systemd bool) []string {
	if systemd {
		return []string{"/sbin/init"}
	}
	return []string{"/bin/sh", "-c", "exec sleep infinity"}
}

// imageConfig renders the config for one layer.
func (m captureMeta) imageConfig(diffID string) ([]byte, error) {
	c := imageConfigFile{
		Architecture: m.Arch, OS: "linux", Created: m.Created.UTC(),
		Config: imageRunConfig{Entrypoint: captureEntrypoint(m.Systemd), Env: m.Env, Labels: map[string]string{
			LabelHostname: m.Hostname, LabelOSRelease: m.OSRelease, LabelKernel: m.Kernel,
			LabelCapturedAt: m.Created.UTC().Format(time.RFC3339), LabelCaptureID: m.CaptureID,
		}},
		RootFS:  imageRootFS{Type: "layers", DiffIDs: []string{diffID}},
		History: []imageHistory{{Created: m.Created.UTC(), CreatedBy: m.HistoryMsg}},
	}
	if m.Systemd {
		c.Config.StopSignal = systemdStopSignal
	}
	for k, v := range c.Config.Labels {
		if v == "" {
			delete(c.Config.Labels, k)
		}
	}
	return json.Marshal(c)
}

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// parseEnvironment reads /etc/environment (pam_env: KEY=value lines, an
// optional "export ", values optionally quoted) and adds container=admrl.
// The result is sorted by key; later lines win.
func parseEnvironment(b []byte) []string {
	vals := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		l = strings.TrimPrefix(l, "export ")
		k, v, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(k)
		if !ok || !envKeyRe.MatchString(k) {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vals[k] = v
	}
	vals["container"] = "admrl"
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+vals[k])
	}
	return out
}

// parsePrettyName returns PRETTY_NAME of an os-release file.
func parsePrettyName(b []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "PRETTY_NAME="); ok {
			v = strings.TrimSpace(v)
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			return v
		}
	}
	return ""
}

// errLinkLoop is resolveInRoot's refusal of a symlink cycle.
var errLinkLoop = errors.New("too many levels of symbolic links")

// resolveInRoot resolves the system path p inside the tree at root as the
// captured system would see it (absolute symlinks restart at root, ".."
// never leaves it). It returns the resolved system path; the final
// component need not exist.
func resolveInRoot(root, p string) (string, error) {
	todo := strings.Split(strings.Trim(path.Clean("/"+p), "/"), "/")
	cur := "/"
	links := 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, c)
		fi, err := os.Lstat(filepath.Join(root, next))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && len(todo) == 0 {
				return next, nil
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 40 {
			return "", errLinkLoop
		}
		t, err := os.Readlink(filepath.Join(root, next))
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(t, "/") {
			cur = "/"
		}
		todo = append(strings.Split(strings.Trim(t, "/"), "/"), todo...)
	}
	return cur, nil
}

// readInRoot reads the system file p of the tree at root (symlinks
// resolved inside root), at most limit bytes.
func readInRoot(root, p string, limit int64) ([]byte, error) {
	rp, err := resolveInRoot(root, p)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(root, rp)) // #nosec G304 -- resolved inside the captured root
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New(p + " is not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// DetectSystemd reports whether /sbin/init of the tree at root resolves
// to systemd.
func DetectSystemd(root string) bool {
	rp, err := resolveInRoot(root, "/sbin/init")
	if err != nil || path.Base(rp) != "systemd" {
		return false
	}
	fi, err := os.Stat(filepath.Join(root, rp))
	if err != nil {
		return false
	}
	return fi.Mode().IsRegular()
}
