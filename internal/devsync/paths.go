package devsync

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// DeviceKey is the file-system safe name of the device argument.
func DeviceKey(device string) string {
	return unsafeName.ReplaceAllString(strings.TrimSuffix(device, ".admrl"), "_")
}

// StateDir is where a device's session file, indexes and daemon log live.
func StateDir(device string) (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "admrl", "dev", DeviceKey(device)), nil
}

// SocketPath is the daemon's Unix socket (AF_UNIX also works on Windows):
// $XDG_RUNTIME_DIR/admrl/dev-<device>.sock, else a per-user directory in the
// temp dir. Names too long for sockaddr_un are replaced by a hash.
func SocketPath(device string) string {
	var dir string
	if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
		dir = filepath.Join(x, "admrl")
	} else {
		dir = filepath.Join(os.TempDir(), "admrl-"+strconv.Itoa(os.Getuid()))
	}
	p := filepath.Join(dir, "dev-"+DeviceKey(device)+".sock")
	if len(p) > 100 {
		h := sha256.Sum256([]byte(device))
		p = filepath.Join(dir, "dev-"+hex.EncodeToString(h[:6])+".sock")
	}
	return p
}

// ErrDaemonRunning means another daemon holds the device's lock.
var ErrDaemonRunning = errors.New("a developer-session daemon is already running or starting for this device")

func dirOf(p string) string { return filepath.Dir(p) }
