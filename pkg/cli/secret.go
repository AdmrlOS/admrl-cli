package cli

// admrl secret: sealed secret files (specs/customer-held-control.md C-D29).
// A file is sealed on this machine: a fresh content key per file version
// encrypts it (admrl-core orgcontrol.SealContent) and is wrapped to each
// device's seal key. Recipients come only from this machine's trust
// baselines (the seal_key of the trust content a signer here approved for
// the device), never from an API list: the API's key fingerprint is only
// compared with the pinned key, and a difference is reported, never
// followed. The content key stays in the keys directory so 'secret sync'
// can wrap it for devices that join or re-key later, without the file.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/spf13/cobra"
)

const (
	// sealKeyFileSize: the content key followed by the SealedHash of the
	// file version it seals.
	sealKeyFileSize = core.ContentKeySize + sha256.Size
	// maxWrapsPerRequest is the API's bound on the wraps of one upload or
	// one wraps batch.
	maxWrapsPerRequest = 1000
	// maxSecretPages stops a runaway paged answer (pages of 200 devices).
	maxSecretPages = 10000
)

type secretFlags struct {
	df                          docFlags
	name, configuration, device string
	path, mode                  string
	uid, gid                    int
	json                        bool
	registryOnly                bool // ls: only the registry credentials, by host
}

func (f *secretFlags) bindScope(c *cobra.Command) {
	f.df.bind(c.Flags(), flagsDoc)
	c.Flags().StringVar(&f.configuration, "configuration", "", "configuration `name or id` (the file reaches every device of the fleets that run it)")
	c.Flags().StringVar(&f.device, "device", "", "device `name or id` (a file for this device only)")
}

func (e *Env) secretGroup() *cobra.Command {
	var keys string

	var pf secretFlags
	put := &cobra.Command{
		Use:   "put FILE --path PATH (--configuration C | --device D) [--name NAME] [--mode MODE] [--uid N] [--gid N] [--json]",
		Short: "seal a secret file on this machine and upload it",
		Long: lines("Encrypts FILE on this machine with a new content key and wraps that key to every device in",
			"scope whose seal key this machine pinned: the seal_key of the trust content approved here",
			"('admrl approve sign' on its trust item). Admiral stores the sealed file but cannot read it.",
			"Devices it could not seal for are named with the reason (no pinned key, agent not capable,",
			"fleet not following the key set --name, key changed); 'admrl secret sync' wraps for them later.",
			"The content key is kept in the keys directory (0600) for that. Replacing the file at a path",
			"keeps its file id. Under an enforcing key set the configuration push that delivers it waits",
			"for approval as any configuration change does."),
		Example: lines("  admrl secret put app.env --path /admrl/secrets/app.env --configuration web",
			"  admrl secret put tls.key --path /admrl/secrets/tls.key --device edge-1 --mode 0400 --uid 1000 --name pilot"),
		Args: posArgs(1, 1, "file"),
		RunE: func(cmd *cobra.Command, a []string) error { return e.secretPut(cmd.Context(), keys, &pf, a[0]) },
	}
	pf.bindScope(put)
	nameFlag(put, &pf.name)
	put.Flags().StringVar(&pf.path, "path", "", "absolute `PATH` of the file on the device (required)")
	put.Flags().StringVar(&pf.mode, "mode", "0600", "file `MODE`, octal (owner must read; no group or world write)")
	put.Flags().IntVar(&pf.uid, "uid", 0, "owner user `ID`")
	put.Flags().IntVar(&pf.gid, "gid", 0, "owner group `ID`")
	put.Flags().BoolVar(&pf.json, "json", false, "print JSON")

	var sf secretFlags
	sync := &cobra.Command{
		Use:   "sync [--name NAME] [--json]",
		Short: "wrap sealed files for devices that still need them",
		Long: lines("Reads the sealed files the devices of the key set --name still need wrapped, and wraps each",
			"with the content key this machine kept at 'secret put' for a device whose pinned seal key has",
			"the fingerprint the API lists. Anything else is skipped and said: no content key here (run",
			"'secret put' with the file again), a content key for another version, no pinned key, or a",
			"key that differs from the pinned one. A device missing any wrap gets no secret files at all."),
		Example: lines("  admrl secret sync", "  admrl secret sync --name pilot --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.secretSync(cmd.Context(), keys, &sf) },
	}
	sf.df.bind(sync.Flags(), flagsDoc)
	nameFlag(sync, &sf.name)
	sync.Flags().BoolVar(&sf.json, "json", false, "print JSON")

	var lf secretFlags
	ls := &cobra.Command{
		Use:   "ls (--configuration C | --device D) [--json]",
		Short: "list secret files: sealed or clear, hash, device state",
		Long: lines("Lists the secret files of a configuration or a device (with the configuration files it",
			"inherits): sealed or clear, the start of the hash (the sealed hash of a sealed file), and for",
			"a device the state of each file there, awaiting_seal while it has no wrap of a sealed file."),
		Example: lines("  admrl secret ls --configuration web", "  admrl secret ls --device edge-1 --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.secretList(cmd.Context(), &lf) },
	}
	lf.bindScope(ls)
	ls.Flags().BoolVar(&lf.json, "json", false, "print JSON")

	var rf secretFlags
	rm := &cobra.Command{
		Use:   "rm PATH|ID (--configuration C | --device D) [--name NAME]",
		Short: "remove a secret file",
		Long: lines("Removes the secret file at PATH (or with file id ID) from the configuration or device, and",
			"the content key this machine kept for it under the key set --name. Devices remove the file",
			"with their next configuration push."),
		Example: lines("  admrl secret rm /admrl/secrets/app.env --configuration web", "  admrl secret rm /admrl/secrets/tls.key --device edge-1"),
		Args:    posArgs(1, 1, "path"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.secretRemove(cmd.Context(), keys, &rf, a[0]) },
	}
	rf.bindScope(rm)
	nameFlag(rm, &rf.name)

	g := group("secret", "seal secret files on this machine for your devices", lines(
		"Secret files sealed on this machine: Admiral stores and delivers them but cannot read them. Each",
		"device opens them with its own seal key, which you pin by approving its trust content. Keys live",
		"in ~/.admrl-control (--keys or ADMRL_CONTROL_KEYS), as for 'admrl control'."),
		lines("  admrl secret put app.env --path /admrl/secrets/app.env --configuration web",
			"  admrl secret ls --configuration web",
			"  admrl secret sync"), put, sync, ls, rm)
	g.PersistentFlags().StringVar(&keys, "keys", "", "keys `DIR` (default $ADMRL_CONTROL_KEYS, then ~/.admrl-control)")
	return g
}

// ---- scope and the API's views ----

type secretScope struct{ plural, arg, id string }

func secretScopeOf(f *secretFlags) (*secretScope, error) {
	switch {
	case (f.configuration == "") == (f.device == ""):
		return nil, usageErr("name the scope: --configuration NAME or --device NAME (one of them)")
	case f.configuration != "":
		return &secretScope{plural: "configurations", arg: f.configuration}, nil
	}
	return &secretScope{plural: "devices", arg: f.device}, nil
}

func (s *secretScope) resolve(ctx context.Context, c *api.Client) (err error) {
	s.id, err = resolve(ctx, c, s.plural, s.arg)
	return err
}

func (s *secretScope) files() string {
	return "/v1/" + s.plural + "/" + url.PathEscape(s.id) + "/secret-files"
}

func (s *secretScope) what() string { return singular(s.plural) + " " + s.arg }

// secretFileView is one file of the API's list (metadata only).
type secretFileView struct {
	ID         string `json:"id"`
	Scope      string `json:"scope"`
	Path       string `json:"path"`
	Mode       string `json:"mode"`
	UID        int    `json:"uid"`
	GID        int    `json:"gid"`
	Size       int    `json:"size"`
	SHA256     string `json:"sha256"`
	Sealed     bool   `json:"sealed"`
	SealedHash string `json:"sealed_hash,omitempty"`
	Apply      *struct {
		State     string     `json:"state"`
		Error     string     `json:"error,omitempty"`
		AppliedAt *time.Time `json:"applied_at,omitempty"`
	} `json:"apply,omitempty"`
}

type secretListView struct {
	Enabled   bool             `json:"enabled"`
	Files     []secretFileView `json:"files"`
	Inherited []secretFileView `json:"inherited,omitempty"`
}

func (e *Env) secretFiles(ctx context.Context, c *api.Client, s *secretScope) (*secretListView, error) {
	var l secretListView
	if err := ctlDo(ctx, c, http.MethodGet, s.files(), nil, nil, &l); err != nil {
		return nil, secretAPIError(err, "list the secret files of "+s.what())
	}
	return &l, nil
}

// sealDevice is one device of the key set's read-back, with its seal
// columns.
type sealDevice struct {
	DeviceID        string `json:"device_id"`
	Name            string `json:"name"`
	FleetID         string `json:"fleet_id"`
	AgentTooOld     bool   `json:"agent_too_old"`
	Microcontroller bool   `json:"microcontroller"`
	TrustPending    string `json:"trust_pending,omitempty"`
	SealKeyFP       string `json:"seal_key_fp,omitempty"`
	SealCapable     bool   `json:"seal_capable"`
	// SealRegistryCapable: the agent takes sealed registry credentials
	// (orgcontrol.registry); absent from an older API, so false.
	SealRegistryCapable bool `json:"seal_registry_capable"`
}

func (d *sealDevice) label() string { return orDefault(d.Name, d.DeviceID) }

// setDevices lists the fleets that follow ctl and all their devices.
func setDevices(ctx context.Context, c *api.Client, ctl string) ([]string, []sealDevice, error) {
	var fleets []string
	var devs []sealDevice
	for page := 1; ; page++ {
		var dv struct {
			Fleets     []string     `json:"fleets"`
			Devices    []sealDevice `json:"devices"`
			Pagination struct {
				TotalPages int `json:"totalPages"`
			} `json:"pagination"`
		}
		q := url.Values{"page": {strconv.Itoa(page)}, "limit": {"200"}}
		err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/devices", q, nil, &dv)
		if api.IsStatus(err, http.StatusNotFound) {
			return nil, nil, noKeySet(ctl)
		}
		if err != nil {
			return nil, nil, secretAPIError(err, "list the devices of the fleets that follow "+ctl)
		}
		fleets = dv.Fleets
		devs = append(devs, dv.Devices...)
		if page >= dv.Pagination.TotalPages || len(dv.Devices) == 0 || page >= maxSecretPages {
			return fleets, devs, nil
		}
	}
}

// sealSkip is a device (or a fleet of them) a file was not wrapped for.
type sealSkip struct {
	Device   string `json:"device"`
	DeviceID string `json:"device_id,omitempty"`
	FileID   string `json:"file_id,omitempty"`
	Path     string `json:"path,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// sealScope splits the devices of the key set into those the scope
// reaches, and says which of the scope's devices or fleets are outside it.
func sealScope(ctx context.Context, c *api.Client, s *secretScope, ctl string, fleets []string, devs []sealDevice) ([]sealDevice, []sealSkip, error) {
	_, name := splitControl(ctl)
	notFollowing := "fleet not following the key set " + name + ": its devices get no sealed file from this key set"
	if s.plural == "devices" {
		for _, d := range devs {
			if strings.EqualFold(d.DeviceID, s.id) {
				return []sealDevice{d}, nil, nil
			}
		}
		return nil, []sealSkip{{Device: s.arg, DeviceID: s.id, Reason: notFollowing}}, nil
	}
	var doc struct {
		Status struct {
			FleetUsage []struct {
				ID      string `json:"id"`
				Name    string `json:"name"`
				Devices int    `json:"devices"`
			} `json:"fleetUsage"`
		} `json:"status"`
	}
	if err := ctlDo(ctx, c, http.MethodGet, docPath(s.plural, s.id), nil, nil, &doc); err != nil {
		return nil, nil, secretAPIError(err, "read which fleets run "+s.what())
	}
	var in []sealDevice
	var skip []sealSkip
	for _, fu := range doc.Status.FleetUsage {
		if !slices.ContainsFunc(fleets, func(f string) bool { return strings.EqualFold(f, fu.ID) }) {
			if fu.Devices > 0 {
				skip = append(skip, sealSkip{Device: fmt.Sprintf("fleet %s (%d devices)", orDefault(fu.Name, fu.ID), fu.Devices), Reason: notFollowing})
			}
			continue
		}
		for _, d := range devs {
			if strings.EqualFold(d.FleetID, fu.ID) {
				in = append(in, d)
			}
		}
	}
	return in, skip, nil
}

// ---- pinned seal keys ----

// pinnedSealKey is the seal_key of the trust content this machine last
// approved for dev: nil when there is no baseline or it holds no seal key.
func pinnedSealKey(keys, ctl, dev string) ([]byte, error) {
	view, err := trustBaseline(keys, ctl, dev)
	if err != nil || view == nil {
		return nil, err
	}
	var top map[any]any
	if err := cbor.Unmarshal(view, &top); err != nil {
		return nil, fmt.Errorf("the trust baseline of %s cannot be read: %v", dev, err)
	}
	v, ok := top[core.SealKeyField]
	if !ok {
		return nil, nil
	}
	pub, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("the trust baseline of %s holds a %s that is not a key", dev, core.SealKeyField)
	}
	if _, err := core.SealFingerprint(pub); err != nil {
		return nil, fmt.Errorf("the trust baseline of %s holds a %s that is not a seal key: %v", dev, core.SealKeyField, err)
	}
	return pub, nil
}

func sealFP(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// sealRecipient returns the pinned seal key d gets a wrap for, or why it
// gets none. The key is always the pinned one; the API's fingerprint only
// has to equal it. registry: the file is a registry credential.
func (e *Env) sealRecipient(keys, ctl string, d sealDevice, registry bool) ([]byte, string) {
	_, name := splitControl(ctl)
	switch {
	case d.Microcontroller:
		return nil, "agent not capable: a microcontroller cannot open sealed files"
	case d.AgentTooOld || !d.SealCapable || d.SealKeyFP == "":
		return nil, "agent not capable: its agent does not take sealed secret files yet (update it; it reports its seal key at the next renew)"
	case registry && !d.SealRegistryCapable:
		return nil, "agent not capable: agent does not take sealed registry credentials yet (update it; 'secret sync' wraps for it then)"
	}
	pub, err := pinnedSealKey(keys, ctl, d.DeviceID)
	if err != nil {
		return nil, "no pinned key: " + err.Error()
	}
	if pub == nil {
		r := "no pinned key: this machine has approved no trust content with this device's seal key"
		if d.TrustPending != "" {
			r += fmt.Sprintf(" (approve its trust item: %s approve sign %s --name %s)", e.name(), d.TrustPending, name)
		}
		return nil, r
	}
	if fp := sealFP(pub); fp != d.SealKeyFP {
		return nil, fmt.Sprintf("key changed: the API names seal key %.16s, the key pinned here is %.16s; approve the device's new trust content, then run '%s secret sync --name %s'",
			d.SealKeyFP, fp, e.name(), name)
	}
	return pub, ""
}

// ---- content keys ----

// sealKeyPath is <keys>/journal/<org>/<name>.seal/<file id>.key. id must
// be checked with fileIDOK first: it names a file.
func sealKeyPath(keys, ctl, id string) string {
	return filepath.Join(strings.TrimSuffix(journalPath(keys, ctl), ".jsonl")+".seal", id+".key")
}

func fileIDOK(id string) bool { return uuidRe.MatchString(id) && id == strings.ToLower(id) }

var errNoContentKey = errors.New("no content key")

// readSealKey reads a kept content key and the SealedHash it seals. The
// caller clears the key.
func readSealKey(keys, ctl, id string) ([]byte, [32]byte, error) {
	var h [32]byte
	p := sealKeyPath(keys, ctl, id)
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, h, errNoContentKey
	}
	if err != nil {
		return nil, h, err
	}
	if !fi.Mode().IsRegular() {
		return nil, h, fmt.Errorf("refusing %s: not a regular file", p)
	}
	if err := privateMode(p, fi, "600"); err != nil {
		return nil, h, err
	}
	b, err := readCapped(p, sealKeyFileSize)
	if err == nil && len(b) != sealKeyFileSize {
		err = fmt.Errorf("%s is damaged (%d bytes)", p, len(b))
	}
	if err != nil {
		clear(b)
		return nil, h, err
	}
	copy(h[:], b[core.ContentKeySize:])
	return b[:core.ContentKeySize], h, nil
}

// newFileID is a random lowercase UUID (version 4).
func newFileID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// parseSecretMode reads an octal mode as the API does (at most four
// digits, owner read, no group or world write, no special bits): the mode
// is bound into the sealed file, so both sides must read the same number.
func parseSecretMode(s string) (uint32, error) {
	m, err := strconv.ParseUint(s, 8, 32)
	switch {
	case s == "" || len(s) > 4 || err != nil:
		return 0, usageErr("--mode %q: use up to four octal digits, such as 0600", s)
	case m&^0o777 != 0:
		return 0, usageErr("--mode %s: setuid, setgid and sticky bits are not allowed", s)
	case m&0o400 == 0:
		return 0, usageErr("--mode %s: the owner must be able to read the file", s)
	case m&0o022 != 0:
		return 0, usageErr("--mode %s: the file must not be group or world writable", s)
	}
	return uint32(m), nil // #nosec G115 -- at most 0o777, checked above
}

// ---- wire shapes (secret_file_controller.go, org_control_seal_controller.go) ----

type sealWrapJSON struct {
	FileID     string `json:"file_id,omitempty"`
	DeviceID   string `json:"device_id"`
	KeyFP      string `json:"key_fp"`
	Hash       string `json:"hash,omitempty"`
	WrapBase64 string `json:"wrap_base64"`
}

type sealedUploadJSON struct {
	ID     string         `json:"id"`
	Path   string         `json:"path"`
	Mode   string         `json:"mode"`
	UID    int            `json:"uid"`
	GID    int            `json:"gid"`
	Sealed sealedBodyJSON `json:"sealed"`
}

type sealedBodyJSON struct {
	CTBase64 string         `json:"ct_base64"`
	Hash     string         `json:"hash"`
	Wraps    []sealWrapJSON `json:"wraps"`
}

type sealMissingJSON struct {
	FileID   string `json:"file_id"`
	Scope    string `json:"scope"`
	ScopeID  string `json:"scope_id"`
	Path     string `json:"path"`
	Hash     string `json:"hash"`
	DeviceID string `json:"device_id"`
	KeyFP    string `json:"key_fp"`
}

// putWraps uploads wraps in batches of at most maxWrapsPerRequest and
// returns how many the API stored.
func putWraps(ctx context.Context, c *api.Client, ctl string, wraps []sealWrapJSON) (int, error) {
	stored := 0
	for len(wraps) > 0 {
		n := min(len(wraps), maxWrapsPerRequest)
		var out struct {
			Stored int `json:"stored"`
		}
		err := ctlDo(ctx, c, http.MethodPut, setPath(ctl)+"/seal/wraps", nil, map[string]any{"wraps": wraps[:n]}, &out)
		if err != nil {
			return stored, secretAPIError(err, fmt.Sprintf("upload wraps (%d stored before this batch)", stored))
		}
		stored += out.Stored
		wraps = wraps[n:]
	}
	return stored, nil
}

// ---- put ----

type sealedDevice struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name,omitempty"`
}

type secretPutOut struct {
	FileID     string         `json:"file_id"`
	Path       string         `json:"path"`
	Scope      string         `json:"scope"`
	ScopeID    string         `json:"scope_id"`
	SealedHash string         `json:"sealed_hash"`
	Size       int            `json:"size"`
	Wrapped    []sealedDevice `json:"wrapped"`
	Skipped    []sealSkip     `json:"skipped"`
	ContentKey string         `json:"content_key"`
	Registry   string         `json:"registry,omitempty"` // the registry host of a registry credential
}

func (e *Env) secretPut(ctx context.Context, keysFlag string, f *secretFlags, file string) error {
	s, err := secretScopeOf(f)
	if err != nil {
		return err
	}
	if f.path == "" || f.path[0] != '/' {
		return usageErr("--path: the absolute path of the file on the device, such as /admrl/secrets/app.env (required)")
	}
	mode, err := parseSecretMode(f.mode)
	if err != nil {
		return err
	}
	if f.uid < 0 || f.gid < 0 || f.uid > 0x7fffffff || f.gid > 0x7fffffff {
		return usageErr("--uid and --gid must be between 0 and 2147483647")
	}
	if isRegistryPath(f.path) {
		if err := e.registryPathRules(f.path, mode, f.uid, f.gid); err != nil {
			return err
		}
	}
	return e.sealPut(ctx, keysFlag, f, s, mode, file, func() ([]byte, error) { return readSecretFile(file) })
}

// sealPut seals what read returns at f.path for every device of scope s
// this machine can seal for, and uploads it. what names the content in
// errors. read runs after the API lookups; the caller checked the flags.
func (e *Env) sealPut(ctx context.Context, keysFlag string, f *secretFlags, s *secretScope, mode uint32, what string, read func() ([]byte, error)) error {
	registry, _ := registryPathHost(f.path)
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	if err := s.resolve(ctx, c); err != nil {
		return err
	}
	list, err := e.secretFiles(ctx, c, s)
	if err != nil {
		return err
	}
	id := ""
	for _, x := range list.Files {
		if x.Path == f.path && fileIDOK(x.ID) {
			id = x.ID
		}
	}
	if id == "" {
		if id, err = newFileID(); err != nil {
			return err
		}
	}
	fleets, devs, err := setDevices(ctx, c, ctl)
	if err != nil {
		return err
	}
	inScope, skipped, err := sealScope(ctx, c, s, ctl, fleets, devs)
	if err != nil {
		return err
	}

	plain, err := read()
	if err != nil {
		return err
	}
	if registry != "" && len(plain) > maxRegistryBytes {
		clear(plain)
		return fmt.Errorf("%s is larger than %d bytes, the registry credential limit", what, maxRegistryBytes)
	}
	org := strings.ToLower(c.OrgID)
	sealed, ckey, err := core.SealContent(nil, org, core.SealedFile{ID: id, Path: f.path, Mode: mode, UID: uint32(f.uid), GID: uint32(f.gid)}, plain) // #nosec G115 -- uid and gid checked to [0, 2^31-1] above
	size := len(plain)
	clear(plain)
	if err != nil {
		return fmt.Errorf("seal %s: %w", what, err)
	}
	defer clear(ckey)
	hash, err := core.SealedHash(&sealed)
	if err != nil {
		return fmt.Errorf("seal %s: %w", what, err)
	}
	hashHex := hex.EncodeToString(hash[:])

	out := secretPutOut{FileID: id, Path: f.path, Scope: singular(s.plural), ScopeID: s.id, SealedHash: hashHex, Size: size,
		Wrapped: []sealedDevice{}, Skipped: append([]sealSkip{}, skipped...), Registry: registry}
	var wraps []sealWrapJSON
	for _, d := range inScope {
		pub, why := e.sealRecipient(keys, ctl, d, registry != "")
		if pub == nil {
			out.Skipped = append(out.Skipped, sealSkip{Device: d.label(), DeviceID: d.DeviceID, Reason: why})
			continue
		}
		w, err := core.Wrap(pub, org, strings.ToLower(d.DeviceID), id, hash, ckey)
		if err != nil {
			out.Skipped = append(out.Skipped, sealSkip{Device: d.label(), DeviceID: d.DeviceID, Reason: "wrap failed: " + err.Error()})
			continue
		}
		wraps = append(wraps, sealWrapJSON{DeviceID: strings.ToLower(d.DeviceID), KeyFP: sealFP(pub), WrapBase64: base64.StdEncoding.EncodeToString(w)})
		out.Wrapped = append(out.Wrapped, sealedDevice{DeviceID: d.DeviceID, Name: d.Name})
	}

	// The content key is written beside its final name before the upload
	// and renamed over it after: a failed upload keeps the key of the
	// version the API still holds.
	kp := sealKeyPath(keys, ctl, id)
	if err := os.MkdirAll(filepath.Dir(kp), 0o700); err != nil {
		return err
	}
	pending := kp + ".pending"
	buf := append(append(make([]byte, 0, sealKeyFileSize), ckey...), hash[:]...)
	err = replaceFile(pending, buf, 0o600)
	clear(buf)
	if err != nil {
		return fmt.Errorf("keep the content key: %w", err)
	}
	first := wraps[:min(len(wraps), maxWrapsPerRequest)]
	body := sealedUploadJSON{ID: id, Path: f.path, Mode: fmt.Sprintf("%04o", mode), UID: f.uid, GID: f.gid,
		Sealed: sealedBodyJSON{CTBase64: base64.StdEncoding.EncodeToString(sealed.CT), Hash: hashHex, Wraps: append([]sealWrapJSON{}, first...)}}
	if err := ctlDo(ctx, c, http.MethodPost, s.files(), nil, &body, nil); err != nil {
		_ = os.Remove(pending)
		return secretAPIError(err, "upload "+f.path+" to "+s.what())
	}
	if err := os.Rename(pending, kp); err != nil {
		return fmt.Errorf("%s is uploaded, but its content key was not kept (%v): 'secret sync' cannot wrap it for new devices until you run 'secret put' again", f.path, err)
	}
	out.ContentKey = kp
	if rest := wraps[len(first):]; len(rest) > 0 {
		for i := range rest {
			rest[i].FileID, rest[i].Hash = id, hashHex
		}
		if _, err := putWraps(ctx, c, ctl, rest); err != nil {
			return fmt.Errorf("%s is uploaded with %d wraps; %w. Run '%s secret sync --name %s' for the rest", f.path, len(first), err, e.name(), splitName(ctl))
		}
	}
	if f.json {
		return writeJSON(e.stdout, out)
	}
	w := e.stdout
	label := inert(f.path)
	if registry != "" {
		label = "the registry credential for " + registry
	}
	fmt.Fprintf(w, "Sealed %s (%d bytes) for %s: file %s, sealed hash %.16s.\n", label, size, inert(s.what()), id, hashHex)
	e.printSealResult(out.Wrapped, out.Skipped)
	fmt.Fprintf(w, "The content key is kept in %s for '%s secret sync'.\n", kp, e.name())
	fmt.Fprintf(w, "Devices take it with their next configuration push; under an enforcing key set that push waits for approval ('%s approve list --name %s').\n",
		e.name(), splitName(ctl))
	return nil
}

func splitName(ctl string) string {
	_, n := splitControl(ctl)
	return n
}

// readSecretFile reads the plaintext (at most the sealed content bound).
func readSecretFile(file string) ([]byte, error) {
	b, err := readCapped(file, core.MaxSealedContent)
	if len(b) > core.MaxSealedContent {
		clear(b)
		return nil, fmt.Errorf("%s is larger than %d bytes, the secret file limit", file, core.MaxSealedContent)
	}
	if err != nil {
		clear(b)
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", file)
	}
	return b, nil
}

func (e *Env) printSealResult(wrapped []sealedDevice, skipped []sealSkip) {
	w := e.stdout
	if len(wrapped) == 0 {
		fmt.Fprintln(w, "Wrapped for no device.")
	} else {
		var names []string
		for _, d := range wrapped {
			names = append(names, inert(orDefault(d.Name, d.DeviceID)))
		}
		fmt.Fprintf(w, "Wrapped for %d device(s): %s.\n", len(wrapped), strings.Join(names, ", "))
	}
	if len(skipped) == 0 {
		return
	}
	fmt.Fprintf(w, "Not wrapped for %d:\n", len(skipped))
	for _, s := range skipped {
		what := inert(s.Device)
		if s.Path != "" {
			what += " " + inert(s.Path)
		}
		fmt.Fprintf(w, "  %s: %s\n", what, inert(s.Reason))
	}
}

// ---- sync ----

type secretSyncOut struct {
	Wrapped []sealSkip `json:"wrapped"` // Reason empty
	Stored  int        `json:"stored"`
	Skipped []sealSkip `json:"skipped"`
}

type contentKey struct {
	key  []byte
	hash [32]byte
	err  error
}

func (e *Env) secretSync(ctx context.Context, keysFlag string, f *secretFlags) error {
	c, keys, ctl, err := e.controlSetup(&f.df, keysFlag, f.name)
	if err != nil {
		return err
	}
	var items []sealMissingJSON
	for page := 1; ; page++ {
		var mv struct {
			ControlID  string            `json:"control_id"`
			Items      []sealMissingJSON `json:"items"`
			Pagination struct {
				TotalPages int `json:"totalPages"`
			} `json:"pagination"`
		}
		err := ctlDo(ctx, c, http.MethodGet, setPath(ctl)+"/seal/missing", url.Values{"page": {strconv.Itoa(page)}, "limit": {"200"}}, nil, &mv)
		if api.IsStatus(err, http.StatusNotFound) {
			return noKeySet(ctl)
		}
		if err != nil {
			return secretAPIError(err, "list what the devices of "+ctl+" still need wrapped")
		}
		items = append(items, mv.Items...)
		if page >= mv.Pagination.TotalPages || page >= maxSecretPages {
			break
		}
	}
	org := strings.ToLower(c.OrgID)
	cks := map[string]*contentKey{}
	defer func() {
		for _, ck := range cks {
			clear(ck.key)
		}
	}()
	out := secretSyncOut{Wrapped: []sealSkip{}, Skipped: []sealSkip{}}
	var wraps []sealWrapJSON
	for _, it := range items {
		skip := func(r string) {
			out.Skipped = append(out.Skipped, sealSkip{Device: it.DeviceID, DeviceID: it.DeviceID, FileID: it.FileID, Path: it.Path, Reason: r})
		}
		hash, herr := hex32(it.Hash)
		if !fileIDOK(it.FileID) || !uuidRe.MatchString(it.DeviceID) || herr != nil || it.Hash != strings.ToLower(it.Hash) {
			skip("the API listed it in a form this admrl does not take")
			continue
		}
		ck := cks[it.FileID]
		if ck == nil {
			ck = &contentKey{}
			ck.key, ck.hash, ck.err = readSealKey(keys, ctl, it.FileID)
			cks[it.FileID] = ck
		}
		switch {
		case errors.Is(ck.err, errNoContentKey):
			skip(fmt.Sprintf("no content key on this machine: run '%s secret put FILE --path %s' with the file again", e.name(), it.Path))
			continue
		case ck.err != nil:
			skip("content key: " + ck.err.Error())
			continue
		case ck.hash != hash:
			skip(fmt.Sprintf("the content key on this machine is for another version of the file: run '%s secret put FILE --path %s' with the file again", e.name(), it.Path))
			continue
		}
		dev := strings.ToLower(it.DeviceID)
		pub, err := pinnedSealKey(keys, ctl, dev)
		switch {
		case err != nil:
			skip("no pinned key: " + err.Error())
			continue
		case pub == nil:
			skip(fmt.Sprintf("no pinned key: this machine has approved no trust content with this device's seal key ('%s approve list --class trust --name %s')", e.name(), splitName(ctl)))
			continue
		case sealFP(pub) != it.KeyFP:
			skip(fmt.Sprintf("key differs: the API lists seal key %.16s, the key pinned here is %.16s; approve the device's new trust content first", it.KeyFP, sealFP(pub)))
			continue
		}
		w, err := core.Wrap(pub, org, dev, it.FileID, hash, ck.key)
		if err != nil {
			skip("wrap failed: " + err.Error())
			continue
		}
		wraps = append(wraps, sealWrapJSON{FileID: it.FileID, DeviceID: dev, KeyFP: it.KeyFP, Hash: it.Hash, WrapBase64: base64.StdEncoding.EncodeToString(w)})
		out.Wrapped = append(out.Wrapped, sealSkip{Device: it.DeviceID, DeviceID: dev, FileID: it.FileID, Path: it.Path})
	}
	stored, err := putWraps(ctx, c, ctl, wraps)
	out.Stored = stored
	if err != nil {
		return err
	}
	if f.json {
		return writeJSON(e.stdout, out)
	}
	w := e.stdout
	if len(items) == 0 {
		fmt.Fprintf(w, "Nothing to wrap: every device of %s with a seal key has its sealed files.\n", ctl)
		return nil
	}
	fmt.Fprintf(w, "Wrapped %d (stored %d):\n", len(out.Wrapped), stored)
	for _, x := range out.Wrapped {
		fmt.Fprintf(w, "  %s %s\n", x.DeviceID, inert(x.Path))
	}
	if len(out.Skipped) > 0 {
		fmt.Fprintf(w, "Skipped %d:\n", len(out.Skipped))
		for _, x := range out.Skipped {
			fmt.Fprintf(w, "  %s %s: %s\n", inert(x.DeviceID), inert(x.Path), inert(x.Reason))
		}
	}
	return nil
}

// ---- ls, rm ----

func (e *Env) secretList(ctx context.Context, f *secretFlags) error {
	s, err := secretScopeOf(f)
	if err != nil {
		return err
	}
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	if err := s.resolve(ctx, c); err != nil {
		return err
	}
	l, err := e.secretFiles(ctx, c, s)
	if err != nil {
		return err
	}
	if f.registryOnly {
		l.Files = slices.DeleteFunc(l.Files, func(x secretFileView) bool { return !isRegistryPath(x.Path) })
		l.Inherited = slices.DeleteFunc(l.Inherited, func(x secretFileView) bool { return !isRegistryPath(x.Path) })
	}
	if f.json {
		if l.Files == nil {
			l.Files = []secretFileView{}
		}
		return writeJSON(e.stdout, l)
	}
	if !l.Enabled {
		fmt.Fprintln(e.stderr, "Secret files are not enabled on this server.")
	}
	device := s.plural == "devices"
	head := []string{"PATH", "FORM", "HASH", "MODE", "OWNER", "SIZE"}
	if f.registryOnly {
		head = []string{"REGISTRY", "SEALED HASH"}
	}
	if device {
		head = append(head, "FROM", "STATE")
	}
	rows := [][]string{head}
	add := func(x secretFileView, from string) {
		form, h := "clear", x.SHA256
		if x.Sealed {
			form, h = "sealed", x.SealedHash
		}
		path := x.Path
		if host, ok := registryPathHost(x.Path); ok {
			path = "registry " + host
		}
		r := []string{path, form, fmt.Sprintf("%.16s", h), x.Mode, fmt.Sprintf("%d:%d", x.UID, x.GID), strconv.Itoa(x.Size)}
		if f.registryOnly {
			r = []string{strings.TrimPrefix(path, "registry "), fmt.Sprintf("%.16s", h)} // only sealed files are accepted there
		}
		if device {
			st := ""
			if x.Apply != nil {
				st = x.Apply.State
				if x.Apply.Error != "" {
					st += ": " + x.Apply.Error
				}
			}
			r = append(r, from, st)
		}
		rows = append(rows, dashed(inertAll(r)))
	}
	for _, x := range l.Files {
		add(x, singular(s.plural))
	}
	for _, x := range l.Inherited {
		add(x, "configuration")
	}
	grp, kind := "secret", "secret files"
	if f.registryOnly {
		grp, kind = "registry", "registry credentials"
	}
	if len(rows) == 1 {
		fmt.Fprintf(e.stdout, "No %s in %s.\n", kind, inert(s.what()))
		return nil
	}
	if err := ui.Table(e.stdout, 2, rows, nil); err != nil {
		return err
	}
	if !device {
		fmt.Fprintf(e.stdout, "The state on each device: '%s %s ls --device DEVICE'.\n", e.name(), grp)
	}
	return nil
}

func (e *Env) secretRemove(ctx context.Context, keysFlag string, f *secretFlags, arg string) error {
	s, err := secretScopeOf(f)
	if err != nil {
		return err
	}
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	ctl, err := controlID(c.OrgID, f.name)
	if err != nil {
		return err
	}
	if err := s.resolve(ctx, c); err != nil {
		return err
	}
	l, err := e.secretFiles(ctx, c, s)
	if err != nil {
		return err
	}
	var hit *secretFileView
	for i := range l.Files {
		if l.Files[i].Path == arg || strings.EqualFold(l.Files[i].ID, arg) {
			hit = &l.Files[i]
		}
	}
	if hit == nil {
		for _, x := range l.Inherited {
			if x.Path == arg || strings.EqualFold(x.ID, arg) {
				return fmt.Errorf("%s comes from the device's configuration: remove it there with --configuration", arg)
			}
		}
		return fmt.Errorf("no secret file %s in %s ('%s secret ls' lists them)", arg, s.what(), e.name())
	}
	if err := ctlDo(ctx, c, http.MethodDelete, s.files()+"/"+url.PathEscape(hit.ID), nil, nil, nil); err != nil {
		return secretAPIError(err, "remove "+hit.Path+" from "+s.what())
	}
	fmt.Fprintf(e.stdout, "Removed %s from %s; devices remove it with their next configuration push.\n", inert(hit.Path), inert(s.what()))
	if !fileIDOK(hit.ID) {
		return nil
	}
	if keys, err := e.controlKeys(keysFlag, false); err == nil {
		switch err := os.Remove(sealKeyPath(keys, ctl, hit.ID)); {
		case err == nil:
			fmt.Fprintln(e.stdout, "Its content key on this machine is removed.")
		case !errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(e.stderr, "%s: its content key on this machine was not removed: %v\n", e.name(), err)
		}
	}
	return nil
}

// ---- errors ----

// sealRefusals says what to do after each sealed-file refusal of the API
// (error_code). Every one stores nothing of the request that got it.
var sealRefusals = map[string]string{
	"control_sealed_required":  "this scope reaches a fleet whose key set enforces, so its files must be sealed on your machine: 'admrl secret put FILE --path PATH --configuration C|--device D --name KEYSET', or for a registry credential 'admrl registry login HOST --configuration C|--device D --name KEYSET'",
	"seal_hash_mismatch":       "the API computes another sealed hash for this upload, so this admrl and the API disagree on the sealed form: update admrl and run it again (nothing was stored)",
	"seal_wrap_invalid":        "the API refused a wrap as malformed: update admrl and run it again (nothing was stored)",
	"seal_device_out_of_scope": "a device left the file's scope (another fleet or configuration) after it was listed: run the command again (nothing was stored)",
	"seal_device_not_found":    "a device is no longer in this organisation: run the command again (nothing was stored)",
	"seal_file_not_found":      "the sealed file was removed after it was listed: run 'admrl secret sync' again (nothing was stored)",
	"seal_id_conflict":         "another upload created this path first, with another file id: run 'admrl secret put' again, which takes that id (nothing was stored)",
	"seal_key_changed":         "a device holds another seal key than the one it was listed with: approve its new trust content ('admrl approve list --class trust'), then run 'admrl secret sync' (nothing was stored)",
	"seal_stale":               "the file was replaced after it was listed: run 'admrl secret sync' again (nothing was stored)",
}

// errorCode is the API's data.error_code, else what ParseError found.
func errorCode(ae *api.Error) string {
	if c, _ := ae.Data["error_code"].(string); c != "" {
		return c
	}
	return ae.Code
}

// secretAPIError maps the secret file and seal routes' refusals: the
// error_code first (409 exits 3), then the feature and availability
// answers, then as every document call.
func secretAPIError(err error, what string) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	if code := errorCode(ae); sealRefusals[code] != "" {
		e := fmt.Errorf("%s: %s (%s): %s", what, ae.Message, code, sealRefusals[code])
		if ae.Status == http.StatusConflict {
			return &exitErr{code: exitConflict, err: e}
		}
		return e
	}
	switch ae.Status {
	case http.StatusPaymentRequired:
		return fmt.Errorf("%s: this Admiral API does not offer customer-held control to this organisation yet (402); it is available to every organisation once the API is updated", what)
	case http.StatusServiceUnavailable:
		return fmt.Errorf("%s: secret files, or sealed secret files, are not available on this server (%s)", what, ae.Message)
	}
	return docAPIError(err, what)
}
