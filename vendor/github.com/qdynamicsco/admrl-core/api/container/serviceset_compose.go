package container

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// This file holds the wire types and rules added for the compose round trip
// (specs/compose-roundtrip.md sections 1.1 and 1.1a, amended D6 and D9).
// Every type numbers its CBOR keys from 1 in field order; append only.

// Process defaults (Service.ProcessDefaults). Empty means ProcessDefaultsRoot.
const (
	ProcessDefaultsRoot  = "root"
	ProcessDefaultsImage = "image"
)

// Healthcheck reactions (Healthcheck.OnUnhealthy). Empty means OnUnhealthyRestart.
const (
	OnUnhealthyRestart = "restart"
	OnUnhealthyNone    = "none"
)

// ExtraHostGateway as ExtraHost.IP resolves to the set bridge gateway (or
// 127.0.0.1 in host network mode), as docker's host-gateway.
const ExtraHostGateway = "host-gateway"

// CapabilityAll in CapAdd/CapDrop means every capability.
const CapabilityAll = "ALL"

// DefaultDevicePermissions is the cgroup access of a Device with empty Permissions.
const DefaultDevicePermissions = "rwm"

// Stop defaults and limits.
const (
	DefaultStopSignal       = "SIGTERM"
	DefaultStopGraceSeconds = 10
	MaxStopGraceSeconds     = 3600
)

// Config file limits and defaults (amended D6). The total matches the
// compose import body cap.
const (
	MaxConfigFileBytes       = 256 << 10
	MaxConfigFilesTotalBytes = 1 << 20
	DefaultConfigMode        = 0o444
	// ConfigNamePattern is the grammar of ConfigFile.Name.
	ConfigNamePattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
	// ConfigDigestPattern is the grammar of ConfigFile.SHA256 when set.
	ConfigDigestPattern = `^[0-9a-f]{64}$`
)

// Label limits. Labels become OCI annotations on the device, so a key under
// a runtime-owned prefix could change runtime behaviour (crun reads
// run.oci.*, for example run.oci.hooks.stdout names a host file).
const (
	MaxLabels          = 64
	MaxLabelKeyBytes   = 128
	MaxLabelValueBytes = 1024
)

// ReservedLabelPrefixes are the label key prefixes a service may not use:
// OCI runtimes, kubelet/CRI, containerd, systemd, CRIU and wasm handlers
// interpret annotations under them. Matched case-insensitively.
func ReservedLabelPrefixes() []string {
	return []string{
		"io.containerd.", "io.kubernetes.", "module.wasm.", "org.criu.",
		"org.opencontainers.", "org.systemd.", "run.oci.",
	}
}

// ValidateLabel checks one label key and value: non-empty key, size limits
// and no reserved prefix.
func ValidateLabel(key, value string) error {
	if key == "" {
		return errors.New("empty key")
	}
	if len(key) > MaxLabelKeyBytes {
		return fmt.Errorf("key %.32q...: %d bytes exceeds the %d byte limit", key, len(key), MaxLabelKeyBytes)
	}
	if len(value) > MaxLabelValueBytes {
		return fmt.Errorf("%q: value of %d bytes exceeds the %d byte limit", key, len(value), MaxLabelValueBytes)
	}
	lk := strings.ToLower(key)
	for _, p := range ReservedLabelPrefixes() {
		if strings.HasPrefix(lk, p) {
			return fmt.Errorf("%q: prefix %s is reserved for the container runtime", key, p)
		}
	}
	return nil
}

// forbiddenStopSignals cannot stop a process gracefully (SIGKILL is the
// escalation itself, SIGSTOP suspends, SIGCHLD is ignored by default).
var forbiddenStopSignals = map[string]bool{"SIGKILL": true, "SIGSTOP": true, "SIGCHLD": true}

// Healthcheck upper bounds.
const (
	MaxHealthcheckDurationSeconds = 3600
	MaxHealthcheckRetries         = 100
)

// Host access kinds (HostAccessUse.Kind), gated by the fleet security policy
// (amended D9).
const (
	HostAccessPrivileged = "privileged"
	HostAccessCapability = "capability"
	HostAccessDevice     = "device"
	HostAccessNamespace  = "namespace"
	// HostAccessPeripheral is a WebAssembly module's peripheral grant
	// (WasmModule.Grants, Detail the grant as written); only
	// Configuration.HostAccess reports it.
	HostAccessPeripheral = "peripheral"
	// HostAccessWifi is Service.Wifi (Detail WifiRead or WifiConfig).
	HostAccessWifi = "wifi"
)

// ExtraHost is one extra hosts-file entry (compose extra_hosts).
type ExtraHost struct {
	Host string `json:"host" cbor:"1,keyasint,omitempty,omitzero"`
	IP   string `json:"ip" cbor:"2,keyasint,omitempty,omitzero"` // an IP or ExtraHostGateway
}

// DNSConfig is a per-service resolv.conf.
type DNSConfig struct {
	Servers []string `json:"servers,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Search  []string `json:"search,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Options []string `json:"options,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// IsZero reports whether the config sets nothing (nil or all lists empty).
func (d *DNSConfig) IsZero() bool {
	return d == nil || (len(d.Servers) == 0 && len(d.Search) == 0 && len(d.Options) == 0)
}

// Device exposes one host device node to a service.
type Device struct {
	// Source is an absolute path under /dev on the host.
	Source string `json:"source" cbor:"1,keyasint,omitempty,omitzero"`
	// Target is the path in the container; empty = Source.
	Target string `json:"target,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	// Permissions is a subset of "rwm"; empty = DefaultDevicePermissions.
	Permissions string `json:"permissions,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// EffectiveTarget returns Target, or Source when empty.
func (d Device) EffectiveTarget() string {
	if d.Target == "" {
		return d.Source
	}
	return d.Target
}

// EffectivePermissions returns Permissions, or DefaultDevicePermissions when empty.
func (d Device) EffectivePermissions() string {
	if d.Permissions == "" {
		return DefaultDevicePermissions
	}
	return d.Permissions
}

// Ulimit is one rlimit; -1 means unlimited.
type Ulimit struct {
	Soft int64 `json:"soft" cbor:"1,keyasint,omitempty,omitzero"`
	Hard int64 `json:"hard" cbor:"2,keyasint,omitempty,omitzero"`
}

// ConfigFile is a managed, non-secret config file of a set (amended D6).
type ConfigFile struct {
	// Name matches ConfigNamePattern and is unique in the set.
	Name string `json:"name" cbor:"1,keyasint,omitempty,omitzero"`
	// Content is at most MaxConfigFileBytes. Nil in WorkloadReport.Set.
	Content []byte `json:"content,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	// SHA256 is the hex digest of Content, filled by the backend on render.
	SHA256 string `json:"sha256,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// ConfigMount mounts a ConfigFile read-only into a service.
type ConfigMount struct {
	Source string `json:"source" cbor:"1,keyasint,omitempty,omitzero"` // ConfigFile.Name
	Target string `json:"target" cbor:"2,keyasint,omitempty,omitzero"` // absolute, clean
	// Mode is the file permission bits; 0 = DefaultConfigMode.
	Mode uint32 `json:"mode,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	// UID/GID own the file; nil = the service's effective user and its
	// primary group.
	UID *int `json:"uid,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	GID *int `json:"gid,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
}

// EffectiveMode returns Mode, or DefaultConfigMode when 0.
func (m ConfigMount) EffectiveMode() uint32 {
	if m.Mode == 0 {
		return DefaultConfigMode
	}
	return m.Mode
}

// HostAccessUse is one use of host access by a set, for the fleet security
// policy gate (amended D9). Not a wire type.
type HostAccessUse struct {
	// Service is empty for set-level uses (host namespaces).
	Service string `json:"service,omitempty"`
	Kind    string `json:"kind"`
	// Detail is the capability, device path or namespace.
	Detail string `json:"detail,omitempty"`
	// Legacy is true for uses through fields that predate the gate (bind
	// mounts under /dev, Options.HostNamespaces). Configurations that had
	// them when the gate shipped are grandfathered.
	Legacy bool `json:"legacy,omitempty"`
}

func (u HostAccessUse) String() string {
	var b strings.Builder
	if u.Service != "" {
		b.WriteString("service " + u.Service + ": ")
	}
	b.WriteString(u.Kind)
	if u.Detail != "" {
		b.WriteString(" " + u.Detail)
	}
	return b.String()
}

var (
	configNameRe   = regexp.MustCompile(ConfigNamePattern)
	configDigestRe = regexp.MustCompile(ConfigDigestPattern)
	// RFC 1123 label, case-insensitive.
	labelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	// uid, gid, user and group names.
	userTokenRe = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]*\$?$`)
	capNameRe   = regexp.MustCompile(`^CAP_[A-Z0-9_]+$`)
)

var knownCapabilities = map[string]bool{}

func init() {
	for _, c := range KnownCapabilities() {
		knownCapabilities[c] = true
	}
}

// KnownCapabilities returns every Linux capability name, sorted.
func KnownCapabilities() []string {
	return []string{
		"CAP_AUDIT_CONTROL", "CAP_AUDIT_READ", "CAP_AUDIT_WRITE", "CAP_BLOCK_SUSPEND", "CAP_BPF",
		"CAP_CHECKPOINT_RESTORE", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
		"CAP_FSETID", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_KILL", "CAP_LEASE", "CAP_LINUX_IMMUTABLE",
		"CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE", "CAP_MKNOD", "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE",
		"CAP_NET_BROADCAST", "CAP_NET_RAW", "CAP_PERFMON", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP",
		"CAP_SETUID", "CAP_SYSLOG", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_CHROOT", "CAP_SYS_MODULE", "CAP_SYS_NICE",
		"CAP_SYS_PACCT", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
		"CAP_SYS_TTY_CONFIG", "CAP_WAKE_ALARM",
	}
}

// DangerousCapabilities are the CapAdd values gated by the fleet security
// policy (amended D9), sorted. CapabilityAll is gated too.
func DangerousCapabilities() []string {
	return []string{
		"CAP_DAC_READ_SEARCH", "CAP_NET_ADMIN", "CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO",
	}
}

// IsDangerousCapability reports whether CapAdd of c is gated.
func IsDangerousCapability(c string) bool {
	if c == CapabilityAll {
		return true
	}
	for _, d := range DangerousCapabilities() {
		if c == d {
			return true
		}
	}
	return false
}

// NormalizeCapability maps compose spellings ("net_admin", "NET_ADMIN",
// "CAP_NET_ADMIN", "all") to the wire form ("CAP_NET_ADMIN", "ALL").
func NormalizeCapability(s string) (string, error) {
	c := strings.ToUpper(strings.TrimSpace(s))
	if c == CapabilityAll {
		return c, nil
	}
	if !strings.HasPrefix(c, "CAP_") {
		c = "CAP_" + c
	}
	if !knownCapabilities[c] {
		return "", fmt.Errorf("unknown capability %q", s)
	}
	return c, nil
}

// KnownSignals returns the stop signal names accepted in StopSignal, sorted.
func KnownSignals() []string {
	return []string{
		"SIGABRT", "SIGALRM", "SIGBUS", "SIGCHLD", "SIGCONT", "SIGFPE", "SIGHUP", "SIGILL", "SIGINT",
		"SIGIO", "SIGKILL", "SIGPIPE", "SIGPROF", "SIGPWR", "SIGQUIT", "SIGSEGV", "SIGSTKFLT", "SIGSTOP",
		"SIGSYS", "SIGTERM", "SIGTRAP", "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGURG", "SIGUSR1", "SIGUSR2",
		"SIGVTALRM", "SIGWINCH", "SIGXCPU", "SIGXFSZ",
	}
}

// NormalizeSignal maps "term", "TERM" or "SIGTERM" to "SIGTERM".
func NormalizeSignal(s string) (string, error) {
	n := strings.ToUpper(strings.TrimSpace(s))
	if !strings.HasPrefix(n, "SIG") {
		n = "SIG" + n
	}
	for _, k := range KnownSignals() {
		if n == k {
			return n, nil
		}
	}
	return "", fmt.Errorf("unknown signal %q", s)
}

// UlimitNames returns the rlimit names accepted in Ulimits, sorted.
func UlimitNames() []string {
	return []string{
		"as", "core", "cpu", "data", "fsize", "locks", "memlock", "msgqueue", "nice", "nofile",
		"nproc", "rss", "rtprio", "rttime", "sigpending", "stack",
	}
}

// namespacedSysctls are the IPC sysctls a container may set; net.* and
// fs.mqueue.* are prefix rules (see ValidateSysctl).
var namespacedSysctls = map[string]bool{
	"kernel.msgmax": true, "kernel.msgmnb": true, "kernel.msgmni": true, "kernel.sem": true,
	"kernel.shmall": true, "kernel.shmmax": true, "kernel.shmmni": true, "kernel.shm_rmid_forced": true,
}

// ValidateSysctl accepts only namespaced keys: the IPC set, fs.mqueue.* and
// net.* (not with host networking, where net.* would change the host).
func ValidateSysctl(key string, hostNetwork bool) error {
	switch {
	case namespacedSysctls[key], strings.HasPrefix(key, "fs.mqueue.") && len(key) > len("fs.mqueue."):
		return nil
	case strings.HasPrefix(key, "net.") && len(key) > len("net."):
		if hostNetwork {
			return fmt.Errorf("sysctl %q: net.* is not allowed with host network mode", key)
		}
		return nil
	default:
		return fmt.Errorf("sysctl %q: not namespaced (allowed: kernel.msg*, kernel.sem, kernel.shm*, fs.mqueue.*, net.*)", key)
	}
}

// ConfigSHA256 returns the hex SHA-256 of a config file's content.
func ConfigSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// FillConfigDigests sets SHA256 on every config file from its content. The
// backend calls it on render.
func (s *ServiceSet) FillConfigDigests() {
	for i := range s.ConfigFiles {
		s.ConfigFiles[i].SHA256 = ConfigSHA256(s.ConfigFiles[i].Content)
	}
}

// StripConfigContent returns a copy of the set whose config files carry no
// content (SHA256 kept, computed when missing), for WorkloadReport.Set. The
// receiver is not modified.
func (s ServiceSet) StripConfigContent() ServiceSet {
	if len(s.ConfigFiles) == 0 {
		return s
	}
	out := make([]ConfigFile, len(s.ConfigFiles))
	for i, f := range s.ConfigFiles {
		if f.SHA256 == "" {
			f.SHA256 = ConfigSHA256(f.Content)
		}
		f.Content = nil
		out[i] = f
	}
	s.ConfigFiles = out
	return s
}

// LookupConfigFile returns the set-level config file with that name.
func (s ServiceSet) LookupConfigFile(name string) (ConfigFile, bool) {
	for _, f := range s.ConfigFiles {
		if f.Name == name {
			return f, true
		}
	}
	return ConfigFile{}, false
}

func validateConfigFiles(files []ConfigFile) error {
	seen := map[string]bool{}
	total := 0
	for i, f := range files {
		if !configNameRe.MatchString(f.Name) {
			return fmt.Errorf("configFiles[%d]: name %q must match %s", i, f.Name, ConfigNamePattern)
		}
		if seen[f.Name] {
			return fmt.Errorf("configFiles[%d]: duplicate name %q", i, f.Name)
		}
		seen[f.Name] = true
		if len(f.Content) > MaxConfigFileBytes {
			return fmt.Errorf("config %q: %d bytes exceeds the %d byte limit", f.Name, len(f.Content), MaxConfigFileBytes)
		}
		total += len(f.Content)
		// The digest format is checked even without content (a stripped
		// report copy, or an empty file); the match only when there is some.
		if f.SHA256 != "" && !configDigestRe.MatchString(f.SHA256) {
			return fmt.Errorf("config %q: sha256 must be 64 lowercase hex characters", f.Name)
		}
		if len(f.Content) > 0 && f.SHA256 != "" && f.SHA256 != ConfigSHA256(f.Content) {
			return fmt.Errorf("config %q: sha256 does not match the content", f.Name)
		}
	}
	if total > MaxConfigFilesTotalBytes {
		return fmt.Errorf("configFiles: %d bytes in total exceeds the %d byte limit", total, MaxConfigFilesTotalBytes)
	}
	return nil
}

// validateAliases checks that aliases are host names and that no name
// (service or alias) resolves to two services.
func validateAliases(services []Service) error {
	owner := map[string]string{}
	for _, svc := range services {
		owner[strings.ToLower(svc.Name)] = svc.Name
	}
	for _, svc := range services {
		for i, a := range svc.Aliases {
			if err := validateHostName(a); err != nil {
				return fmt.Errorf("service %q: aliases[%d]: %w", svc.Name, i, err)
			}
			key := strings.ToLower(a)
			if other, ok := owner[key]; ok && other != svc.Name {
				return fmt.Errorf("service %q: aliases[%d]: %q already names service %q", svc.Name, i, a, other)
			}
			owner[key] = svc.Name
		}
	}
	return nil
}

// validateHostName accepts dot-separated RFC 1123 labels, at most 253 bytes.
func validateHostName(h string) error {
	if h == "" || len(h) > 253 {
		return fmt.Errorf("host name %q: must be 1-253 characters", h)
	}
	for _, l := range strings.Split(h, ".") {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("host name %q: label %q is not an RFC 1123 label", h, l)
		}
	}
	return nil
}

func validateUserSpec(u string) error {
	parts := strings.Split(u, ":")
	if len(parts) > 2 {
		return fmt.Errorf("%q: want uid[:gid] or name[:group]", u)
	}
	for _, p := range parts {
		if !userTokenRe.MatchString(p) {
			return fmt.Errorf("%q: want uid[:gid] or name[:group]", u)
		}
	}
	return nil
}

func isCleanAbs(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p
}

func underAny(p string, roots ...string) bool {
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

func validateCaps(field string, caps []string) error {
	seen := map[string]bool{}
	for i, c := range caps {
		if c != CapabilityAll && (!capNameRe.MatchString(c) || !knownCapabilities[c]) {
			return fmt.Errorf("%s[%d]: %q is not a capability (CAP_* or %s)", field, i, c, CapabilityAll)
		}
		if seen[c] {
			return fmt.Errorf("%s[%d]: %q listed twice", field, i, c)
		}
		seen[c] = true
	}
	return nil
}

// validateComposeFields checks the fields of section 1.1 on one service.
func (s ServiceSet) validateComposeFields(svc *Service) error {
	if len(svc.Args) > 0 && len(svc.Command) > 0 {
		return errors.New("args: mutually exclusive with command")
	}
	if svc.User != "" {
		if err := validateUserSpec(svc.User); err != nil {
			return fmt.Errorf("user: %w", err)
		}
	}
	for i, g := range svc.GroupAdd {
		if !userTokenRe.MatchString(g) {
			return fmt.Errorf("groupAdd[%d]: %q is not a group name or gid", i, g)
		}
	}
	if svc.WorkingDir != "" && !strings.HasPrefix(svc.WorkingDir, "/") {
		return fmt.Errorf("workingDir: %q must be an absolute path", svc.WorkingDir)
	}
	switch svc.ProcessDefaults {
	case "", ProcessDefaultsRoot, ProcessDefaultsImage:
	default:
		return fmt.Errorf("processDefaults: unknown value %q (%s or %s)", svc.ProcessDefaults, ProcessDefaultsRoot, ProcessDefaultsImage)
	}
	if svc.Hostname != "" && !labelRe.MatchString(svc.Hostname) {
		return fmt.Errorf("hostname: %q is not an RFC 1123 label", svc.Hostname)
	}
	for i, h := range svc.ExtraHosts {
		if err := validateHostName(h.Host); err != nil {
			return fmt.Errorf("extraHosts[%d]: %w", i, err)
		}
		if h.IP != ExtraHostGateway && net.ParseIP(h.IP) == nil {
			return fmt.Errorf("extraHosts[%d]: ip %q must be an IP address or %s", i, h.IP, ExtraHostGateway)
		}
	}
	if svc.DNS != nil {
		for i, ip := range svc.DNS.Servers {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("dns.servers[%d]: %q is not an IP address", i, ip)
			}
		}
		for i, d := range svc.DNS.Search {
			if err := validateHostName(d); err != nil {
				return fmt.Errorf("dns.search[%d]: %w", i, err)
			}
		}
		for i, o := range svc.DNS.Options {
			if o == "" || strings.ContainsAny(o, " \t\r\n") {
				return fmt.Errorf("dns.options[%d]: %q must be one non-empty word", i, o)
			}
		}
	}
	if len(svc.Labels) > MaxLabels {
		return fmt.Errorf("labels: %d labels exceeds the limit of %d", len(svc.Labels), MaxLabels)
	}
	for _, k := range sortedKeys(svc.Labels) {
		if err := ValidateLabel(k, svc.Labels[k]); err != nil {
			return fmt.Errorf("labels: %w", err)
		}
	}
	if svc.RestartMaxAttempts < 0 {
		return fmt.Errorf("restartMaxAttempts: %d must not be negative", svc.RestartMaxAttempts)
	}
	if svc.RestartMaxAttempts > 0 && svc.Restart != RestartOnFailure {
		return fmt.Errorf("restartMaxAttempts: only valid with restart %s", RestartOnFailure)
	}
	if err := validateCaps("capAdd", svc.CapAdd); err != nil {
		return err
	}
	if err := validateCaps("capDrop", svc.CapDrop); err != nil {
		return err
	}
	for _, a := range svc.CapAdd {
		for _, d := range svc.CapDrop {
			if a == d {
				return fmt.Errorf("capAdd and capDrop both list %q", a)
			}
		}
	}
	for i, d := range svc.Devices {
		if !isCleanAbs(d.Source) || !strings.HasPrefix(d.Source, "/dev/") {
			return fmt.Errorf("devices[%d]: source %q must be a clean path under /dev", i, d.Source)
		}
		if d.Target != "" && !isCleanAbs(d.Target) {
			return fmt.Errorf("devices[%d]: target %q must be a clean absolute path", i, d.Target)
		}
		if p := d.Permissions; p != "" {
			seen := map[rune]bool{}
			for _, r := range p {
				if !strings.ContainsRune(DefaultDevicePermissions, r) || seen[r] {
					return fmt.Errorf("devices[%d]: permissions %q must be a subset of %q", i, p, DefaultDevicePermissions)
				}
				seen[r] = true
			}
		}
	}
	if len(svc.Ulimits) > 0 {
		known := map[string]bool{}
		for _, n := range UlimitNames() {
			known[n] = true
		}
		for _, name := range sortedKeys(svc.Ulimits) {
			u := svc.Ulimits[name]
			if !known[name] {
				return fmt.Errorf("ulimits: unknown name %q", name)
			}
			if u.Soft < -1 || u.Hard < -1 {
				return fmt.Errorf("ulimits.%s: values must be -1 (unlimited) or more", name)
			}
			if u.Hard != -1 && (u.Soft == -1 || u.Soft > u.Hard) {
				return fmt.Errorf("ulimits.%s: soft %d exceeds hard %d", name, u.Soft, u.Hard)
			}
		}
	}
	host := s.EffectiveNetworkMode() == NetworkModeHost
	for _, k := range sortedKeys(svc.Sysctls) {
		if err := ValidateSysctl(k, host); err != nil {
			return fmt.Errorf("sysctls: %w", err)
		}
	}
	if svc.ShmSizeBytes < 0 {
		return fmt.Errorf("shmSizeBytes: %d must not be negative", svc.ShmSizeBytes)
	}
	if err := s.validateIPC(svc); err != nil {
		return err
	}
	if svc.StopSignal != "" {
		if n, err := NormalizeSignal(svc.StopSignal); err != nil || n != svc.StopSignal {
			return fmt.Errorf("stopSignal: %q must be a signal name like %s", svc.StopSignal, DefaultStopSignal)
		}
		if forbiddenStopSignals[svc.StopSignal] {
			return fmt.Errorf("stopSignal: %s cannot stop a service gracefully", svc.StopSignal)
		}
	}
	if svc.StopGraceSeconds < 0 || svc.StopGraceSeconds > MaxStopGraceSeconds {
		return fmt.Errorf("stopGraceSeconds: %d must be between 0 and %d", svc.StopGraceSeconds, MaxStopGraceSeconds)
	}
	if r := svc.Resources; r != nil {
		if r.MilliCPUs < 0 || r.PidsLimit < 0 || r.MemoryLowBytes < 0 {
			return errors.New("resources: milliCpus, pidsLimit and memoryLowBytes must not be negative")
		}
		if r.MemoryBytes > 0 && r.MemoryLowBytes > r.MemoryBytes {
			return fmt.Errorf("resources.memoryLowBytes: %d exceeds memoryBytes %d", r.MemoryLowBytes, r.MemoryBytes)
		}
	}
	for i, f := range svc.Requires {
		if f == "" {
			return fmt.Errorf("requires[%d]: empty feature", i)
		}
	}
	return s.validateConfigMounts(svc)
}

// validateIPC checks Service.IPC: the grammar, a joined service that
// exists, is not svc and joins no one itself, and no shmSizeBytes on a
// joiner (the owner sizes the shared /dev/shm).
func (s ServiceSet) validateIPC(svc *Service) error {
	if svc.IPC == "" || svc.IPC == IPCShareable {
		return nil
	}
	owner := svc.IPCOwner()
	if owner == "" {
		return fmt.Errorf("ipc: %q must be %q or %q<name>", svc.IPC, IPCShareable, IPCServicePrefix)
	}
	if owner == svc.Name {
		return fmt.Errorf("ipc: %q names the service itself", svc.IPC)
	}
	i := slices.IndexFunc(s.Services, func(m Service) bool { return m.Name == owner })
	if i < 0 {
		return fmt.Errorf("ipc: unknown service %q", owner)
	}
	if s.Services[i].IPCOwner() != "" {
		return fmt.Errorf("ipc: %q joins %q itself; join %q", owner, s.Services[i].IPC, s.Services[i].IPCOwner())
	}
	if svc.ShmSizeBytes != 0 {
		return fmt.Errorf("shmSizeBytes: set it on %q, which owns the shared /dev/shm", owner)
	}
	return nil
}

func (s ServiceSet) validateConfigMounts(svc *Service) error {
	if len(svc.Configs) == 0 {
		return nil
	}
	taken := map[string]string{}
	for _, m := range svc.Mounts {
		taken[path.Clean(m.Destination)] = "mount"
	}
	for _, vm := range svc.VolumeMounts {
		taken[path.Clean(vm.Destination)] = "volume mount"
	}
	for i, c := range svc.Configs {
		if _, ok := s.LookupConfigFile(c.Source); !ok {
			return fmt.Errorf("configs[%d]: config %q is not defined in configFiles", i, c.Source)
		}
		if !isCleanAbs(c.Target) || c.Target == "/" {
			return fmt.Errorf("configs[%d]: target %q must be a clean absolute file path", i, c.Target)
		}
		if underAny(c.Target, "/admrl", "/proc", "/sys", "/dev") {
			return fmt.Errorf("configs[%d]: target %q is under a reserved directory", i, c.Target)
		}
		if what, dup := taken[c.Target]; dup {
			return fmt.Errorf("configs[%d]: target %q already used by a %s", i, c.Target, what)
		}
		taken[c.Target] = "config"
		if c.Mode > 0o777 {
			return fmt.Errorf("configs[%d]: mode %#o exceeds 0777", i, c.Mode)
		}
		if (c.UID != nil && *c.UID < 0) || (c.GID != nil && *c.GID < 0) {
			return fmt.Errorf("configs[%d]: uid and gid must not be negative", i)
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// benignDevNodes are /dev paths whose bind mount is not host device access.
var benignDevNodes = map[string]bool{
	"/dev/shm": true, "/dev/null": true, "/dev/zero": true, "/dev/full": true,
	"/dev/random": true, "/dev/urandom": true, "/dev/tty": true,
}

func isBindMount(m Mount) bool {
	if m.Type == "bind" {
		return true
	}
	for _, o := range m.Options {
		if o == "bind" || o == "rbind" {
			return true
		}
	}
	return false
}

// deviceMountUses returns the legacy device uses of bind mounts under /dev.
func deviceMountUses(service string, mounts []Mount) []HostAccessUse {
	var out []HostAccessUse
	for _, m := range mounts {
		src := path.Clean(m.Source)
		if !isBindMount(m) || !strings.HasPrefix(src, "/dev/") || underAny(src, "/dev/shm") || benignDevNodes[src] {
			continue
		}
		out = append(out, HostAccessUse{Service: service, Kind: HostAccessDevice, Detail: src, Legacy: true})
	}
	return out
}

// namespaceUses returns the legacy pid/ipc host namespace uses of options.
func namespaceUses(o *Options) []HostAccessUse {
	if o == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []HostAccessUse
	for _, ns := range o.HostNamespaces {
		n := strings.ToLower(strings.TrimSpace(ns))
		if (n == "pid" || n == "ipc") && !seen[n] {
			seen[n] = true
			out = append(out, HostAccessUse{Kind: HostAccessNamespace, Detail: n, Legacy: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Detail < out[j].Detail })
	return out
}

// HostAccess returns the uses of one service, in field order: privileged,
// dangerous capabilities (sorted), devices, wifi, then legacy device mounts.
func (svc Service) HostAccess() []HostAccessUse {
	var out []HostAccessUse
	if svc.Privileged {
		out = append(out, HostAccessUse{Service: svc.Name, Kind: HostAccessPrivileged})
	}
	var caps []string
	for _, c := range svc.CapAdd {
		if IsDangerousCapability(c) {
			caps = append(caps, c)
		}
	}
	sort.Strings(caps)
	for _, c := range caps {
		out = append(out, HostAccessUse{Service: svc.Name, Kind: HostAccessCapability, Detail: c})
	}
	for _, d := range svc.Devices {
		out = append(out, HostAccessUse{Service: svc.Name, Kind: HostAccessDevice, Detail: d.Source})
	}
	if svc.Wifi != "" {
		out = append(out, HostAccessUse{Service: svc.Name, Kind: HostAccessWifi, Detail: svc.Wifi})
	}
	return append(out, deviceMountUses(svc.Name, svc.Mounts)...)
}

// HostAccess returns every host access use of the set for the fleet security
// policy gate: set-level namespaces first, then services by name. Nil when
// the set uses none.
func (s ServiceSet) HostAccess() []HostAccessUse {
	out := namespaceUses(s.Options)
	svcs := append([]Service(nil), s.Services...)
	sort.SliceStable(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })
	for _, svc := range svcs {
		out = append(out, svc.HostAccess()...)
	}
	return out
}

// HostAccess returns the host access uses of a single-service (v1)
// configuration, Service empty: the Legacy namespace and device mount uses,
// then the WebAssembly module's peripheral grants in their order.
func (c Configuration) HostAccess() []HostAccessUse {
	out := append(namespaceUses(c.Options), deviceMountUses("", c.Mounts)...)
	if c.Module != nil {
		for _, g := range c.Module.Grants {
			out = append(out, HostAccessUse{Kind: HostAccessPeripheral, Detail: g})
		}
	}
	return out
}
