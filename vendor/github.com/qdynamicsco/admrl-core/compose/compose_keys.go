package compose

import (
	"sort"

	"github.com/qdynamicsco/admrl-core/api/desired"
)

// ComposeKeyAction is how the importer treats a compose key
// (specs/compose-roundtrip.md section 1).
type ComposeKeyAction string

const (
	// ComposeMap maps the key to an existing spec field.
	ComposeMap ComposeKeyAction = "map"
	// ComposeNew maps the key to a compose round-trip spec field that needs
	// an agent feature.
	ComposeNew ComposeKeyAction = "new"
	// ComposeWarn accepts and drops the key with a warning.
	ComposeWarn ComposeKeyAction = "warn"
	// ComposeRefuse is an error naming the key.
	ComposeRefuse ComposeKeyAction = "refuse"
)

// ComposeKey is one row of the compose service key table. The table drives
// the importer's warnings and refusals and is the source of the generated
// "Compose key reference" docs.
type ComposeKey struct {
	Key    string           `json:"key"`
	Action ComposeKeyAction `json:"action"`
	// Field is the spec field the key maps to (map and new).
	Field string `json:"field,omitempty"`
	// Feature is the agent feature the field needs (desired.Feature*).
	Feature string `json:"feature,omitempty"`
	// Hint explains a warning or refusal.
	Hint string `json:"hint,omitempty"`
}

var composeKeyTable = []ComposeKey{
	{Key: "image", Action: ComposeMap, Field: "image"},
	{Key: "entrypoint", Action: ComposeMap, Field: "command", Hint: "entrypoint ++ command becomes the full argv"},
	{Key: "command", Action: ComposeNew, Field: "args", Feature: desired.FeatureProcessArgs, Hint: "replaces the image CMD; the image ENTRYPOINT is kept"},
	{Key: "environment", Action: ComposeMap, Field: "environment"},
	{Key: "env_file", Action: ComposeRefuse, Hint: "the server cannot read files: inline the variables, or use admrl apply --compose (the CLI inlines env_file)"},
	{Key: "ports", Action: ComposeMap, Field: "ports"},
	{Key: "volumes", Action: ComposeMap, Field: "volumes, mounts, configs"},
	{Key: "tmpfs", Action: ComposeMap, Field: "mounts"},
	{Key: "configs", Action: ComposeNew, Field: "configs", Feature: desired.FeatureConfigs},
	{Key: "depends_on", Action: ComposeMap, Field: "dependsOn"},
	{Key: "healthcheck", Action: ComposeNew, Field: "healthcheck", Feature: desired.FeatureHealth},
	{Key: "restart", Action: ComposeMap, Field: "restart, restartMaxAttempts"},
	{Key: "user", Action: ComposeNew, Field: "user", Feature: desired.FeatureProcessUser},
	{Key: "group_add", Action: ComposeNew, Field: "groupAdd", Feature: desired.FeatureProcessUser},
	{Key: "working_dir", Action: ComposeNew, Field: "workingDir", Feature: desired.FeatureProcessUser},
	{Key: "hostname", Action: ComposeNew, Field: "hostname", Feature: desired.FeatureNetNames},
	{Key: "domainname", Action: ComposeWarn, Hint: "the domain name is not configurable"},
	{Key: "container_name", Action: ComposeWarn, Hint: "the container id is <instance>-<service>"},
	{Key: "labels", Action: ComposeNew, Field: "labels", Feature: desired.FeatureLabels},
	{Key: "annotations", Action: ComposeWarn, Hint: "use labels"},
	{Key: "devices", Action: ComposeNew, Field: "devices", Feature: desired.FeatureDevices},
	{Key: "gpus", Action: ComposeWarn, Hint: "NVIDIA devices are exposed automatically on NVIDIA platforms"},
	{Key: "privileged", Action: ComposeNew, Field: "privileged", Feature: desired.FeatureSecurityPrivileged},
	{Key: "cap_add", Action: ComposeNew, Field: "capAdd", Feature: desired.FeatureSecurityCaps},
	{Key: "cap_drop", Action: ComposeNew, Field: "capDrop", Feature: desired.FeatureSecurityCaps},
	{Key: "security_opt", Action: ComposeNew, Field: "noNewPrivileges", Feature: desired.FeatureSecurityNoNewPrivs, Hint: "only no-new-privileges is accepted"},
	{Key: "network_mode", Action: ComposeMap, Field: "network.mode", Hint: "host applies to the whole set; none, service: and container: are refused"},
	{Key: "networks", Action: ComposeNew, Field: "aliases", Feature: desired.FeatureNetNames, Hint: "every service joins the one set network; only aliases are kept"},
	{Key: "links", Action: ComposeRefuse, Hint: "services reach each other by service name; remove links"},
	{Key: "external_links", Action: ComposeRefuse, Hint: "services reach each other by service name"},
	{Key: "extra_hosts", Action: ComposeNew, Field: "extraHosts", Feature: desired.FeatureNetNames},
	{Key: "dns", Action: ComposeNew, Field: "dns.servers", Feature: desired.FeatureNetDNS},
	{Key: "dns_search", Action: ComposeNew, Field: "dns.search", Feature: desired.FeatureNetDNS},
	{Key: "dns_opt", Action: ComposeNew, Field: "dns.options", Feature: desired.FeatureNetDNS},
	{Key: "expose", Action: ComposeWarn, Hint: "services on the set network reach every port of each other"},
	{Key: "ulimits", Action: ComposeNew, Field: "ulimits", Feature: desired.FeatureLimitsUlimits},
	{Key: "sysctls", Action: ComposeNew, Field: "sysctls", Feature: desired.FeatureLimitsSysctls},
	{Key: "shm_size", Action: ComposeNew, Field: "shmSize", Feature: desired.FeatureLimitsShm},
	{Key: "ipc", Action: ComposeNew, Field: "ipc", Feature: desired.FeatureIPCShare, Hint: "shareable and service:<name> share /dev/shm between services; host and container: are refused"},
	{Key: "logging", Action: ComposeWarn, Hint: "service output is collected by Admiral"},
	{Key: "deploy", Action: ComposeMap, Field: "resources, restart", Hint: "resources limits (memory, cpus, pids), reservations.memory and restart_policy are kept"},
	{Key: "mem_limit", Action: ComposeMap, Field: "resources.memory"},
	{Key: "cpus", Action: ComposeNew, Field: "resources.cpus", Feature: desired.FeatureLimitsCPU},
	{Key: "pids_limit", Action: ComposeNew, Field: "resources.pids", Feature: desired.FeatureLimitsPids},
	{Key: "mem_reservation", Action: ComposeNew, Field: "resources.memoryReservation", Feature: desired.FeatureLimitsMemLow},
	{Key: "scale", Action: ComposeRefuse, Hint: "a service runs exactly one container (1 is accepted)"},
	{Key: "stop_signal", Action: ComposeNew, Field: "stopSignal", Feature: desired.FeatureStop},
	{Key: "stop_grace_period", Action: ComposeNew, Field: "stopGracePeriod", Feature: desired.FeatureStop},
	{Key: "init", Action: ComposeNew, Field: "init", Feature: desired.FeatureInit},
	{Key: "read_only", Action: ComposeMap, Field: "readOnlyRoot"},
	{Key: "tty", Action: ComposeWarn, Hint: "a compose tty is a pseudo-terminal; Admiral screen ownership is x-admrl.tty"},
	{Key: "stdin_open", Action: ComposeWarn, Hint: "services have no stdin; Admiral screen ownership is x-admrl.tty"},
	{Key: "secrets", Action: ComposeMap, Field: "secrets", Hint: "mounted under " + ComposeSecretsDir},
	{Key: "profiles", Action: ComposeMap, Hint: "services whose profiles are not requested are dropped"},
	{Key: "build", Action: ComposeRefuse, Hint: "build the image and push it to a registry, then reference it with image (build is ignored when image is set)"},
	{Key: "extends", Action: ComposeRefuse, Hint: "inline the extended service, or use admrl apply --compose --resolve"},
	{Key: "pull_policy", Action: ComposeWarn, Hint: "the device pulls images itself"},
	{Key: "platform", Action: ComposeWarn, Hint: "the device pulls the image for its own architecture"},
	{Key: "x-admrl", Action: ComposeMap, Hint: "Admiral-only service fields"},
}

// composeRefusedKeys are other service keys whose meaning Admiral cannot
// keep; silently dropping them would change what runs.
var composeRefusedKeys = []string{
	"pid", "uts", "userns_mode", "cgroup", "cgroup_parent", "oom_kill_disable", "oom_score_adj",
	"mem_swappiness", "memswap_limit", "blkio_config", "device_cgroup_rules", "isolation", "runtime",
	"storage_opt", "mac_address", "credential_spec", "post_start", "pre_stop", "develop", "provider",
	"models", "use_api_socket", "attach", "volumes_from", "label_file", "cpu_count", "cpu_percent",
	"cpu_shares", "cpu_quota", "cpu_period", "cpu_rt_runtime", "cpu_rt_period", "cpuset",
}

var composeKeyIndex = func() map[string]ComposeKey {
	m := map[string]ComposeKey{}
	for _, k := range composeKeyTable {
		m[k.Key] = k
	}
	for _, k := range composeRefusedKeys {
		m[k] = ComposeKey{Key: k, Action: ComposeRefuse, Hint: k + " is not supported by Admiral"}
	}
	return m
}()

// ComposeKeys returns the compose service key table, sorted by key.
func ComposeKeys() []ComposeKey {
	out := make([]ComposeKey, 0, len(composeKeyIndex))
	for _, k := range composeKeyIndex {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
