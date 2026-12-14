// Package media assembles Admiral installation media (IMG and ISO) from a
// released base without mount, loop devices or capabilities: sfdisk reads
// and grows the partition table, debugfs writes ext4 DATA, mtools writes FAT
// boot slots, mkfs.btrfs --rootdir rebuilds MAIN, xorriso extracts and
// rebuilds an ISO. Every write is read back.
//
// One entry point:
//
//	out, err := media.Assemble(ctx, media.Job{...}, media.Hooks{...})
//
// Job names the base, the scratch directory (the output is created there),
// the verified agent (installed as admrl-0000-installer, every other agent
// removed), the provisioning files (token, install-policy.json, config.json,
// network.json, install_mode, extra Files) and at most one preload:
//
//   - cloud: Workload (preload/workload.json) + WorkloadTar;
//   - standalone: Seed (preload/seed.json, archives filled and valid) +
//     SeedTars (one docker-save archive per distinct image digest).
//
// A Job with both is refused. On an IMG the preload goes into MAIN /preload
// (MAIN grown to the archives + 200 MiB); on an ISO into /assets/preload.
//
// Hooks let the caller act inside an IMG assembly without this package
// knowing about it (Shipwright's board slot files and per-org Secure Boot):
// BootSlots before DATA, InstallPolicy to replace the policy bytes,
// AfterData after DATA is checked.
//
// Images: PullSeed resolves each reference for linux/<arch>, fetches every
// distinct digest once and names it ArchiveName(ref, arch, digest); PullTar
// is the cloud single-image pull with its digest cache; Flights shares pulls
// between cancellable waiters. Registry is the swappable client (Crane in
// production). Credentials come only from the caller (RegistryKeychain for
// standalone RegistryAuth, package cloudauth for a cloud AuthConfig): the
// ambient AWS identity and docker config are never used.
//
// PreflightTools checks the userspace tool versions the assembly needs.
// PublicTransport is the HTTP transport that dials public addresses only.
//
// Subpackages: board (signed board files on IMG media), boardsdk (the
// device tree SDK and its sandbox), assembler (the standalone assembler
// binary `admrl build` runs) and cloudauth (cloud registry credentials).
package media
