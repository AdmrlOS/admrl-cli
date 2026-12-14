package media

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/network"
)

// Job is one media assembly: a released base (IMG or ISO), the files the
// media carries for provisioning and the workload preload.
//
// The preload is one of: a cloud v1 workload (Workload, preload/workload.json
// plus its image archive WorkloadTar), or a standalone seed (Seed,
// preload/seed.json plus one archive per distinct image digest in SeedTars),
// or nothing. A Job with both is refused.
type Job struct {
	// Format is "img" or "iso".
	Format string
	// Base is the verified base media. An IMG is consumed: it is renamed into
	// Scratch and becomes the output. An ISO is only read.
	Base string
	// Scratch is the private work directory; the output is created in it.
	Scratch string
	// Agent is the verified agent binary, installed as admrl-0000-installer
	// (every other agent on DATA or in the ISO assets is removed).
	Agent string
	// Token is admrl-token; empty writes none.
	Token string
	// InstallPolicy is written compacted as install-policy.json; absent or
	// null writes none; anything but a JSON object is refused.
	InstallPolicy json.RawMessage
	// Endpoints are the config.json bytes (EndpointConfig); nil writes none.
	Endpoints []byte
	// Network is written as network.json; nil writes none.
	Network *network.NetworkConfiguration
	// InstallerMode writes install_mode ("enabled").
	InstallerMode bool
	// ProvisionDeviceKey writes DeviceKeyRequestFileName: the agent burns
	// a Raspberry Pi OTP device key at first boot (irreversible) and encrypts
	// main with it. IMG only, not installer mode, no preload (main is wiped).
	ProvisionDeviceKey bool
	// Files are extra provisioning files (name -> content, 0644) written next
	// to the others (DATA root on an IMG, /assets on an ISO).
	Files map[string][]byte

	// Workload is the cloud v1 preload (preload/workload.json, Auth stripped).
	Workload *container.Configuration
	// WorkloadTar is Workload's image archive ("" for none).
	WorkloadTar string
	// Seed is the standalone preload (preload/seed.json). Archives must be
	// filled (PullSeed) and the seed must pass Validate.
	Seed *desired.Seed
	// SeedTars are the archive paths; their base names are exactly the
	// Seed.Archives files, in order.
	SeedTars []string
	// PreloadFiles are extra files (name -> content, 0644) written into the
	// preload directory next to seed.json (IMG MAIN /preload, ISO
	// /assets/preload), e.g. localmode.RootFileName. Seed media only.
	PreloadFiles map[string][]byte

	// BoardFiles are the verified board files of an ISO board build (name ->
	// content, 0644), written into /assets after the agent: exactly the
	// BoardFileNames set, which an IMG board build writes into each boot
	// slot. ISO only; nil writes none. A base whose /assets already holds a
	// board file is refused, and every file is read back from the output.
	BoardFiles map[string][]byte
}

// BoardFileNames is the complete board file set of a board build.
var BoardFileNames = []string{"board.dtb", "board.dtb.sig", "board-artifact-v2.json", "admrl-dtb.path", "admrl-dtb.path.sig", "board-dispatch-v1.json"}

// isBoardFileName reports a name the installer treats as a board file
// (case-insensitive): any *.dtb or *.dtb.sig and the record/selector names.
func isBoardFileName(name string) bool {
	n := strings.ToLower(name)
	if strings.HasSuffix(n, ".dtb") || strings.HasSuffix(n, ".dtb.sig") {
		return true
	}
	for _, b := range BoardFileNames {
		if n == b {
			return true
		}
	}
	return false
}

// Hooks lets the caller act inside an assembly (board files, Secure Boot).
// Every hook is optional.
type Hooks struct {
	// BootSlots runs on an IMG after the base was taken into Scratch and its
	// table read, before DATA is written.
	BootSlots func(ctx context.Context, img string, table Table) error
	// InstallPolicy returns the install-policy.json bytes in place of the
	// compacted Job.InstallPolicy (nil: write none).
	InstallPolicy func(raw json.RawMessage) ([]byte, error)
	// AfterData runs on an IMG after DATA was written and checked, before MAIN.
	AfterData func(ctx context.Context, img string, table Table, data Partition) error
	// Logf receives progress lines.
	Logf func(format string, args ...any)
}

func (h Hooks) logf(format string, args ...any) {
	if h.Logf != nil {
		h.Logf(format, args...)
	}
}

// Assemble builds the media described by j in j.Scratch and returns the
// output path. A failure leaves no output behind (an IMG base is consumed
// either way).
func Assemble(ctx context.Context, j Job, h Hooks) (string, error) {
	if err := j.check(); err != nil {
		return "", err
	}
	if j.Format == "iso" {
		return assembleISO(ctx, j, h)
	}
	return assembleIMG(ctx, j, h)
}

// check validates the job before anything is touched.
func (j *Job) check() error {
	if j.Format != "img" && j.Format != "iso" {
		return fmt.Errorf("format %q", j.Format)
	}
	if _, err := CompactInstallPolicy(j.InstallPolicy); err != nil {
		return err
	}
	if j.Base == "" {
		return errors.New("no base media")
	}
	if j.Scratch == "" {
		return errors.New("no scratch directory")
	}
	if j.Workload != nil && j.Seed != nil {
		return errors.New("media carry either a workload or a seed, never both")
	}
	if j.ProvisionDeviceKey && (j.Format != "img" || j.InstallerMode || j.Workload != nil || j.Seed != nil) {
		return errors.New("a device key request needs a disk image without installer mode or preload (first boot wipes main)")
	}
	if j.WorkloadTar != "" && j.Workload == nil {
		return errors.New("workload archive without a workload")
	}
	if len(j.SeedTars) > 0 && j.Seed == nil {
		return errors.New("seed archives without a seed")
	}
	for name := range j.Files {
		if !safeFileName(name) || reservedFile[name] {
			return fmt.Errorf("provisioning file name %q", name)
		}
	}
	if len(j.PreloadFiles) > 0 && j.Seed == nil {
		return errors.New("preload files without a seed")
	}
	for name := range j.PreloadFiles {
		if !safeFileName(name) || name == desired.SeedFileName || strings.HasSuffix(name, ".tar") {
			return fmt.Errorf("preload file name %q", name)
		}
	}
	if j.Seed != nil {
		if _, err := seedJSON(j.Seed, j.SeedTars); err != nil {
			return err
		}
	}
	if j.BoardFiles != nil {
		if j.Format != "iso" {
			return errors.New("board files in /assets are ISO only")
		}
		if len(j.BoardFiles) != len(BoardFileNames) {
			return fmt.Errorf("board files must be exactly %v", BoardFileNames)
		}
		for _, name := range BoardFileNames {
			if len(j.BoardFiles[name]) == 0 {
				return fmt.Errorf("board file %s missing or empty", name)
			}
		}
		for name := range j.Files {
			if isBoardFileName(name) {
				return fmt.Errorf("provisioning file name %q is a board file", name)
			}
		}
	}
	return nil
}

var reservedFile = map[string]bool{"config.json": true, TokenFileName: true, InstallPolicyFileName: true, "network.json": true, "install_mode": true, "preload": true, DeviceKeyRequestFileName: true}

var safeName = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,255}$`)

func safeFileName(name string) bool {
	return safeName.MatchString(name) && name != "." && name != ".." && !AgentRemovable(name)
}

// seedJSON validates a seed against its archives and returns preload/seed.json.
func seedJSON(s *desired.Seed, tars []string) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if len(tars) != len(s.Archives) {
		return nil, fmt.Errorf("seed lists %d archives, job carries %d", len(s.Archives), len(tars))
	}
	covered := map[string]bool{}
	for i, a := range s.Archives {
		if filepath.Base(tars[i]) != a.File {
			return nil, fmt.Errorf("seed archive %s is not %s", a.File, filepath.Base(tars[i]))
		}
		for _, r := range a.Refs {
			covered[r] = true
		}
	}
	for _, img := range desired.ImagesOf(s.Bundle.Services) {
		if !covered[img] {
			return nil, fmt.Errorf("seed image %s has no archive", img)
		}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data) > desired.MaxSeedBytes {
		return nil, fmt.Errorf("seed.json is %d bytes (max %d)", len(data), desired.MaxSeedBytes)
	}
	if _, err := desired.ParseSeed(data); err != nil {
		return nil, err
	}
	return data, nil
}

// WorkloadJSON is preload/workload.json: the configuration without its
// registry credentials.
func WorkloadJSON(c *container.Configuration) ([]byte, error) {
	copy := *c
	copy.Auth = nil
	return json.MarshalIndent(&copy, "", "  ")
}

// preload returns the preload/ files and archives of the job.
func (j *Job) preload() (map[string][]byte, []string, error) {
	switch {
	case j.Workload != nil:
		cfg, err := WorkloadJSON(j.Workload)
		if err != nil {
			return nil, nil, err
		}
		var tars []string
		if j.WorkloadTar != "" {
			tars = []string{j.WorkloadTar}
		}
		return map[string][]byte{"workload.json": cfg}, tars, nil
	case j.Seed != nil:
		data, err := seedJSON(j.Seed, j.SeedTars)
		if err != nil {
			return nil, nil, err
		}
		files := map[string][]byte{desired.SeedFileName: data}
		for name, b := range j.PreloadFiles {
			files[name] = b
		}
		return files, j.SeedTars, nil
	}
	return nil, nil, nil
}

// stage writes the provisioning files (everything but the agent) into dir.
func (j *Job) stage(dir string, h Hooks) error {
	if err := WriteEndpointConfig(dir, j.Endpoints); err != nil {
		return fmt.Errorf("failed to write device endpoints: %w", err)
	}
	if j.Token != "" {
		if err := os.WriteFile(filepath.Join(dir, TokenFileName), []byte(j.Token), 0644); err != nil {
			return fmt.Errorf("failed to write token: %w", err)
		}
	}
	if h.InstallPolicy != nil {
		data, err := h.InstallPolicy(j.InstallPolicy)
		if err != nil {
			return err
		}
		if data != nil {
			if err := os.WriteFile(filepath.Join(dir, InstallPolicyFileName), data, 0644); err != nil {
				return err
			}
		}
	} else if err := WriteInstallPolicy(dir, j.InstallPolicy); err != nil {
		return fmt.Errorf("failed to write install policy: %w", err)
	}
	if j.Network != nil {
		netJSON, _ := json.MarshalIndent(j.Network, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "network.json"), netJSON, 0644); err != nil {
			return fmt.Errorf("failed to write network config: %w", err)
		}
	}
	for name, data := range j.Files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			return err
		}
	}
	if j.InstallerMode {
		if err := os.WriteFile(filepath.Join(dir, "install_mode"), []byte("enabled"), 0644); err != nil {
			return fmt.Errorf("failed to write installer mode flag: %w", err)
		}
	}
	if j.ProvisionDeviceKey {
		if err := os.WriteFile(filepath.Join(dir, DeviceKeyRequestFileName), []byte("requested\n"), 0644); err != nil {
			return fmt.Errorf("failed to write device key request: %w", err)
		}
	}
	return nil
}

// WriteEndpointConfig writes dir/config.json (0600) unless cfg is empty.
func WriteEndpointConfig(dir string, cfg []byte) error {
	if len(cfg) == 0 {
		return nil
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0600)
}

// assembleIMG assembles an IMG in place, without mount or loop devices: the
// base becomes the output (renamed, never copied). Boot slot hooks run first,
// then the provisioning files go into DATA (ext4, debugfs), then the preload
// into a recreated MAIN (btrfs).
func assembleIMG(ctx context.Context, j Job, h Hooks) (result string, buildErr error) {
	id := uuid.New().String()
	outImg := filepath.Join(j.Scratch, fmt.Sprintf("admrl-%s.img", id))
	if err := os.Rename(j.Base, outImg); err != nil {
		return "", fmt.Errorf("failed to take base image: %w", err)
	}
	defer func() {
		if buildErr != nil {
			result = ""
			os.Remove(outImg)
		}
	}()
	sf, err := ReadTable(ctx, outImg)
	if err != nil {
		return "", err
	}
	pt := sf.PartitionTable
	dataIdx, mainIdx := -1, -1
	for i, p := range pt.Partitions {
		switch strings.ToUpper(p.Name) {
		case "ADMRL-DATA", "DATA":
			dataIdx = i + 1
		case "ADMRL-MAIN", "MAIN":
			mainIdx = i + 1
		}
	}
	if h.BootSlots != nil {
		if err := h.BootSlots(ctx, outImg, sf); err != nil {
			return "", err
		}
	}
	// MBR layouts without names: DATA is second to last, MAIN last.
	if dataIdx == -1 && len(pt.Partitions) >= 2 {
		dataIdx = len(pt.Partitions) - 1
	}
	if mainIdx == -1 && len(pt.Partitions) >= 1 {
		mainIdx = len(pt.Partitions)
	}
	hasPreload := j.Workload != nil || j.Seed != nil
	if dataIdx == -1 || (hasPreload && mainIdx == -1) {
		return "", fmt.Errorf("required partition missing")
	}

	// 1. DATA: stage every file, then write them in one debugfs pass.
	stage := filepath.Join(j.Scratch, "data-"+id)
	if err := os.Mkdir(stage, 0700); err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	if err := j.stage(stage, h); err != nil {
		return "", err
	}
	if j.Agent == "" {
		return "", errors.New("no agent binary")
	}
	if err := CopyFile(ctx, j.Agent, filepath.Join(stage, AgentFileName)); err != nil {
		return "", err
	}
	if err := os.Chmod(filepath.Join(stage, AgentFileName), 0755); err != nil {
		return "", err
	}
	data := sf.Partition(outImg, dataIdx)
	entries, err := Ext4List(ctx, data)
	if err != nil {
		return "", err
	}
	var remove []string
	for name, mode := range entries {
		if !AgentRemovable(name) || name == AgentFileName {
			continue
		}
		if mode&0170000 == 040000 {
			return "", fmt.Errorf("unexpected directory %s in agent location", name)
		}
		remove = append(remove, name)
	}
	if err := Ext4WriteDir(ctx, data, stage, remove); err != nil {
		return "", err
	}
	if h.AfterData != nil {
		if err := h.AfterData(ctx, outImg, sf, data); err != nil {
			return "", err
		}
	}

	// 2. MAIN: the preload (recreated btrfs, grown to fit the archives).
	if hasPreload {
		files, tars, err := j.preload()
		if err != nil {
			return "", err
		}
		if err := writeMain(ctx, outImg, mainIdx, files, tars, j.Scratch); err != nil {
			return "", err
		}
	}
	return outImg, nil
}

// assembleISO extracts the ISO (xorriso, no loop), writes the provisioning
// files and the preload into /assets and rebuilds it.
func assembleISO(ctx context.Context, j Job, h Hooks) (string, error) {
	buildID := uuid.New().String()
	extractDir := filepath.Join(j.Scratch, "iso-extract-"+buildID)
	outISO := filepath.Join(j.Scratch, fmt.Sprintf("admrl-%s.iso", buildID))
	isoPath := j.Base
	if err := os.MkdirAll(extractDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create extract dir: %w", err)
	}
	defer func() {
		// -extract recreates read-only directory modes: u+w before removal.
		_ = MakeTreeWritable(extractDir)
		os.RemoveAll(extractDir)
	}()

	// 1. Extract ISO filesystem structure
	h.logf("Extracting ISO...")
	extractCmd := exec.CommandContext(ctx, "xorriso",
		"-osirrox", "on",
		"-indev", isoPath,
		"-extract", "/", extractDir,
	)
	if output, err := extractCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("extract failed: %w, output: %s", err, string(output))
	}
	// -extract recreates the ISO's read-only directory modes. Without
	// CAP_DAC_OVERRIDE (all capabilities dropped, even as uid 0) nothing
	// could be written or cleaned up below them.
	if err := MakeTreeWritable(extractDir); err != nil {
		return "", err
	}

	// The x86 repack re-creates the hybrid El Torito records from
	// isolinux/isolinux.bin. A base without it whose own bytes carry no boot
	// records (arm64 installer media) is repacked as a plain ISO9660 volume,
	// but only for an arm64 board job (BoardFiles). Anything else takes the hybrid path exactly as before.
	plain := false
	if _, err := os.Lstat(filepath.Join(extractDir, "isolinux", "isolinux.bin")); errors.Is(err, fs.ErrNotExist) && len(j.BoardFiles) > 0 {
		if plain, err = isoBootless(isoPath); err != nil {
			return "", err
		}
	}

	// 2. Inject files into ISO /assets
	h.logf("Injecting configs into ISO assets...")
	assetsDir := filepath.Join(extractDir, "assets")
	if err := os.MkdirAll(assetsDir, 0755); err != nil {
		return "", err
	}
	if j.BoardFiles != nil {
		if !plain {
			return "", errors.New("board files need a base ISO without boot records")
		}
		// Like a boot slot: a base that already carries board files is refused.
		entries, err := os.ReadDir(assetsDir)
		if err != nil {
			return "", err
		}
		for _, e := range entries {
			if isBoardFileName(e.Name()) {
				return "", fmt.Errorf("base ISO /assets already holds %s", e.Name())
			}
		}
	}
	if err := j.stage(assetsDir, h); err != nil {
		return "", err
	}
	files, tars, err := j.preload()
	if err != nil {
		return "", err
	}
	if files != nil {
		preloadDir := filepath.Join(assetsDir, "preload")
		if err := os.MkdirAll(preloadDir, 0755); err != nil {
			return "", err
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(preloadDir, name), data, 0644); err != nil {
				return "", err
			}
		}
		for _, tar := range tars {
			if err := linkOrCopy(ctx, tar, filepath.Join(preloadDir, filepath.Base(tar))); err != nil {
				return "", err
			}
		}
	}
	if j.Agent == "" {
		return "", errors.New("failed to resolve admiral binary: no agent binary")
	}
	if err := InjectAgent(ctx, assetsDir, j.Agent); err != nil {
		return "", fmt.Errorf("failed to inject %s to assets: %w", j.Agent, err)
	}
	for _, name := range BoardFileNames {
		if data, ok := j.BoardFiles[name]; ok {
			if err := os.WriteFile(filepath.Join(assetsDir, name), data, 0644); err != nil {
				return "", err
			}
		}
	}

	// 3. Rebuild ISO
	h.logf("Rebuilding ISO...")
	if plain {
		if err := runXorriso(ctx, "-as", "mkisofs", "-r", "-J", "-iso-level", "3", "-full-iso9660-filenames",
			"-volid", "ADMIRAL_ISO", "-output", outISO, extractDir); err != nil {
			os.Remove(outISO)
			return "", err
		}
		if err := readBackISOBoardFiles(ctx, outISO, j.BoardFiles, j.Scratch); err != nil {
			os.Remove(outISO)
			return "", err
		}
		h.logf("ISO rebuilt successfully (no boot records): %s", outISO)
		return outISO, nil
	}
	// Locate or extract isohdpfx MBR bootstrap code
	isohdpfxBin := filepath.Join(extractDir, "isohdpfx.bin")
	found := false
	for _, p := range []string{
		"/usr/lib/ISOLINUX/isohdpfx.bin",
		"/usr/lib/syslinux/isohdpfx.bin",
		"/usr/lib/syslinux/mbr/isohdpfx.bin",
		"/usr/lib/syslinux/modules/bios/isohdpfx.bin",
	} {
		if _, err := os.Stat(p); err == nil {
			isohdpfxBin = p
			found = true
			break
		}
	}
	// Fallback: extract the 432-byte MBR bootstrap directly from source ISO
	if !found {
		srcIso, err := os.Open(isoPath)
		if err != nil {
			return "", fmt.Errorf("failed to open source ISO to extract MBR: %w", err)
		}
		mbrBuf := make([]byte, 432)
		_, readErr := io.ReadFull(srcIso, mbrBuf)
		srcIso.Close()
		if readErr != nil {
			return "", fmt.Errorf("failed to read MBR from source ISO: %w", readErr)
		}
		if err := os.WriteFile(isohdpfxBin, mbrBuf, 0644); err != nil {
			return "", fmt.Errorf("failed to write extracted MBR: %w", err)
		}
	}
	efibootImgPath := filepath.Join(extractDir, "boot", "grub", "efiboot.img")
	args := []string{
		"-as", "mkisofs",
		"-r",
		"-J",
		"-iso-level", "3",
		"-full-iso9660-filenames",
		"-volid", "ADMIRAL_ISO",
		"-iso_mbr_part_type", "0x83",
		"-partition_offset", "16",
		"-eltorito-boot", "isolinux/isolinux.bin",
		"-eltorito-catalog", "isolinux/boot.cat",
		"-no-emul-boot",
		"-boot-load-size", "4",
		"-boot-info-table",
		"-isohybrid-mbr", isohdpfxBin,
		"-eltorito-alt-boot",
		"-e", "boot/grub/efiboot.img",
		"-no-emul-boot",
	}
	if _, err := os.Stat(efibootImgPath); err == nil {
		args = append(args,
			"-append_partition", "2", "0xef", efibootImgPath,
			"-appended_part_as_gpt",
		)
	} else {
		args = append(args, "-isohybrid-gpt-basdat")
	}
	args = append(args, "-output", outISO, extractDir)
	rebuildCmd := exec.CommandContext(ctx, "xorriso", args...)
	output, err := rebuildCmd.CombinedOutput()
	if err != nil {
		os.Remove(outISO)
		return "", fmt.Errorf("rebuild failed: %w, output: %s", err, string(output))
	}
	h.logf("ISO rebuilt successfully: %s", outISO)
	return outISO, nil
}

func runXorriso(ctx context.Context, args ...string) error {
	if output, err := exec.CommandContext(ctx, "xorriso", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("rebuild failed: %w, output: %s", err, string(output))
	}
	return nil
}

// isoBootless reports whether iso is an ISO9660 volume without boot records:
// an all-zero system area (no MBR, GPT or hybrid boot code) and no El Torito
// boot record among its volume descriptors. A file it cannot read as ISO9660
// is not bootless (false, nil): such a base keeps the hybrid path.
func isoBootless(iso string) (bool, error) {
	const sector, systemArea = 2048, 16 * 2048
	f, err := os.Open(iso)
	if err != nil {
		return false, fmt.Errorf("failed to open source ISO: %w", err)
	}
	defer f.Close()
	buf := make([]byte, systemArea)
	if _, err := io.ReadFull(f, buf); err != nil {
		return false, nil
	}
	for _, b := range buf {
		if b != 0 {
			return false, nil
		}
	}
	primary := false
	vd := make([]byte, sector)
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(f, vd); err != nil || string(vd[1:6]) != "CD001" {
			return false, nil
		}
		switch vd[0] {
		case 0: // El Torito boot record
			return false, nil
		case 1:
			primary = true
		case 255:
			return primary, nil
		}
	}
	return false, nil
}

// readBackISOBoardFiles extracts each board file from the output ISO's
// /assets and compares it byte for byte with what was written.
func readBackISOBoardFiles(ctx context.Context, iso string, files map[string][]byte, scratch string) error {
	if len(files) == 0 {
		return nil
	}
	dir, err := os.MkdirTemp(scratch, "iso-board-")
	if err != nil {
		return err
	}
	defer func() {
		_ = MakeTreeWritable(dir)
		os.RemoveAll(dir)
	}()
	args := []string{"-osirrox", "on", "-indev", iso}
	for _, name := range BoardFileNames {
		args = append(args, "-extract", "/assets/"+name, filepath.Join(dir, name))
	}
	if output, err := exec.CommandContext(ctx, "xorriso", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("board file readback failed: %w, output: %s", err, string(output))
	}
	for _, name := range BoardFileNames {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, files[name]) {
			return fmt.Errorf("%s: ISO board readback mismatch", name)
		}
	}
	return nil
}

// AgentRemovable reports whether an admrl-* name in DATA or assets is an
// agent binary. Markers the installer itself skips (token, *.json,
// *.consumed, *.tmp) are not.
func AgentRemovable(name string) bool {
	return strings.HasPrefix(name, "admrl-") && name != TokenFileName &&
		!strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".consumed") && !strings.HasSuffix(name, ".tmp")
}

// InjectAgent leaves exactly one agent, admrl-0000-installer, in dir: every
// other agent binary (including the BSP-baked one) is removed first. Other
// files stay.
func InjectAgent(ctx context.Context, dir, src string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !AgentRemovable(e.Name()) {
			continue
		}
		if e.IsDir() {
			return fmt.Errorf("unexpected directory %s in agent location", e.Name())
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	dst := filepath.Join(dir, AgentFileName)
	if err := CopyFile(ctx, src, dst); err != nil {
		return err
	}
	return os.Chmod(dst, 0755)
}

// MakeTreeWritable adds u+rwx to every directory under root.
func MakeTreeWritable(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0700 != 0700 {
			return os.Chmod(p, info.Mode().Perm()|0700)
		}
		return nil
	})
}
