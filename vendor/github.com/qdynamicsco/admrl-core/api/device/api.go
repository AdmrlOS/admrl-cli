package device

// Control represents device-level control operations
type Control struct {
	Operation   OperationType  `json:"operation" cbor:"1,keyasint"`
	Options     map[string]any `json:"options,omitempty" cbor:"2,keyasint,omitempty"`
	WipeOptions *WipeOptions   `json:"wipeOptions,omitempty" cbor:"3,keyasint,omitempty"`
	// Rollback carries the options of an OperationRollback.
	Rollback *RollbackOptions `json:"rollback,omitempty" cbor:"4,keyasint,omitempty"`
}

// WipeOptions provides granular control over what payload data is destroyed during an OperationWipe.
type WipeOptions struct {
	Images  bool `json:"images,omitempty" cbor:"1,keyasint,omitempty"`
	Volumes bool `json:"volumes,omitempty" cbor:"2,keyasint,omitempty"`
	Secure  bool `json:"secure,omitempty" cbor:"3,keyasint,omitempty"`
}

// OperationType defines the type of device operation
type OperationType string

const (
	OperationReboot   OperationType = "reboot"
	OperationShutdown OperationType = "shutdown"
	OperationUpdate   OperationType = "update"
	// OperationReset is a destructive operation that performs a factory reset on the device.
	OperationReset OperationType = "reset"
	// OperationUnpair is a destructive operation that removes pairing with the control plane.
	OperationUnpair OperationType = "unpair"
	// OperationWipe clears dynamic payload data (images/volumes) without unpairing or resetting the OS.
	OperationWipe OperationType = "wipe"
	// OperationRollback switches a component back to the version the device
	// still holds locally (the other A/B slot, or the previous agent binary).
	OperationRollback OperationType = "rollback"
	OperationNone     OperationType = "none"
)

// Specification holds the detailed hardware specification of a device.
// It is inspired by the various components discoverable by libraries like ghw.
type Specification struct {
	Product      *Product           `json:"product,omitempty" cbor:"1,keyasint,omitempty"`
	BIOS         *BIOS              `json:"bios,omitempty" cbor:"2,keyasint,omitempty"`
	Baseboard    *Baseboard         `json:"baseboard,omitempty" cbor:"3,keyasint,omitempty"`
	Chassis      *Chassis           `json:"chassis,omitempty" cbor:"4,keyasint,omitempty"`
	Topology     *TopologyInfo      `json:"topology,omitempty" cbor:"5,keyasint,omitempty"`
	CPUs         []CPU              `json:"cpus,omitempty" cbor:"6,keyasint,omitempty"`
	Memory       []Memory           `json:"memory,omitempty" cbor:"7,keyasint,omitempty"`
	GPUs         []GPU              `json:"gpus,omitempty" cbor:"8,keyasint,omitempty"`
	Network      []NetworkInterface `json:"network,omitempty" cbor:"9,keyasint,omitempty"`
	Disks        []Disk             `json:"disks,omitempty" cbor:"10,keyasint,omitempty"`
	PCI          []PCIDevice        `json:"pci,omitempty" cbor:"11,keyasint,omitempty"`
	Accelerators []Accelerator      `json:"accelerators,omitempty" cbor:"12,keyasint,omitempty"`
	Displays     []Display          `json:"displays,omitempty" cbor:"13,keyasint,omitempty"`
	Versions     *SystemVersions    `json:"versions,omitempty" cbor:"14,keyasint,omitempty"`
	SecureBoot   *SecureBootState   `json:"secureBoot,omitempty" cbor:"15,keyasint,omitempty"`
	BootSlot     string             `json:"bootSlot,omitempty" cbor:"16,keyasint,omitempty"`
	// Security is the TPM and disk encryption posture. Nil on agents that
	// predate it: treat as "not reported", never as "absent".
	Security *SecurityPosture `json:"security,omitempty" cbor:"17,keyasint,omitempty"`
	// CANBuses lists SocketCAN interfaces (see CANBus).
	CANBuses []CANBus `json:"canBuses,omitempty" cbor:"18,keyasint,omitempty"`
	// Partitions is the Admiral partition layout of the boot disk, in disk
	// order: (esp), boot-a, boot-b, app, admrl. Each boot slot holds the
	// kernel and verity rootfs for that slot; there are no separate rootfs
	// partitions. Mount state and usage live in state.storage; the active and
	// known-good slot in state.boot. Empty on agents that predate it.
	Partitions []Partition `json:"partitions,omitempty" cbor:"19,keyasint,omitempty"`
	// DeviceTree is the device tree the kernel booted with (nil on x86).
	DeviceTree *DeviceTree `json:"deviceTree,omitempty" cbor:"20,keyasint,omitempty"`
	// Board is the provisioned or assigned board (nil when unassigned).
	Board *BoardAssignment `json:"board,omitempty" cbor:"21,keyasint,omitempty"`
	// MCU is set only by microcontroller agents (admiral-esp32). Nil means a
	// Linux host. The backend and dashboard key every MCU-specific path on it.
	MCU *MCUInfo `json:"mcu,omitempty" cbor:"22,keyasint,omitempty"`
}

// DeviceClassMCU is the device class string for microcontroller agents.
const DeviceClassMCU = "mcu"

// MCUInfo describes a microcontroller agent: what it runs workloads with and
// which peripheral buses a workload may be granted.
type MCUInfo struct {
	// SoC is the chip (esp32s3, esp32c3, esp32c2).
	SoC string `json:"soc" cbor:"1,keyasint,omitempty"`
	// AOTTarget is the wamrc target contract a workload module must be built
	// for ("soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1"). The backend compiles
	// and signs modules for exactly this string.
	AOTTarget string `json:"aotTarget,omitempty" cbor:"2,keyasint,omitempty"`
	// FirmwareVersion is the running MCUboot image version (major.minor.rev+build).
	FirmwareVersion string `json:"firmwareVersion,omitempty" cbor:"3,keyasint,omitempty"`
	// ModuleSlotBytes is the largest module the device can install.
	ModuleSlotBytes uint32 `json:"moduleSlotBytes,omitempty" cbor:"4,keyasint,omitempty"`
	// Buses are the peripherals the board exposes to workloads.
	Buses []MCUBus `json:"buses,omitempty" cbor:"5,keyasint,omitempty"`
	// BLE is true when the agent runs the Bluetooth provisioning service.
	BLE bool `json:"ble,omitempty" cbor:"6,keyasint,omitempty"`
}

// MCUBus is one peripheral a workload can be granted (devicetree alias).
type MCUBus struct {
	Name string `json:"name" cbor:"1,keyasint"`           // i2c0, spi2, gpio0, adc0, uart1
	Kind string `json:"kind" cbor:"2,keyasint,omitempty"` // i2c | spi | gpio | adc | uart
}

// DeviceTree identifies the device tree the kernel booted with. Nil on non-DT systems (x86) and on agents that predate it.
type DeviceTree struct {
	Model         string   `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	Compatible    []string `json:"compatible,omitempty" cbor:"2,keyasint,omitempty"`
	SHA256        string   `json:"sha256,omitempty" cbor:"3,keyasint,omitempty"`        // hex sha256 of /sys/firmware/fdt
	BoardID       string   `json:"boardId,omitempty" cbor:"4,keyasint,omitempty"`       // root property admiral,board-id
	BoardRevision uint32   `json:"boardRevision,omitempty" cbor:"5,keyasint,omitempty"` // root property admiral,board-revision (u32 BE)
	BaseRelease   string   `json:"baseRelease,omitempty" cbor:"6,keyasint,omitempty"`   // root property admiral,base-release
}

// BoardAssignment is the board the device was provisioned or assigned as, from /app/board.json. Nil when the file is absent.
// Revision 0 means follow the board's current revision.
type BoardAssignment struct {
	BoardID  string `json:"boardId" cbor:"1,keyasint,omitempty"`
	Revision uint32 `json:"revision,omitempty" cbor:"2,keyasint,omitempty"`
	Source   string `json:"source,omitempty" cbor:"3,keyasint,omitempty"` // provisioning | staff | migration
	// Compatible is set only in the desired direction (desired.SystemSpec.Board):
	// a root compatible string the booted device tree must list, else the
	// device refuses the assignment. Empty in device reports.
	Compatible string `json:"compatible,omitempty" cbor:"4,keyasint,omitempty"`
}

// Partition is one partition of the boot disk.
type Partition struct {
	Name      string `json:"name" cbor:"1,keyasint,omitempty"`             // kernel name: mmcblk0p2, nvme0n1p2
	Disk      string `json:"disk,omitempty" cbor:"2,keyasint,omitempty"`   // parent block device: mmcblk0
	Number    uint32 `json:"number,omitempty" cbor:"3,keyasint,omitempty"` // 1-based partition number
	Label     string `json:"label,omitempty" cbor:"4,keyasint,omitempty"`  // GPT PARTNAME as written
	Role      string `json:"role,omitempty" cbor:"5,keyasint,omitempty"`   // esp | boot-a | boot-b | app | admrl | other
	Slot      string `json:"slot,omitempty" cbor:"6,keyasint,omitempty"`   // A | B for boot-a/boot-b
	SizeBytes uint64 `json:"sizeBytes,omitempty" cbor:"7,keyasint,omitempty"`
	// RoleFrom says how Role was decided: label | position.
	RoleFrom string `json:"roleFrom,omitempty" cbor:"8,keyasint,omitempty"`
}

// CANBus is a SocketCAN interface found on the device (ARPHRD_CAN), e.g. the
// Jetson mttcan controllers or a USB/SPI CAN adapter. Nil/empty on agents that
// predate it: treat as "not reported", never as "no CAN".
type CANBus struct {
	Name    string `json:"name" cbor:"1,keyasint,omitempty"`              // can0
	Driver  string `json:"driver,omitempty" cbor:"2,keyasint,omitempty"`  // mttcan, gs_usb, mcp251xfd
	Bitrate uint32 `json:"bitrate,omitempty" cbor:"3,keyasint,omitempty"` // nominal bit/s, 0 = not configured
	FD      bool   `json:"fd,omitempty" cbor:"4,keyasint,omitempty"`      // CAN FD enabled
	// State is the controller state: ERROR-ACTIVE, ERROR-WARNING,
	// ERROR-PASSIVE, BUS-OFF, STOPPED, or "" when down/unknown.
	State string `json:"state,omitempty" cbor:"5,keyasint,omitempty"`
	Up    bool   `json:"up,omitempty" cbor:"6,keyasint,omitempty"`
	// Nodes are MCUs discovered on this bus by the Admiral CAN bootloader
	// protocol. Reserved: no agent populates it yet.
	Nodes []MCUNode `json:"nodes,omitempty" cbor:"7,keyasint,omitempty"`
}

// MCUNode is a microcontroller reachable over CAN that runs the Admiral
// bootloader. Reserved for the future MCU management feature.
type MCUNode struct {
	NodeID            uint32 `json:"nodeId" cbor:"1,keyasint,omitempty"`
	Name              string `json:"name,omitempty" cbor:"2,keyasint,omitempty"`
	Chip              string `json:"chip,omitempty" cbor:"3,keyasint,omitempty"` // e.g. STM32G474
	BootloaderVersion string `json:"bootloaderVersion,omitempty" cbor:"4,keyasint,omitempty"`
	FirmwareVersion   string `json:"firmwareVersion,omitempty" cbor:"5,keyasint,omitempty"`
	FirmwareImage     string `json:"firmwareImage,omitempty" cbor:"6,keyasint,omitempty"`
	State             string `json:"state,omitempty" cbor:"7,keyasint,omitempty"` // app | bootloader | updating | unresponsive
}

// SecureBootState captures the complete trusted firmware boot posture.
type SecureBootState struct {
	Enabled   bool `json:"enabled" cbor:"1,keyasint"`
	SetupMode bool `json:"setupMode" cbor:"2,keyasint"`
	// Mode is "setup" | "user" | "custom" | "disabled". "custom" means Secure
	// Boot is off with keys enrolled whose PK is not Admiral's (factory or
	// vendor keys); agents that report PKOwner say which.
	Mode     string   `json:"mode,omitempty" cbor:"3,keyasint,omitempty"`
	Enrolled []string `json:"enrolled,omitempty" cbor:"4,keyasint,omitempty"` // ["PK", "KEK", "db", "dbx"]
	// Supported is false when the platform has no verifiable secure boot
	// mechanism the agent can read (e.g. U-Boot boards without FIT signing).
	// Agents that predate the field send false; read it together with Mechanism.
	Supported bool `json:"supported,omitempty" cbor:"5,keyasint,omitempty"`
	// Mechanism names what Enabled was read from. See SecureBootMechanism*.
	Mechanism string `json:"mechanism,omitempty" cbor:"6,keyasint,omitempty"`
	// Profile is the key enrolment profile the agent installed ("microsoft" or
	// "admiral-only"). Omitted when unknown (not enrolled by the agent).
	Profile string `json:"profile,omitempty" cbor:"7,keyasint,omitempty"`
	// PKSubject is the subject CN of the first X.509 certificate in the PK
	// variable, PKSHA256 its lowercase hex SHA-256 fingerprint (DER) and
	// PKOwner its class (see PKOwner*). Omitted by agents that predate them
	// or when the PK cannot be read.
	PKSubject string `json:"pk_subject,omitempty" cbor:"8,keyasint,omitempty"`
	PKSHA256  string `json:"pk_sha256,omitempty" cbor:"9,keyasint,omitempty"`
	PKOwner   string `json:"pk_owner,omitempty" cbor:"10,keyasint,omitempty"`
	// KEKSHA256 and DBSHA256 are the lowercase hex SHA-256 fingerprints (DER)
	// of every X.509 certificate in the KEK and db variables, in variable
	// order (PKSHA256 is the PK's). Omitted by agents that predate them.
	KEKSHA256 []string `json:"kek_sha256,omitempty" cbor:"11,keyasint,omitempty"`
	DBSHA256  []string `json:"db_sha256,omitempty" cbor:"12,keyasint,omitempty"`
	// Authority is the per-org Secure Boot authority the agent enrolled
	// (/app/secureboot/authority.json), reported only while the live PK is
	// that authority's PK. Omitted on every other device.
	Authority *SecureBootAuthority `json:"authority,omitempty" cbor:"13,keyasint,omitempty"`
}

// SecureBootAuthority names a per-org UEFI key generation (track2 DESIGN-PK).
type SecureBootAuthority struct {
	OrgID   string `json:"org_id" cbor:"1,keyasint,omitempty"`
	Gen     int    `json:"gen" cbor:"2,keyasint,omitempty"`
	Profile string `json:"profile,omitempty" cbor:"3,keyasint,omitempty"` // org-only | org-microsoft
}

// Product represents the overall system product information.
type Product struct {
	Name         string `json:"name,omitempty" cbor:"1,keyasint,omitempty"`
	Family       string `json:"family,omitempty" cbor:"2,keyasint,omitempty"`
	Vendor       string `json:"vendor,omitempty" cbor:"3,keyasint,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"4,keyasint,omitempty"`
	UUID         string `json:"uuid,omitempty" cbor:"5,keyasint,omitempty"`
	Version      string `json:"version,omitempty" cbor:"6,keyasint,omitempty"`
}

// BIOS represents the system's BIOS or firmware information.
type BIOS struct {
	Vendor  string `json:"vendor,omitempty" cbor:"1,keyasint,omitempty"`
	Version string `json:"version,omitempty" cbor:"2,keyasint,omitempty"`
	Date    string `json:"date,omitempty" cbor:"3,keyasint,omitempty"`
}

// Baseboard represents the main circuit board (motherboard).
type Baseboard struct {
	Product      string `json:"product,omitempty" cbor:"1,keyasint,omitempty"`
	Vendor       string `json:"vendor,omitempty" cbor:"2,keyasint,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"3,keyasint,omitempty"`
	AssetTag     string `json:"assetTag,omitempty" cbor:"4,keyasint,omitempty"`
	Version      string `json:"version,omitempty" cbor:"5,keyasint,omitempty"`
}

// Chassis represents the physical enclosure of the system.
type Chassis struct {
	Model           string `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	Type            string `json:"type,omitempty" cbor:"2,keyasint,omitempty"`
	TypeDescription string `json:"typeDescription,omitempty" cbor:"3,keyasint,omitempty"`
	Vendor          string `json:"vendor,omitempty" cbor:"4,keyasint,omitempty"`
	SerialNumber    string `json:"serialNumber,omitempty" cbor:"5,keyasint,omitempty"`
	AssetTag        string `json:"assetTag,omitempty" cbor:"6,keyasint,omitempty"`
	Version         string `json:"version,omitempty" cbor:"7,keyasint,omitempty"`
}

// TopologyInfo holds architecture details, including CPU caches and NUMA nodes.
type TopologyInfo struct {
	Architecture string     `json:"architecture,omitempty" cbor:"1,keyasint,omitempty"`
	Caches       []Cache    `json:"caches,omitempty" cbor:"2,keyasint,omitempty"`
	NUMANodes    []NUMANode `json:"numaNodes,omitempty" cbor:"3,keyasint,omitempty"`
}

// Cache represents a CPU cache.
type Cache struct {
	Level uint8  `json:"level" cbor:"1,keyasint,omitzero"`
	Type  string `json:"type" cbor:"2,keyasint,omitempty"`
	Size  uint64 `json:"sizeKiB" cbor:"3,keyasint,omitzero"`
}

// NUMANode represents a NUMA node containing processors and memory.
type NUMANode struct {
	ID         int      `json:"id" cbor:"1,keyasint,omitzero"`
	Processors []uint32 `json:"processors,omitempty" cbor:"2,keyasint,omitempty"`
	Memory     uint64   `json:"memoryBytes" cbor:"3,keyasint,omitzero"`
}

// CPU represents a processor.
type CPU struct {
	Model     string `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	Vendor    string `json:"vendor,omitempty" cbor:"2,keyasint,omitempty"`
	Family    string `json:"family,omitempty" cbor:"3,keyasint,omitempty"`
	Microcode string `json:"microcode,omitempty" cbor:"4,keyasint,omitempty"`
	Cores     uint32 `json:"cores" cbor:"5,keyasint,omitzero"`
	Threads   uint32 `json:"threads" cbor:"6,keyasint,omitzero"`
}

// Memory represents a memory module.
type Memory struct {
	Model        string `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"2,keyasint,omitempty"`
	Size         uint64 `json:"sizeBytes" cbor:"3,keyasint,omitzero"`
	Type         string `json:"type,omitempty" cbor:"4,keyasint,omitempty"`
	SpeedMTs     uint32 `json:"speedMTs,omitempty" cbor:"5,keyasint,omitempty"`
}

// Disk represents a storage device.
type Disk struct {
	Model        string `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	Bus          string `json:"bus,omitempty" cbor:"2,keyasint,omitempty"`
	SerialNumber string `json:"serialNumber,omitempty" cbor:"3,keyasint,omitempty"`
	Size         uint64 `json:"sizeBytes" cbor:"4,keyasint,omitzero"`
	// Name is the kernel block device (nvme0n1, mmcblk0, sda). Media is
	// nvme | emmc | sd | usb | sata | scsi | virtio. Removable mirrors
	// /sys/block/<name>/removable. Empty on agents that predate them.
	Name      string `json:"name,omitempty" cbor:"5,keyasint,omitempty"`
	Media     string `json:"media,omitempty" cbor:"6,keyasint,omitempty"`
	Removable bool   `json:"removable,omitempty" cbor:"7,keyasint,omitempty"`
}

// NetworkInterface represents a network interface.
type NetworkInterface struct {
	Name        string `json:"name" cbor:"1,keyasint,omitempty"`
	MACAddress  string `json:"macAddress,omitempty" cbor:"2,keyasint,omitempty"`
	IpV4Address string `json:"ipV4Address,omitempty" cbor:"3,keyasint,omitempty"`
	IpV6Address string `json:"ipV6Address,omitempty" cbor:"4,keyasint,omitempty"`
}

// PCIDevice represents a device on the PCI bus.
type PCIDevice struct {
	Address      string `json:"address,omitempty" cbor:"1,keyasint,omitempty"`
	Class        string `json:"class,omitempty" cbor:"2,keyasint,omitempty"`
	ClassName    string `json:"className,omitempty" cbor:"3,keyasint,omitempty"`
	Vendor       string `json:"vendor,omitempty" cbor:"4,keyasint,omitempty"`
	VendorName   string `json:"vendorName,omitempty" cbor:"5,keyasint,omitempty"`
	Product      string `json:"product,omitempty" cbor:"6,keyasint,omitempty"`
	ProductName  string `json:"productName,omitempty" cbor:"7,keyasint,omitempty"`
	SubclassName string `json:"subclassName,omitempty" cbor:"8,keyasint,omitempty"`
	Driver       string `json:"driver,omitempty" cbor:"9,keyasint,omitempty"`
	Revision     string `json:"revision,omitempty" cbor:"10,keyasint,omitempty"`
}

// GPU represents a graphics processing unit.
type GPU struct {
	Model     string     `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	Vendor    string     `json:"vendor,omitempty" cbor:"2,keyasint,omitempty"`
	PCIDevice *PCIDevice `json:"pci,omitempty" cbor:"3,keyasint,omitempty"`
	// Integrated is true for SoC-integrated devices (e.g. Jetson iGPU, DLA)
	// that are not enumerated on PCI. Node is the platform/sysfs node the
	// device was discovered at; Driver is the bound kernel driver.
	Integrated bool   `json:"integrated,omitempty" cbor:"4,keyasint,omitempty"`
	Driver     string `json:"driver,omitempty" cbor:"5,keyasint,omitempty"`
	Node       string `json:"node,omitempty" cbor:"6,keyasint,omitempty"`
	// DriverVersion is the proprietary or open kernel driver version, e.g.
	// 615.78.08. CUDAVersion is the highest CUDA version that driver
	// supports, e.g. 13.4.
	DriverVersion string `json:"driverVersion,omitempty" cbor:"7,keyasint,omitempty"`
	CUDAVersion   string `json:"cudaVersion,omitempty" cbor:"8,keyasint,omitempty"`
}

// Accelerator represents a processing accelerator (e.g., for AI/ML).
type Accelerator struct {
	Model     string     `json:"model,omitempty" cbor:"1,keyasint,omitempty"`
	Vendor    string     `json:"vendor,omitempty" cbor:"2,keyasint,omitempty"`
	PCIDevice *PCIDevice `json:"pci,omitempty" cbor:"3,keyasint,omitempty"`
	// Integrated is true for SoC-integrated devices (e.g. Jetson iGPU, DLA)
	// that are not enumerated on PCI. Node is the platform/sysfs node the
	// device was discovered at; Driver is the bound kernel driver.
	Integrated bool   `json:"integrated,omitempty" cbor:"4,keyasint,omitempty"`
	Driver     string `json:"driver,omitempty" cbor:"5,keyasint,omitempty"`
	Node       string `json:"node,omitempty" cbor:"6,keyasint,omitempty"`
}

// Display represents an attached screen/monitor.
type Display struct {
	Name        string `json:"name,omitempty" cbor:"1,keyasint,omitempty"`
	Resolution  string `json:"resolution,omitempty" cbor:"2,keyasint,omitempty"`
	RefreshRate string `json:"refreshRate,omitempty" cbor:"3,keyasint,omitempty"`
	// Disconnected marks a connector with nothing attached (DRM status
	// "disconnected"). Zero value = connected, which is what agents that
	// predate it meant: they only listed connected outputs.
	Disconnected bool `json:"disconnected,omitempty" cbor:"4,keyasint,omitempty"`
}

// SystemVersions holds the active software component versions running on the device.
type SystemVersions struct {
	InitVersion    string `json:"initVersion,omitempty" cbor:"1,keyasint,omitempty"`
	RootfsVersion  string `json:"rootfsVersion,omitempty" cbor:"2,keyasint,omitempty"`
	ModulesVersion string `json:"modulesVersion,omitempty" cbor:"3,keyasint,omitempty"`
	KernelVersion  string `json:"kernelVersion,omitempty" cbor:"4,keyasint,omitempty"`
}

// IdentityMessage is a versatile message for negotiating device identity and control commands.
type IdentityMessage struct {
	// A control command to be executed on the device (replaces the redundant IdentityCommand)
	Control *Control `json:"control,omitempty" cbor:"1,keyasint,omitempty,omitzero"`

	// The device's identity constructs.
	Identity *Identification `json:"ident,omitempty" cbor:"2,keyasint,omitempty,omitzero"`

	// The maintenance window allowed for performing updates.
	UpdateWindow *UpdateWindow `json:"updateWindow,omitempty" cbor:"3,keyasint,omitempty,omitzero"`

	// Dynamic feature flags enabled for this device.
	Features *FeatureFlags `json:"features,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// FeatureFlags defines dynamic toggles for system features available on the device.
type FeatureFlags struct {
	AirDetect     bool `json:"airdetect" cbor:"1,keyasint,omitempty,omitzero"`
	RemoteSupport bool `json:"remotesupport" cbor:"2,keyasint,omitempty,omitzero"`
	// ScreenshotsDisabled turns on-demand screenshots off for the device. It
	// is a negative flag so that an absent key (a legacy backend) keeps them on.
	ScreenshotsDisabled bool `json:"screenshotsDisabled,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	// CustomMetrics enables the workload custom-metrics socket: the workload
	// writes counters/gauges (e.g. robot.fall) to a unix socket mounted into
	// its container and the agent forwards them as edge_custom_* series.
	// Absent (legacy backend) means off.
	CustomMetrics bool `json:"customMetrics,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	// SSHDisabled turns the device's SSH server and remote shell sessions off.
	// It is a negative flag so that an absent key (a legacy backend) keeps SSH on.
	SSHDisabled bool `json:"sshDisabled,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	// EdgeWireTargets is the per-device EdgeWire target allowlist (RFC section 9):
	// the only local endpoints a session may reach. Absent or empty means
	// deny-all.
	EdgeWireTargets []EdgeWireTarget `json:"edgewireTargets,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// EdgeWireTarget is one entry of the per-device EdgeWire target allowlist
// (RFC section 9). Grants name targets by ID; the device resolves the ID here
// and never accepts an address from the grant.
type EdgeWireTarget struct {
	ID      string `json:"id" cbor:"1,keyasint"`
	Kind    string `json:"kind" cbor:"2,keyasint"` // tcp|udp|unix
	Address string `json:"address" cbor:"3,keyasint"`
	// AllowLAN permits a non-loopback address.
	AllowLAN bool `json:"allowLan,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// IdentityRequest represents a device querying the server for its configuration.
// It is an empty struct because the request origin/identity is inferred from the
// underlying transport layer (e.g., NATS subjects or auth tokens), and the server
// returns the complete set of configuration data by default.
type IdentityRequest struct{}

// Identification contains the core organization and identification markers for a device.
type Identification struct {
	DeviceId string `json:"deviceId,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	OrgId    string `json:"orgId,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	FleetId  string `json:"fleetId,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	// Display names as set in the dashboard, for the device's local console.
	// Optional: older backends omit them and devices fall back to the hostname.
	DeviceName string `json:"deviceName,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	FleetName  string `json:"fleetName,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
}

// UpdateWindow defines the scheduled times during which the device is authorized to install and apply updates.
type UpdateWindow struct {
	Enabled   bool     `json:"enabled" cbor:"1,keyasint,omitempty,omitzero"`
	StartTime string   `json:"startTime,omitempty" cbor:"2,keyasint,omitempty,omitzero"` // E.g., "01:00" (HH:MM)
	EndTime   string   `json:"endTime,omitempty" cbor:"3,keyasint,omitempty,omitzero"`   // E.g., "04:00" (HH:MM)
	Timezone  string   `json:"timezone,omitempty" cbor:"4,keyasint,omitempty,omitzero"`  // E.g., "UTC", "America/New_York"
	Days      []string `json:"days,omitempty" cbor:"5,keyasint,omitempty,omitzero"`      // E.g., ["Monday", "Wednesday"]
}

// ScreenshotRequest represents a request to capture a screenshot.
type ScreenshotRequest struct {
	Options map[string]any `json:"options,omitempty" cbor:"1,keyasint,omitempty"`

	// Typed options (keys 2+). All optional; a legacy backend sends only
	// Options and a legacy device ignores everything here.
	Format   string `json:"format,omitempty" cbor:"2,keyasint,omitempty"`   // "jpeg" (default) or "png"
	MaxWidth int    `json:"maxWidth,omitempty" cbor:"3,keyasint,omitempty"` // downscale to at most this width; 0 = native
	Quality  int    `json:"quality,omitempty" cbor:"4,keyasint,omitempty"`  // JPEG quality 1-100; 0 = device default
	Source   string `json:"source,omitempty" cbor:"5,keyasint,omitempty"`   // ScreenshotSource*; empty = auto
	MaxAgeMs int    `json:"maxAgeMs,omitempty" cbor:"6,keyasint,omitempty"` // accept a cached frame this old; 0 = device default
}

// Screenshot sources.
const (
	ScreenshotSourceAuto    = "auto"    // real display if one is attached, else virtual
	ScreenshotSourceDisplay = "display" // captured from an attached display
	ScreenshotSourceVirtual = "virtual" // rendered from the console's state; no display needed
)

// Screenshot outcomes (ScreenshotResponse.Status). A response always carries
// one; an empty Status means a legacy device, where a 1x1 image meant "no
// display".
const (
	ScreenshotStatusOK            = "ok"
	ScreenshotStatusDisabled      = "disabled"       // switched off for this device
	ScreenshotStatusNoDisplay     = "no_display"     // nothing attached and no virtual renderer
	ScreenshotStatusCaptureFailed = "capture_failed" // a display exists but the capture failed
	ScreenshotStatusBusy          = "busy"           // a capture is already in flight; retry shortly
	ScreenshotStatusTooLarge      = "too_large"      // could not fit the transport limit
	ScreenshotStatusBadRequest    = "bad_request"
)

// ScreenshotHeaderStatus and ScreenshotHeaderSource mirror Status and Source
// as NATS reply headers, so a caller can branch without decoding the body.
const (
	ScreenshotHeaderStatus = "Admrl-Screenshot-Status"
	ScreenshotHeaderSource = "Admrl-Screenshot-Source"
)

// ScreenshotResponse contains the captured screenshot data.
type ScreenshotResponse struct {
	ImageData []byte `json:"imageData" cbor:"1,keyasint,omitempty"`
	Format    string `json:"format" cbor:"2,keyasint,omitempty"`
	Width     int    `json:"width" cbor:"3,keyasint,omitzero"`
	Height    int    `json:"height" cbor:"4,keyasint,omitzero"`

	// Keys 5+ are absent from legacy devices.
	Version      int    `json:"version,omitempty" cbor:"5,keyasint,omitempty"`      // 2 from the typed protocol
	Status       string `json:"status,omitempty" cbor:"6,keyasint,omitempty"`       // ScreenshotStatus*
	Source       string `json:"source,omitempty" cbor:"7,keyasint,omitempty"`       // ScreenshotSourceDisplay or Virtual
	Error        string `json:"error,omitempty" cbor:"8,keyasint,omitempty"`        // human-readable cause when Status != ok
	CapturedAtMs int64  `json:"capturedAtMs,omitempty" cbor:"9,keyasint,omitempty"` // device clock, unix ms
	Screen       string `json:"screen,omitempty" cbor:"10,keyasint,omitempty"`      // the console screen shown (virtual only)
}

// ScreenshotResponseVersion is the typed protocol version a device reports.
const ScreenshotResponseVersion = 2

// RecoveryKeyMessage carries a staged disk encryption recovery key to the backend.
type RecoveryKeyMessage struct {
	RecoveryKey string `json:"recovery_key" cbor:"1,keyasint"`
	// TPMOwner escrows the TPM hierarchy values before the device sets them
	// (specs/tpm-sealing-A1.md). Absent from every agent that does not take
	// ownership. A message that carries it may leave RecoveryKey empty.
	TPMOwner *TPMOwnerEscrow `json:"tpm_owner,omitempty" cbor:"2,keyasint,omitempty"`
}

// TPMOwnerEscrow is the three TPM hierarchy authorisation values, 32 bytes
// each.
type TPMOwnerEscrow struct {
	Owner       []byte `json:"owner" cbor:"1,keyasint"`
	Endorsement []byte `json:"endorsement" cbor:"2,keyasint"`
	Lockout     []byte `json:"lockout" cbor:"3,keyasint"`
}

// RecoveryKeyReplyTPMOwner is the signed reply body that acknowledges
// TPMOwner. The older reply "ok" acknowledges the recovery key only: an old
// backend sends it for any message with a recovery key and never stores the
// owner values.
const RecoveryKeyReplyTPMOwner = "ok-tpm-owner"

// RemoteUnlockSecretMessage registers the device's remote-unlock secret with
// the backend on backend.<id>.remote_unlock_secret (request/reply, reply
// "ok"). The device keeps a random secret on its unencrypted system
// partition, readable before the encrypted volume is open, and presents it to
// /device-auth/v2/remote-unlock as "unlock_secret". Only its SHA-256 (lower
// hex) leaves the device here. Re-sending replaces the stored hash.
type RemoteUnlockSecretMessage struct {
	SecretSHA256 string `json:"secret_sha256" cbor:"1,keyasint"`
}

// DeviceWipedMessage is emitted by a device to inform the backend of a local wipe/reset event.
type DeviceWipedMessage struct {
	DeviceID  string `json:"device_id" cbor:"1,keyasint"`
	Reason    string `json:"reason" cbor:"2,keyasint"` // "bluetooth", "gpio", "console", "factory_reset"
	Timestamp int64  `json:"timestamp,omitempty" cbor:"3,keyasint,omitempty"`
}
