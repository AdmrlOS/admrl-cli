package onboard

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// EFIGlobalGUID is the vendor GUID of the UEFI global variables (Boot####,
// BootNext, BootOrder, SecureBoot).
const EFIGlobalGUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// EFI variable attributes: NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS.
const EFIVarAttrs uint32 = 0x07

// LoadOptionActive is LOAD_OPTION_ACTIVE.
const LoadOptionActive uint32 = 0x00000001

// ParseGUID turns the textual GUID into its on-disk (mixed-endian) bytes:
// the first three fields little-endian, the last two as written.
func ParseGUID(s string) ([16]byte, error) {
	var g [16]byte
	p := strings.Split(strings.TrimSpace(s), "-")
	if len(p) != 5 || len(p[0]) != 8 || len(p[1]) != 4 || len(p[2]) != 4 || len(p[3]) != 4 || len(p[4]) != 12 {
		return g, fmt.Errorf("invalid GUID %q", s)
	}
	raw, err := hex.DecodeString(strings.Join(p, ""))
	if err != nil {
		return g, fmt.Errorf("invalid GUID %q", s)
	}
	g[0], g[1], g[2], g[3] = raw[3], raw[2], raw[1], raw[0]
	g[4], g[5] = raw[5], raw[4]
	g[6], g[7] = raw[7], raw[6]
	copy(g[8:], raw[8:])
	return g, nil
}

// GUIDString is the inverse of ParseGUID (lowercase).
func GUIDString(g [16]byte) string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%x",
		g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10:])
}

// UTF16LE encodes s as UTF-16LE, with a terminating NUL when nul is set.
func UTF16LE(s string, nul bool) []byte {
	u := utf16.Encode([]rune(s))
	if nul {
		u = append(u, 0)
	}
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// HardDriveNode is a Media Device Path / Hard Drive node (type 4, subtype 1)
// for a GPT partition. start and size are in the disk's logical blocks.
func HardDriveNode(partNum uint32, startLBA, sizeLBA uint64, partGUID [16]byte) []byte {
	b := make([]byte, 42)
	b[0], b[1] = 0x04, 0x01
	binary.LittleEndian.PutUint16(b[2:], 42)
	binary.LittleEndian.PutUint32(b[4:], partNum)
	binary.LittleEndian.PutUint64(b[8:], startLBA)
	binary.LittleEndian.PutUint64(b[16:], sizeLBA)
	copy(b[24:40], partGUID[:])
	b[40] = 0x02 // partition format: GPT
	b[41] = 0x02 // signature type: GUID
	return b
}

// FilePathNode is a Media Device Path / File Path node (type 4, subtype 4).
// path uses backslashes, as the firmware expects.
func FilePathNode(path string) []byte {
	s := UTF16LE(path, true)
	b := make([]byte, 4, 4+len(s))
	b[0], b[1] = 0x04, 0x04
	binary.LittleEndian.PutUint16(b[2:], uint16(4+len(s))) // #nosec G115 -- bounded by the caller's short ESP path
	return append(b, s...)
}

// EndNode ends an entire device path.
func EndNode() []byte { return []byte{0x7f, 0xff, 0x04, 0x00} }

// EncodeLoadOption builds an EFI_LOAD_OPTION (UEFI 2.10, 3.1.3): attributes,
// FilePathListLength, NUL-terminated UCS-2 description, the device path
// and optional data.
func EncodeLoadOption(attrs uint32, desc string, devicePath, optional []byte) ([]byte, error) {
	if len(devicePath) > 0xffff {
		return nil, errors.New("device path too long")
	}
	d := UTF16LE(desc, true)
	b := make([]byte, 6, 6+len(d)+len(devicePath)+len(optional))
	binary.LittleEndian.PutUint32(b, attrs)
	binary.LittleEndian.PutUint16(b[4:], uint16(len(devicePath))) // #nosec G115 -- checked above
	b = append(b, d...)
	b = append(b, devicePath...)
	return append(b, optional...), nil
}

// KernelLoadOption is the Boot#### payload that starts the kernel's EFI
// stub from the ESP partition with cmdline (which carries initrd=) as its
// load options, UCS-2 with a terminating NUL.
func KernelLoadOption(desc string, partNum uint32, startLBA, sizeLBA uint64, partGUID [16]byte, kernelPath, cmdline string) ([]byte, error) {
	dp := HardDriveNode(partNum, startLBA, sizeLBA, partGUID)
	dp = append(dp, FilePathNode(kernelPath)...)
	dp = append(dp, EndNode()...)
	return EncodeLoadOption(LoadOptionActive, desc, dp, UTF16LE(cmdline, true))
}

// EFIVarPayload prefixes data with the 4-byte attributes efivarfs expects.
func EFIVarPayload(attrs uint32, data []byte) []byte {
	b := make([]byte, 4, 4+len(data))
	binary.LittleEndian.PutUint32(b, attrs)
	return append(b, data...)
}

// BootVarName is the efivarfs file name of Boot#### (uppercase hex).
func BootVarName(num uint16) string {
	return fmt.Sprintf("Boot%04X-%s", num, EFIGlobalGUID)
}

// LoadOptionDescription returns the description of a raw load option, for
// listing existing entries ("" when malformed).
func LoadOptionDescription(opt []byte) string {
	if len(opt) < 8 {
		return ""
	}
	var u []uint16
	for i := 6; i+1 < len(opt); i += 2 {
		c := binary.LittleEndian.Uint16(opt[i:])
		if c == 0 {
			return string(utf16.Decode(u))
		}
		u = append(u, c)
	}
	return ""
}
