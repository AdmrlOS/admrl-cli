package board

// A strict flattened device tree reader (stdlib only). The board signer uses
// it as a structural gate on a DTB it did not compile and to read back the
// finalised identity, and board check to read a reference DTB's identity, so
// every offset and length is bounded. The board rules (V3-V10) are the SDK's
// board_validate.py check, never re-implemented here.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	fdtMagic     = 0xd00dfeed
	fdtBeginNode = 1
	fdtEndNode   = 2
	fdtProp      = 3
	fdtNop       = 4
	fdtEnd       = 9
	fdtMaxDepth  = 64
	fdtMaxNodes  = 1 << 16
)

// FDTProperty is one property.
type FDTProperty struct {
	Name  string
	Value []byte
}

// FDTNode is one node; the root's name is empty.
type FDTNode struct {
	Name     string
	Props    []FDTProperty
	Children []*FDTNode
}

// FDT is a parsed device tree: the memory reservations and the root.
type FDT struct {
	MemReserve [][2]uint64
	Root       *FDTNode
}

// Prop returns a property value.
func (n *FDTNode) Prop(name string) ([]byte, bool) {
	for _, p := range n.Props {
		if p.Name == name {
			return p.Value, true
		}
	}
	return nil, false
}

// Child returns a direct child by name.
func (n *FDTNode) Child(name string) *FDTNode {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Lookup resolves an absolute path such as /bus@0/pinmux@2430000.
func (t *FDT) Lookup(path string) *FDTNode {
	n := t.Root
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "" {
			continue
		}
		if n = n.Child(seg); n == nil {
			return nil
		}
	}
	return n
}

// ParseFDT parses a version 17 flattened device tree.
func ParseFDT(b []byte) (*FDT, error) {
	be := binary.BigEndian
	if len(b) < 40 || be.Uint32(b) != fdtMagic {
		return nil, errors.New("not a flattened device tree")
	}
	total := be.Uint32(b[4:])
	offStruct, offStrings, offRsv := be.Uint32(b[8:]), be.Uint32(b[12:]), be.Uint32(b[16:])
	version, lastComp := be.Uint32(b[20:]), be.Uint32(b[24:])
	sizeStrings, sizeStruct := be.Uint32(b[32:]), be.Uint32(b[36:])
	if uint64(total) != uint64(len(b)) || version < 17 || lastComp > 17 {
		return nil, errors.New("unsupported or truncated device tree header")
	}
	within := func(off, size uint32) bool { return uint64(off)+uint64(size) <= uint64(total) }
	if !within(offStruct, sizeStruct) || !within(offStrings, sizeStrings) || offRsv < 40 || offRsv%8 != 0 || offRsv >= total || offStruct%4 != 0 {
		return nil, errors.New("device tree blocks out of bounds")
	}
	t := &FDT{}
	for off := offRsv; ; off += 16 {
		if !within(off, 16) || len(t.MemReserve) > 64 {
			return nil, errors.New("bad memory reservation block")
		}
		addr, size := be.Uint64(b[off:]), be.Uint64(b[off+8:])
		if addr == 0 && size == 0 {
			break
		}
		t.MemReserve = append(t.MemReserve, [2]uint64{addr, size})
	}
	strs := b[offStrings : offStrings+sizeStrings]
	st := b[offStruct : offStruct+sizeStruct]
	pos, nodes := 0, 0
	u32 := func() (uint32, error) {
		if pos+4 > len(st) {
			return 0, errors.New("truncated structure block")
		}
		v := be.Uint32(st[pos:])
		pos += 4
		return v, nil
	}
	align := func() { pos = (pos + 3) &^ 3 }
	var stack []*FDTNode
	for {
		tok, err := u32()
		if err != nil {
			return nil, err
		}
		switch tok {
		case fdtNop:
		case fdtBeginNode:
			end := bytes.IndexByte(st[pos:], 0)
			if end < 0 {
				return nil, errors.New("unterminated node name")
			}
			n := &FDTNode{Name: string(st[pos : pos+end])}
			pos += end + 1
			align()
			if nodes++; nodes > fdtMaxNodes || len(stack) >= fdtMaxDepth {
				return nil, errors.New("device tree too large or too deep")
			}
			switch {
			case len(stack) == 0 && t.Root == nil && n.Name == "":
				t.Root = n
			case len(stack) == 0 || n.Name == "" || strings.ContainsRune(n.Name, '/'):
				return nil, errors.New("malformed node")
			default:
				p := stack[len(stack)-1]
				if p.Child(n.Name) != nil {
					return nil, fmt.Errorf("duplicate node %s", n.Name)
				}
				p.Children = append(p.Children, n)
			}
			stack = append(stack, n)
		case fdtEndNode:
			if len(stack) == 0 {
				return nil, errors.New("unbalanced node end")
			}
			stack = stack[:len(stack)-1]
		case fdtProp:
			if len(stack) == 0 {
				return nil, errors.New("property outside a node")
			}
			l, err := u32()
			if err != nil {
				return nil, err
			}
			nameOff, err := u32()
			if err != nil {
				return nil, err
			}
			if uint64(pos)+uint64(l) > uint64(len(st)) || nameOff >= uint32(len(strs)) {
				return nil, errors.New("property out of bounds")
			}
			end := bytes.IndexByte(strs[nameOff:], 0)
			if end <= 0 {
				return nil, errors.New("bad property name")
			}
			n := stack[len(stack)-1]
			name := string(strs[nameOff : nameOff+uint32(end)])
			if _, dup := n.Prop(name); dup {
				return nil, fmt.Errorf("duplicate property %s", name)
			}
			n.Props = append(n.Props, FDTProperty{name, st[pos : pos+int(l)]})
			pos += int(l)
			align()
		case fdtEnd:
			if len(stack) != 0 || t.Root == nil {
				return nil, errors.New("unbalanced device tree")
			}
			return t, nil
		default:
			return nil, fmt.Errorf("bad structure token %#x", tok)
		}
	}
}

// RootString reads a NUL-terminated string property of the root node.
func (t *FDT) RootString(name string) (string, bool) {
	v, ok := t.Root.Prop(name)
	if !ok || len(v) == 0 || v[len(v)-1] != 0 || bytes.IndexByte(v, 0) != len(v)-1 {
		return "", false
	}
	return string(v[:len(v)-1]), true
}
