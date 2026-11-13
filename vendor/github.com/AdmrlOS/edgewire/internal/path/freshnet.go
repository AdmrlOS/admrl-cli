package path

import (
	"sync"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

// freshNet is pion's standard network stack with the interface list re-read
// on every lookup. stdnet snapshots interfaces once, when it is created, so
// an agent would keep gathering on addresses that no longer exist after the
// host changes IP (DHCP renewal, Wi-Fi roam) and an ICE restart would end up
// with no local candidates at all.
type freshNet struct {
	*stdnet.Net
	mu sync.Mutex // UpdateInterfaces writes the snapshot the other methods read
}

func newFreshNet() (*freshNet, error) {
	n, err := stdnet.NewNet()
	if err != nil {
		return nil, err
	}
	return &freshNet{Net: n}, nil
}

func (n *freshNet) Interfaces() ([]*transport.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.Net.UpdateInterfaces(); err != nil {
		return nil, err
	}
	ifs, err := n.Net.Interfaces()
	return append([]*transport.Interface(nil), ifs...), err
}

func (n *freshNet) InterfaceByIndex(i int) (*transport.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Net.InterfaceByIndex(i)
}

func (n *freshNet) InterfaceByName(name string) (*transport.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Net.InterfaceByName(name)
}
