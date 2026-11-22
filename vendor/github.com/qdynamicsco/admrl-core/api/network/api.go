package network

import (
	"time"
)

type NetworkMessage struct {
	Configuration *NetworkConfiguration `json:"configuration,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Status        *NetworkStatus        `json:"status,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Command       *NetworkCommand       `json:"command,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Result        *CommandResult        `json:"result,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Request       string                `json:"request,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
}

// NetworkConfiguration represents the complete intention.
type NetworkConfiguration struct {
	// 1. Hardware Definition: "Turn these things on/off and set modes"
	Interfaces []InterfaceConfig `json:"interfaces" cbor:"1,keyasint,omitempty,omitzero"`

	// 2. Global Client List: "Connect to these if you see them"
	// Any Interface enabled with Type=Wifi & Mode=Client will use these.
	ClientNetworks []ClientNetwork `json:"clientNetworks,omitempty" cbor:"2,keyasint,omitempty,omitzero"`

	// 3. Virtual Bridges
	Bridges []BridgeConfig `json:"bridges,omitempty" cbor:"3,keyasint,omitempty,omitzero"`

	// 4. Global DNS (Fallback)
	Nameservers []string `json:"nameservers,omitempty" cbor:"4,keyasint,omitempty,omitzero"`

	UpdatedAt time.Time `json:"updatedAt,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	Version   int       `json:"version,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// InterfaceConfig only handles the Physical Device settings.
type InterfaceConfig struct {
	MatchMAC string `json:"matchMac" cbor:"1,keyasint,omitempty,omitzero"`
	Enabled  bool   `json:"enabled" cbor:"2,keyasint,omitempty,omitzero"` // Power state

	// Type specific configurations
	Type     string          `json:"type" cbor:"3,keyasint,omitempty,omitzero"` // "ethernet", "wifi", "modem"
	Wifi     *WifiDevice     `json:"wifi,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Ethernet *EthernetConfig `json:"ethernet,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
}

// WifiDevice configure the radio card itself, NOT the SSIDs it connects to.
type WifiDevice struct {
	Mode        string `json:"mode" cbor:"1,keyasint,omitempty,omitzero"`              // "client" (station) or "ap" (access point)
	CountryCode string `json:"country,omitempty" cbor:"2,keyasint,omitempty,omitzero"` // Regulatory domain
	Powersave   bool   `json:"powersave" cbor:"3,keyasint,omitempty,omitzero"`         // Enable power management?

	// If Mode == "ap", this configuration is required.
	// (AP mode is hardware-bound, unlike Client mode)
	AccessPoint *AccessPointConfig `json:"accessPoint,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

type EthernetConfig struct {
	// Ethernet is physically bound, so IP config usually lives here.
	IP *IPSettings `json:"ip,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
}

// ClientNetwork defines a target network to connect to (SSID).
// This is decoupled from the hardware.
type ClientNetwork struct {
	SSID     string `json:"ssid" cbor:"1,keyasint,omitempty,omitzero"`
	PSK      string `json:"psk,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Priority int    `json:"priority,omitempty" cbor:"3,keyasint,omitempty,omitzero"` // Auto-connect order
	Hidden   bool   `json:"hidden,omitempty" cbor:"4,keyasint,omitempty,omitzero"`

	// Optional: Lock this network to a specific interface if really needed.
	// If empty, any available Wifi interface can use it.
	InterfaceMAC string `json:"interfaceMac,omitempty" cbor:"5,keyasint,omitempty,omitzero"`

	// How to behave once connected (DHCP vs Static)
	IP *IPSettings `json:"ip,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// AccessPointConfig defines a hotspot hosted BY us.
type AccessPointConfig struct {
	SSID     string      `json:"ssid" cbor:"1,keyasint,omitempty,omitzero"`
	PSK      string      `json:"psk,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Channel  int         `json:"channel,omitempty" cbor:"3,keyasint,omitempty,omitzero"` // 0 = auto
	Hidden   bool        `json:"hidden,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Security string      `json:"security,omitempty" cbor:"5,keyasint,omitempty,omitzero"` // "psk", "none"
	IP       *IPSettings `json:"ip,omitempty" cbor:"6,keyasint,omitempty,omitzero"`       // The Gateway IP for the AP
}

// BridgeConfig for L2 bridging
type BridgeConfig struct {
	Name       string      `json:"name" cbor:"1,keyasint,omitempty,omitzero"`
	MemberMACs []string    `json:"memberMacs" cbor:"2,keyasint,omitempty,omitzero"`
	IP         *IPSettings `json:"ip,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// ProxyConfig defines proxy settings for an interface or network
type ProxyConfig struct {
	Server    string `json:"server" cbor:"1,keyasint,omitempty,omitzero"`
	IgnoreTLS bool   `json:"ignoreTls" cbor:"2,keyasint,omitempty,omitzero"`
}

// IPSettings: Reusable IP Configuration
type IPSettings struct {
	DhcpV4 bool         `json:"dhcpV4" cbor:"1,keyasint,omitempty,omitzero"`
	IPv4   *IPConfig    `json:"ipv4,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	IPv6   *IPConfig    `json:"ipv6,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Proxy  *ProxyConfig `json:"proxy,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

type IPConfig struct {
	Address string   `json:"address" cbor:"1,keyasint,omitempty,omitzero"` // 192.168.1.5/24
	Gateway string   `json:"gateway,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	DNS     []string `json:"dns,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// --- Status & Command Structures ---

type NetworkStatus struct {
	Interfaces []InterfaceStatus `json:"interfaces" cbor:"1,keyasint,omitempty,omitzero"`
	Error      string            `json:"error,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	ReportedAt time.Time         `json:"reportedAt" cbor:"3,keyasint,omitempty,omitzero"`
}

type InterfaceStatus struct {
	Name  string          `json:"name" cbor:"1,keyasint,omitempty,omitzero"`
	MAC   string          `json:"mac" cbor:"2,keyasint,omitempty,omitzero"`
	Type  string          `json:"type" cbor:"3,keyasint,omitempty,omitzero"`
	State string          `json:"state" cbor:"4,keyasint,omitempty,omitzero"` // UP, DOWN
	IPs   []AddressStatus `json:"ips" cbor:"5,keyasint,omitempty,omitzero"`

	// If connected as a Client:
	ClientState *WifiStatus `json:"clientState,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	// If running as AP:
	ApState *WifiStatus `json:"apState,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
}

type AddressStatus struct {
	Address string `json:"address" cbor:"1,keyasint,omitempty,omitzero"`
	Version string `json:"version" cbor:"2,keyasint,omitempty,omitzero"` // v4/v6
}

type WifiStatus struct {
	SSID    string `json:"ssid" cbor:"1,keyasint,omitempty,omitzero"`
	Channel int    `json:"channel" cbor:"2,keyasint,omitempty,omitzero"`
	RSSI    int    `json:"rssi" cbor:"3,keyasint,omitempty,omitzero"`
}

type NetworkCommand struct {
	Action string `json:"action" cbor:"1,keyasint,omitempty,omitzero"` // "SCAN"
}

type CommandResult struct {
	Action      string           `json:"action" cbor:"1,keyasint,omitempty,omitzero"`
	Success     bool             `json:"success" cbor:"2,keyasint,omitempty,omitzero"`
	ScanResults []ScannedNetwork `json:"scanResults,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

type ScannedNetwork struct {
	SSID     string `json:"ssid" cbor:"1,keyasint,omitempty,omitzero"`
	Strength int    `json:"strength" cbor:"2,keyasint,omitempty,omitzero"`
	Security string `json:"security" cbor:"3,keyasint,omitempty,omitzero"`
	BSSID    string `json:"bssid,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}
