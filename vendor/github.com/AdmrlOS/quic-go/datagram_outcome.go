package quic

// DatagramOutcome describes the local disposition of an admitted datagram.
// Packetization is not transmission, packet acknowledgment or peer delivery.
type DatagramOutcome uint8

const (
	DatagramExpired    DatagramOutcome = iota // Expired before packetization.
	DatagramPacketized                        // Removed from the queue for a packet.
	DatagramDiscarded                         // Connection closed or packet size decreased.
)
