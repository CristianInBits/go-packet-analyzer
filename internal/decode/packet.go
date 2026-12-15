// Package decode turns raw Ethernet frames into Go structs, layer by layer:
// Ethernet -> IPv4 -> TCP / UDP / ICMP.
//
// Every header is read by hand with encoding/binary. Network byte order is
// big-endian, so multi-byte fields are read with binary.BigEndian.
//
// The returned structs hold slices into the original buffer (no copies), so
// the caller must not reuse that buffer while the packet is in use.
package decode

import (
	"time"
)

// Packet is a fully decoded frame. Layers that are not present are nil.
type Packet struct {
	Timestamp time.Time
	// WireLen is the length of the frame on the wire; it can be larger than
	// len(Raw) when the capture was truncated by a snap length.
	WireLen int
	Raw     []byte

	Ethernet Ethernet
	IPv4     *IPv4
	TCP      *TCP
	UDP      *UDP
	ICMP     *ICMP
}

// Protocol returns the name of the highest layer that was decoded:
// "TCP", "UDP", "ICMP", "IPv4" (other IP protocol or a later fragment),
// or the EtherType name for non-IPv4 frames ("ARP", "IPv6", ...).
func (p *Packet) Protocol() string {
	switch {
	case p.TCP != nil:
		return "TCP"
	case p.UDP != nil:
		return "UDP"
	case p.ICMP != nil:
		return "ICMP"
	case p.IPv4 != nil:
		return "IPv4"
	default:
		return EtherTypeName(p.Ethernet.EtherType)
	}
}

// Ports returns the transport ports, or ok=false when there are none.
func (p *Packet) Ports() (src, dst uint16, ok bool) {
	switch {
	case p.TCP != nil:
		return p.TCP.SrcPort, p.TCP.DstPort, true
	case p.UDP != nil:
		return p.UDP.SrcPort, p.UDP.DstPort, true
	}
	return 0, 0, false
}

// TransportChecksum returns the checksum status of the transport layer.
func (p *Packet) TransportChecksum() ChecksumStatus {
	switch {
	case p.TCP != nil:
		return p.TCP.ChecksumStatus
	case p.UDP != nil:
		return p.UDP.ChecksumStatus
	case p.ICMP != nil:
		return p.ICMP.ChecksumStatus
	}
	return ChecksumUnknown
}

// Decode decodes one Ethernet frame.
//
// Frames that are not IPv4 (ARP, IPv6...) are not an error: they come back
// with only the Ethernet layer filled in. An error means the frame claims to
// be something it cannot be (too short, impossible header length...). In
// that case the layers decoded so far are still returned.
func Decode(frame []byte, ts time.Time, wireLen int) (*Packet, error) {
	p := &Packet{Timestamp: ts, WireLen: wireLen, Raw: frame}

	eth, rest, err := DecodeEthernet(frame)
	if err != nil {
		return p, err
	}
	p.Ethernet = eth
	if eth.EtherType != EtherTypeIPv4 {
		return p, nil
	}

	ip, rest, err := DecodeIPv4(rest)
	if err != nil {
		return p, err
	}
	p.IPv4 = ip

	// Only the first fragment carries the transport header. Later fragments
	// start in the middle of the TCP/UDP data, so parsing them would produce
	// garbage ports.
	if ip.FragOffset != 0 {
		return p, nil
	}

	switch ip.Protocol {
	case ProtoTCP:
		p.TCP, err = DecodeTCP(rest, ip)
	case ProtoUDP:
		p.UDP, err = DecodeUDP(rest, ip)
	case ProtoICMP:
		p.ICMP, err = DecodeICMP(rest, ip)
	}
	return p, err
}
