package decode

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// IPv4MinHeaderLen is the size of an IPv4 header without options.
const IPv4MinHeaderLen = 20

// IP protocol numbers (the IPv4 "Protocol" field) this tool decodes.
const (
	ProtoICMP uint8 = 1
	ProtoTCP  uint8 = 6
	ProtoUDP  uint8 = 17
)

// IPv4 is an IPv4 header (RFC 791).
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|Version|  IHL  |    DSCP   |ECN|          Total Length         |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|         Identification        |Flags|     Fragment Offset     |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|  Time to Live |    Protocol   |        Header Checksum        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                       Source Address                          |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                    Destination Address                        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                    Options (if IHL > 5)                       |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// IHL counts 32-bit words, so the header is IHL*4 bytes (20 to 60).
// Flags are 3 bits: reserved, DF (don't fragment) and MF (more fragments).
// The fragment offset counts 8-byte units.
type IPv4 struct {
	Version     uint8
	IHL         uint8 // header length in 32-bit words
	DSCP        uint8
	ECN         uint8
	TotalLength uint16 // header + payload, in bytes
	ID          uint16
	DontFrag    bool
	MoreFrags   bool
	FragOffset  uint16 // in 8-byte units
	TTL         uint8
	Protocol    uint8
	Checksum    uint16
	Src         netip.Addr
	Dst         netip.Addr
	Options     []byte

	// ChecksumOK is true when the header checksum verifies.
	ChecksumOK bool
}

// HeaderLen returns the header length in bytes.
func (ip *IPv4) HeaderLen() int { return int(ip.IHL) * 4 }

// IsFragment reports whether the datagram is a piece of a larger one.
func (ip *IPv4) IsFragment() bool { return ip.MoreFrags || ip.FragOffset != 0 }

// DecodeIPv4 parses an IPv4 header and returns it with its payload.
//
// The payload is cut to TotalLength: Ethernet pads frames to a 60-byte
// minimum, and without this trim those padding zeros would be read as
// application data (and would break the TCP/UDP checksum).
func DecodeIPv4(b []byte) (*IPv4, []byte, error) {
	if len(b) < IPv4MinHeaderLen {
		return nil, nil, fmt.Errorf("ipv4: %w: need %d bytes, have %d",
			ErrTruncated, IPv4MinHeaderLen, len(b))
	}

	ip := &IPv4{
		Version:     b[0] >> 4,   // high nibble
		IHL:         b[0] & 0x0F, // low nibble
		DSCP:        b[1] >> 2,
		ECN:         b[1] & 0x03,
		TotalLength: binary.BigEndian.Uint16(b[2:4]),
		ID:          binary.BigEndian.Uint16(b[4:6]),
		TTL:         b[8],
		Protocol:    b[9],
		Checksum:    binary.BigEndian.Uint16(b[10:12]),
		Src:         netip.AddrFrom4([4]byte(b[12:16])),
		Dst:         netip.AddrFrom4([4]byte(b[16:20])),
	}
	flagsFrag := binary.BigEndian.Uint16(b[6:8])
	ip.DontFrag = flagsFrag&0x4000 != 0
	ip.MoreFrags = flagsFrag&0x2000 != 0
	ip.FragOffset = flagsFrag & 0x1FFF

	if ip.Version != 4 {
		return nil, nil, fmt.Errorf("ipv4: %w: version %d", ErrMalformed, ip.Version)
	}
	hlen := ip.HeaderLen()
	if hlen < IPv4MinHeaderLen {
		return nil, nil, fmt.Errorf("ipv4: %w: IHL %d is below the minimum of 5", ErrMalformed, ip.IHL)
	}
	if len(b) < hlen {
		return nil, nil, fmt.Errorf("ipv4: %w: header says %d bytes, have %d", ErrTruncated, hlen, len(b))
	}
	if int(ip.TotalLength) < hlen {
		return nil, nil, fmt.Errorf("ipv4: %w: total length %d shorter than header %d",
			ErrMalformed, ip.TotalLength, hlen)
	}

	ip.Options = b[IPv4MinHeaderLen:hlen]
	ip.ChecksumOK = Checksum(b[:hlen]) == 0

	end := int(ip.TotalLength)
	if end > len(b) {
		// Captured with a small snap length: keep what we have.
		end = len(b)
	}
	return ip, b[hlen:end], nil
}

// ProtocolName returns a short name for an IP protocol number.
func ProtocolName(p uint8) string {
	switch p {
	case ProtoICMP:
		return "ICMP"
	case ProtoTCP:
		return "TCP"
	case ProtoUDP:
		return "UDP"
	default:
		return fmt.Sprintf("IP/%d", p)
	}
}
