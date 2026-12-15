package decode

import (
	"encoding/binary"
	"fmt"
)

// ICMPHeaderLen is the size of the common ICMP header.
const ICMPHeaderLen = 8

// ICMP is the common part of an ICMP message (RFC 792). It is what `ping`
// uses (types 8 and 0). The last 4 bytes depend on the type; for echo
// messages they hold an identifier and a sequence number.
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|     Type      |     Code      |          Checksum             |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|     Identifier (echo)         |   Sequence Number (echo)      |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
type ICMP struct {
	Type     uint8
	Code     uint8
	Checksum uint16
	ID       uint16
	Seq      uint16
	Payload  []byte

	// ICMP's checksum covers the whole message but, unlike TCP/UDP,
	// has no pseudo-header.
	ChecksumStatus ChecksumStatus
}

// DecodeICMP parses an ICMP message. ip is used to know whether the message
// is complete (a fragment cannot be verified); pass nil to skip verification.
func DecodeICMP(b []byte, ip *IPv4) (*ICMP, error) {
	if len(b) < ICMPHeaderLen {
		return nil, fmt.Errorf("icmp: %w: need %d bytes, have %d", ErrTruncated, ICMPHeaderLen, len(b))
	}
	m := &ICMP{
		Type:     b[0],
		Code:     b[1],
		Checksum: binary.BigEndian.Uint16(b[2:4]),
		ID:       binary.BigEndian.Uint16(b[4:6]),
		Seq:      binary.BigEndian.Uint16(b[6:8]),
		Payload:  b[ICMPHeaderLen:],
	}
	switch {
	case ip == nil:
		m.ChecksumStatus = ChecksumUnknown
	case !complete(b, ip):
		m.ChecksumStatus = ChecksumUnknown
	case Checksum(b) == 0:
		m.ChecksumStatus = ChecksumOK
	default:
		m.ChecksumStatus = ChecksumBad
	}
	return m, nil
}

// TypeName describes the most common ICMP types.
func (m *ICMP) TypeName() string {
	switch m.Type {
	case 0:
		return "echo reply"
	case 3:
		return "destination unreachable"
	case 5:
		return "redirect"
	case 8:
		return "echo request"
	case 11:
		return "time exceeded"
	default:
		return fmt.Sprintf("type %d", m.Type)
	}
}
