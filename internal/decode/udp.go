package decode

import (
	"encoding/binary"
	"fmt"
)

// UDPHeaderLen is the fixed size of a UDP header.
const UDPHeaderLen = 8

// UDP is a UDP header (RFC 768). It is much simpler than TCP: no connection,
// no sequence numbers, no retransmission. Just ports, a length and a checksum.
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|          Source Port          |       Destination Port        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|            Length             |           Checksum            |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                          Payload ...                          |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// Length covers header + payload. Over IPv4 a checksum of 0 means
// "the sender did not compute one".
type UDP struct {
	SrcPort  uint16
	DstPort  uint16
	Length   uint16
	Checksum uint16
	Payload  []byte

	ChecksumStatus ChecksumStatus
}

// DecodeUDP parses a UDP datagram. ip is the enclosing IPv4 header, needed
// to verify the checksum (pass nil to skip verification).
func DecodeUDP(b []byte, ip *IPv4) (*UDP, error) {
	if len(b) < UDPHeaderLen {
		return nil, fmt.Errorf("udp: %w: need %d bytes, have %d", ErrTruncated, UDPHeaderLen, len(b))
	}
	u := &UDP{
		SrcPort:  binary.BigEndian.Uint16(b[0:2]),
		DstPort:  binary.BigEndian.Uint16(b[2:4]),
		Length:   binary.BigEndian.Uint16(b[4:6]),
		Checksum: binary.BigEndian.Uint16(b[6:8]),
	}
	if u.Length < UDPHeaderLen {
		return nil, fmt.Errorf("udp: %w: length %d is below the header size", ErrMalformed, u.Length)
	}
	end := int(u.Length)
	if end > len(b) {
		end = len(b) // truncated capture
	}
	u.Payload = b[UDPHeaderLen:end]

	if u.Checksum == 0 {
		u.ChecksumStatus = ChecksumNotPresent
	} else {
		u.ChecksumStatus = verifyTransport(b[:end], ip)
	}
	return u, nil
}
