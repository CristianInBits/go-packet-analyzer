package decode

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// TCPMinHeaderLen is the size of a TCP header without options.
const TCPMinHeaderLen = 20

// TCP flag bits, as they appear in byte 13 of the header.
const (
	TCPFlagFIN uint8 = 1 << iota // no more data from sender
	TCPFlagSYN                   // synchronise sequence numbers (connection start)
	TCPFlagRST                   // reset the connection
	TCPFlagPSH                   // push buffered data to the application
	TCPFlagACK                   // the Acknowledgment field is valid
	TCPFlagURG                   // the Urgent Pointer field is valid
	TCPFlagECE                   // ECN echo
	TCPFlagCWR                   // congestion window reduced
)

// TCP is a TCP header (RFC 9293).
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|          Source Port          |       Destination Port        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                        Sequence Number                        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                    Acknowledgment Number                      |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|  Data |       |C|E|U|A|P|R|S|F|                               |
//	| Offset| Rsrvd |W|C|R|C|S|S|Y|I|            Window             |
//	|       |       |R|E|G|K|H|T|N|N|                               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|           Checksum            |         Urgent Pointer        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                    Options (if Data Offset > 5)               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// Data Offset counts 32-bit words, like IHL in IPv4.
type TCP struct {
	SrcPort    uint16
	DstPort    uint16
	Seq        uint32
	Ack        uint32
	DataOffset uint8 // header length in 32-bit words
	Flags      uint8
	Window     uint16
	Checksum   uint16
	Urgent     uint16
	Options    []byte
	Payload    []byte

	// ChecksumStatus says whether the checksum (with pseudo-header) verifies.
	ChecksumStatus ChecksumStatus
}

// HeaderLen returns the header length in bytes.
func (t *TCP) HeaderLen() int { return int(t.DataOffset) * 4 }

// Has reports whether every bit of flag is set.
func (t *TCP) Has(flag uint8) bool { return t.Flags&flag == flag }

// DecodeTCP parses a TCP segment. ip is the enclosing IPv4 header, needed to
// verify the checksum (pass nil to skip verification).
func DecodeTCP(b []byte, ip *IPv4) (*TCP, error) {
	if len(b) < TCPMinHeaderLen {
		return nil, fmt.Errorf("tcp: %w: need %d bytes, have %d", ErrTruncated, TCPMinHeaderLen, len(b))
	}
	t := &TCP{
		SrcPort:    binary.BigEndian.Uint16(b[0:2]),
		DstPort:    binary.BigEndian.Uint16(b[2:4]),
		Seq:        binary.BigEndian.Uint32(b[4:8]),
		Ack:        binary.BigEndian.Uint32(b[8:12]),
		DataOffset: b[12] >> 4,
		Flags:      b[13],
		Window:     binary.BigEndian.Uint16(b[14:16]),
		Checksum:   binary.BigEndian.Uint16(b[16:18]),
		Urgent:     binary.BigEndian.Uint16(b[18:20]),
	}
	hlen := t.HeaderLen()
	if hlen < TCPMinHeaderLen {
		return nil, fmt.Errorf("tcp: %w: data offset %d is below the minimum of 5", ErrMalformed, t.DataOffset)
	}
	if len(b) < hlen {
		return nil, fmt.Errorf("tcp: %w: header says %d bytes, have %d", ErrTruncated, hlen, len(b))
	}
	t.Options = b[TCPMinHeaderLen:hlen]
	t.Payload = b[hlen:]
	t.ChecksumStatus = verifyTransport(b, ip)
	return t, nil
}

// FlagString renders the flags tcpdump-style, e.g. "SYN,ACK".
func (t *TCP) FlagString() string {
	names := []struct {
		bit  uint8
		name string
	}{
		{TCPFlagSYN, "SYN"}, {TCPFlagFIN, "FIN"}, {TCPFlagRST, "RST"}, {TCPFlagPSH, "PSH"},
		{TCPFlagACK, "ACK"}, {TCPFlagURG, "URG"}, {TCPFlagECE, "ECE"}, {TCPFlagCWR, "CWR"},
	}
	var parts []string
	for _, n := range names {
		if t.Flags&n.bit != 0 {
			parts = append(parts, n.name)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}
