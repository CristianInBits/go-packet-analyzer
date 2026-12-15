package decode

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// The helpers below build frames byte by byte, so each test can break
// exactly one field.

var (
	srcIP = netip.MustParseAddr("192.0.2.1")
	dstIP = netip.MustParseAddr("198.51.100.2")
)

func ethernetHeader(etherType uint16) []byte {
	h := make([]byte, EthernetHeaderLen)
	copy(h[0:6], []byte{0x02, 0, 0, 0, 0, 0x02})  // dst
	copy(h[6:12], []byte{0x02, 0, 0, 0, 0, 0x01}) // src
	binary.BigEndian.PutUint16(h[12:14], etherType)
	return h
}

// ipv4Header returns a 20-byte header with a correct checksum.
func ipv4Header(proto uint8, payloadLen int) []byte {
	h := make([]byte, IPv4MinHeaderLen)
	h[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4MinHeaderLen+payloadLen))
	binary.BigEndian.PutUint16(h[4:6], 0x1c46)
	h[6] = 0x40 // DF
	h[8] = 64
	h[9] = proto
	src, dst := srcIP.As4(), dstIP.As4()
	copy(h[12:16], src[:])
	copy(h[16:20], dst[:])
	binary.BigEndian.PutUint16(h[10:12], Checksum(h))
	return h
}

// udpSegment returns a UDP header plus payload with a correct checksum.
func udpSegment(payload []byte) []byte {
	s := make([]byte, UDPHeaderLen+len(payload))
	binary.BigEndian.PutUint16(s[0:2], 40000)
	binary.BigEndian.PutUint16(s[2:4], 53)
	binary.BigEndian.PutUint16(s[4:6], uint16(len(s)))
	copy(s[8:], payload)
	ip := &IPv4{Src: srcIP, Dst: dstIP, Protocol: ProtoUDP}
	binary.BigEndian.PutUint16(s[6:8], Checksum(pseudoHeader(ip, len(s)), s))
	return s
}

// tcpSegment returns a 20-byte TCP header with the given flags (checksum 0).
func tcpSegment(flags uint8) []byte {
	s := make([]byte, TCPMinHeaderLen)
	binary.BigEndian.PutUint16(s[0:2], 51000)
	binary.BigEndian.PutUint16(s[2:4], 443)
	binary.BigEndian.PutUint32(s[4:8], 1)
	s[12] = 5 << 4
	s[13] = flags
	binary.BigEndian.PutUint16(s[14:16], 1024)
	return s
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestDecodeErrors(t *testing.T) {
	withByte := func(b []byte, i int, v byte) []byte {
		c := append([]byte(nil), b...)
		c[i] = v
		return c
	}
	eth := ethernetHeader(EtherTypeIPv4)
	udp := udpSegment([]byte("abcd"))
	goodIP := ipv4Header(ProtoUDP, len(udp))

	tests := []struct {
		name    string
		frame   []byte
		wantErr error
	}{
		{"ethernet too short", make([]byte, 10), ErrTruncated},
		{"ipv4 too short", concat(eth, goodIP[:12]), ErrTruncated},
		{"ipv4 wrong version", concat(eth, withByte(goodIP, 0, 0x65), udp), ErrMalformed},
		{"ipv4 IHL below 5", concat(eth, withByte(goodIP, 0, 0x44), udp), ErrMalformed},
		{"ipv4 IHL beyond data", concat(eth, withByte(goodIP, 0, 0x4F)), ErrTruncated},
		{"ipv4 total length below header", concat(eth, withByte(withByte(goodIP, 2, 0), 3, 10), udp), ErrMalformed},
		{"tcp too short", concat(eth, ipv4Header(ProtoTCP, 10), make([]byte, 10)), ErrTruncated},
		{"tcp data offset below 5", concat(eth, ipv4Header(ProtoTCP, 20), withByte(tcpSegment(0), 12, 4<<4)), ErrMalformed},
		{"tcp data offset beyond data", concat(eth, ipv4Header(ProtoTCP, 20), withByte(tcpSegment(0), 12, 15<<4)), ErrTruncated},
		{"udp too short", concat(eth, ipv4Header(ProtoUDP, 4), make([]byte, 4)), ErrTruncated},
		{"udp length below 8", concat(eth, goodIP, withByte(udp, 5, 4)), ErrMalformed},
		{"icmp too short", concat(eth, ipv4Header(ProtoICMP, 4), make([]byte, 4)), ErrTruncated},
		{"valid udp", concat(eth, goodIP, udp), nil},
		{"arp is not an error", concat(ethernetHeader(EtherTypeARP), make([]byte, 28)), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Decode(tt.frame, time.Time{}, len(tt.frame))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Decode() error = %v, want %v", err, tt.wantErr)
			}
			if p == nil {
				t.Fatal("Decode() returned a nil packet; it must always return what it decoded")
			}
		})
	}
}

// Ethernet pads short frames to 60 bytes. The padding must not be taken as
// UDP payload, and the checksum must still verify.
func TestEthernetPaddingIsTrimmed(t *testing.T) {
	udp := udpSegment([]byte("hi"))
	frame := concat(ethernetHeader(EtherTypeIPv4), ipv4Header(ProtoUDP, len(udp)), udp)
	frame = append(frame, make([]byte, 60-len(frame))...) // padding

	p, err := Decode(frame, time.Time{}, len(frame))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(p.UDP.Payload); got != "hi" {
		t.Errorf("payload = %q, want %q", got, "hi")
	}
	if p.UDP.ChecksumStatus != ChecksumOK {
		t.Errorf("checksum status = %v, want ok", p.UDP.ChecksumStatus)
	}
}

// A capture cut short by a snap length cannot verify transport checksums,
// but it must still decode the headers it has.
func TestTruncatedCaptureChecksumUnknown(t *testing.T) {
	udp := udpSegment(make([]byte, 100))
	frame := concat(ethernetHeader(EtherTypeIPv4), ipv4Header(ProtoUDP, len(udp)), udp)
	snap := frame[:EthernetHeaderLen+IPv4MinHeaderLen+UDPHeaderLen+10]

	p, err := Decode(snap, time.Time{}, len(frame))
	if err != nil {
		t.Fatal(err)
	}
	if p.UDP == nil || p.UDP.DstPort != 53 {
		t.Fatalf("UDP header not decoded: %+v", p.UDP)
	}
	if p.UDP.ChecksumStatus != ChecksumUnknown {
		t.Errorf("checksum status = %v, want unknown", p.UDP.ChecksumStatus)
	}
	if p.WireLen != len(frame) {
		t.Errorf("WireLen = %d, want %d", p.WireLen, len(frame))
	}
}

func TestTCPFlags(t *testing.T) {
	tests := []struct {
		flags uint8
		want  string
	}{
		{TCPFlagSYN, "SYN"},
		{TCPFlagSYN | TCPFlagACK, "SYN,ACK"},
		{TCPFlagPSH | TCPFlagACK, "PSH,ACK"},
		{TCPFlagFIN | TCPFlagACK, "FIN,ACK"},
		{TCPFlagRST, "RST"},
		{0, "none"},
		{0xFF, "SYN,FIN,RST,PSH,ACK,URG,ECE,CWR"},
	}
	for _, tt := range tests {
		frame := concat(ethernetHeader(EtherTypeIPv4), ipv4Header(ProtoTCP, 20), tcpSegment(tt.flags))
		p, err := Decode(frame, time.Time{}, len(frame))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.TCP.FlagString(); got != tt.want {
			t.Errorf("flags %08b: FlagString() = %q, want %q", tt.flags, got, tt.want)
		}
		if got := p.TCP.Flags; got != tt.flags {
			t.Errorf("Flags = %08b, want %08b", got, tt.flags)
		}
	}
}

func TestIPv4Fields(t *testing.T) {
	h := ipv4Header(ProtoUDP, 0)
	h[1] = 0b101110_01      // DSCP 46 (expedited forwarding), ECN 1
	h[6], h[7] = 0x20, 0x10 // MF set, offset 16 (x8 = 128 bytes)
	binary.BigEndian.PutUint16(h[10:12], 0)
	binary.BigEndian.PutUint16(h[10:12], Checksum(h))

	ip, _, err := DecodeIPv4(h)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"Version", ip.Version, uint8(4)},
		{"IHL", ip.IHL, uint8(5)},
		{"DSCP", ip.DSCP, uint8(46)},
		{"ECN", ip.ECN, uint8(1)},
		{"ID", ip.ID, uint16(0x1c46)},
		{"DontFrag", ip.DontFrag, false},
		{"MoreFrags", ip.MoreFrags, true},
		{"FragOffset", ip.FragOffset, uint16(16)},
		{"TTL", ip.TTL, uint8(64)},
		{"Protocol", ip.Protocol, ProtoUDP},
		{"Src", ip.Src, srcIP},
		{"Dst", ip.Dst, dstIP},
		{"ChecksumOK", ip.ChecksumOK, true},
		{"IsFragment", ip.IsFragment(), true},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}
