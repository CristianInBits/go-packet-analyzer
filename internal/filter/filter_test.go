package filter

import (
	"net/netip"
	"testing"

	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
)

func tcpPacket(src, dst string, sport, dport uint16) *decode.Packet {
	return &decode.Packet{
		Ethernet: decode.Ethernet{EtherType: decode.EtherTypeIPv4},
		IPv4:     &decode.IPv4{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Protocol: decode.ProtoTCP},
		TCP:      &decode.TCP{SrcPort: sport, DstPort: dport},
	}
}

func udpPacket(src, dst string, sport, dport uint16) *decode.Packet {
	return &decode.Packet{
		Ethernet: decode.Ethernet{EtherType: decode.EtherTypeIPv4},
		IPv4:     &decode.IPv4{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Protocol: decode.ProtoUDP},
		UDP:      &decode.UDP{SrcPort: sport, DstPort: dport},
	}
}

func icmpPacket(src, dst string) *decode.Packet {
	return &decode.Packet{
		Ethernet: decode.Ethernet{EtherType: decode.EtherTypeIPv4},
		IPv4:     &decode.IPv4{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Protocol: decode.ProtoICMP},
		ICMP:     &decode.ICMP{Type: 8},
	}
}

var arpPacket = &decode.Packet{Ethernet: decode.Ethernet{EtherType: decode.EtherTypeARP}}

func TestMatch(t *testing.T) {
	https := tcpPacket("192.0.2.10", "198.51.100.7", 51514, 443)
	dns := udpPacket("192.0.2.10", "198.51.100.53", 53000, 53)
	ping := icmpPacket("192.0.2.10", "198.51.100.1")

	tests := []struct {
		name  string
		proto string
		host  string
		port  int
		pkt   *decode.Packet
		want  bool
	}{
		{"empty filter matches tcp", "", "", 0, https, true},
		{"empty filter matches arp", "", "", 0, arpPacket, true},
		{"proto tcp matches tcp", "tcp", "", 0, https, true},
		{"proto is case-insensitive", "TCP", "", 0, https, true},
		{"proto tcp rejects udp", "tcp", "", 0, dns, false},
		{"proto icmp matches ping", "icmp", "", 0, ping, true},
		{"host matches source", "", "192.0.2.10", 0, https, true},
		{"host matches destination", "", "198.51.100.7", 0, https, true},
		{"host rejects other", "", "203.0.113.1", 0, https, false},
		{"port matches destination", "", "", 443, https, true},
		{"port matches source", "", "", 51514, https, true},
		{"port rejects other", "", "", 80, https, false},
		{"port rejects icmp (no ports)", "", "", 443, ping, false},
		{"all conditions true", "udp", "198.51.100.53", 53, dns, true},
		{"one condition false", "udp", "198.51.100.53", 54, dns, false},
		{"non-empty filter rejects arp", "", "", 53, arpPacket, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := New(tt.proto, tt.host, tt.port)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.Match(tt.pkt); got != tt.want {
				t.Errorf("Match() = %v, want %v (filter: %s)", got, tt.want, f)
			}
		})
	}
}

func TestNewRejectsBadInput(t *testing.T) {
	tests := []struct {
		name  string
		proto string
		host  string
		port  int
	}{
		{"unknown protocol", "sctp", "", 0},
		{"bad address", "", "999.1.1.1", 0},
		{"ipv6 address", "", "2001:db8::1", 0},
		{"negative port", "", "", -1},
		{"port too big", "", "", 70000},
		{"icmp with port", "icmp", "", 80},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.proto, tt.host, tt.port); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestString(t *testing.T) {
	f, err := New("tcp", "192.0.2.1", 443)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.String(), "tcp and host 192.0.2.1 and port 443"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if got := (Filter{}).String(); got != "all packets" {
		t.Errorf("empty String() = %q", got)
	}
}
