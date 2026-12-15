// Package filter decides which decoded packets are shown.
//
// It is intentionally simple: a protocol, a host and a port, combined with
// AND. An empty field means "anything". Unlike BPF (the filter language of
// tcpdump), it runs in user space after decoding, which is slower but much
// easier to read.
package filter

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
)

// Filter holds the conditions a packet must meet. The zero value matches
// every packet.
type Filter struct {
	Proto string     // "tcp", "udp", "icmp" or "" for any
	Host  netip.Addr // source or destination; invalid (zero) for any
	Port  uint16     // source or destination port; 0 for any
}

// New validates the user's input and builds a Filter.
func New(proto, host string, port int) (Filter, error) {
	var f Filter

	switch p := strings.ToLower(proto); p {
	case "", "tcp", "udp", "icmp":
		f.Proto = p
	default:
		return f, fmt.Errorf("unknown protocol %q (use tcp, udp or icmp)", proto)
	}

	if host != "" {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			return f, fmt.Errorf("invalid IPv4 address %q", host)
		}
		f.Host = addr
	}

	if port < 0 || port > 65535 {
		return f, fmt.Errorf("port %d out of range 0-65535", port)
	}
	f.Port = uint16(port)

	if f.Port != 0 && f.Proto == "icmp" {
		return f, fmt.Errorf("ICMP has no ports: -port cannot be combined with -proto icmp")
	}
	return f, nil
}

// IsEmpty reports whether the filter lets everything through.
func (f Filter) IsEmpty() bool {
	return f.Proto == "" && !f.Host.IsValid() && f.Port == 0
}

// Match reports whether p satisfies every condition of the filter.
func (f Filter) Match(p *decode.Packet) bool {
	if f.IsEmpty() {
		return true
	}
	// Every condition talks about IPv4 (addresses, ports, IP protocols),
	// so frames like ARP or IPv6 can never match a non-empty filter.
	if p.IPv4 == nil {
		return false
	}

	if f.Proto != "" && !strings.EqualFold(p.Protocol(), f.Proto) {
		return false
	}

	if f.Host.IsValid() && p.IPv4.Src != f.Host && p.IPv4.Dst != f.Host {
		return false
	}

	if f.Port != 0 {
		src, dst, ok := p.Ports()
		if !ok || (src != f.Port && dst != f.Port) {
			return false
		}
	}
	return true
}

// String describes the filter, e.g. "tcp and host 192.0.2.1 and port 443".
func (f Filter) String() string {
	if f.IsEmpty() {
		return "all packets"
	}
	var parts []string
	if f.Proto != "" {
		parts = append(parts, f.Proto)
	}
	if f.Host.IsValid() {
		parts = append(parts, "host "+f.Host.String())
	}
	if f.Port != 0 {
		parts = append(parts, fmt.Sprintf("port %d", f.Port))
	}
	return strings.Join(parts, " and ")
}
