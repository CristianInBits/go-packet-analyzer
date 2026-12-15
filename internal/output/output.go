// Package output formats packets and statistics as text tables for the
// terminal, optionally with ANSI colours.
package output

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
	"github.com/CristianInBits/go-packet-analyzer/internal/stats"
)

// ANSI escape codes. Terminals interpret "\x1b[<n>m" as a style change.
const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[2m"
	red     = "\x1b[31m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	blue    = "\x1b[34m"
	magenta = "\x1b[35m"
	cyan    = "\x1b[36m"
	gray    = "\x1b[90m"

	// ClearScreen moves the cursor home and clears the terminal.
	ClearScreen = "\x1b[H\x1b[2J"
)

// Printer writes packet lines and statistics to an io.Writer.
// Like the statistics, it is used by a single goroutine.
type Printer struct {
	w     io.Writer
	color bool
	start time.Time // timestamp of the first packet, for relative times

	// base holds the first sequence number seen in each direction of each
	// TCP connection, to show relative sequence numbers (see relSeq).
	base map[direction]uint32
}

// direction is one way of a TCP connection.
type direction struct{ from, to netip.AddrPort }

// NewPrinter returns a Printer. With color=false it prints plain text,
// which is what you want when redirecting to a file.
func NewPrinter(w io.Writer, color bool) *Printer {
	return &Printer{w: w, color: color, base: make(map[direction]uint32)}
}

// paint wraps s in a colour code when colours are enabled.
func (pr *Printer) paint(code, s string) string {
	if !pr.color {
		return s
	}
	return code + s + reset
}

const lineFormat = "%5s  %10s  %-5s  %-21s  %-21s  %5s  %s\n"

// Clear clears the terminal (only when colours, i.e. a terminal, are in use).
func (pr *Printer) Clear() {
	if pr.color {
		fmt.Fprint(pr.w, ClearScreen)
	}
}

// Header prints the column titles of the packet table.
func (pr *Printer) Header() {
	h := fmt.Sprintf(lineFormat, "#", "TIME", "PROTO", "SOURCE", "DESTINATION", "LEN", "INFO")
	fmt.Fprint(pr.w, pr.paint(bold, h))
}

// Packet prints one row of the packet table. n is the packet number and
// derr the decode error, if any.
func (pr *Printer) Packet(n uint64, p *decode.Packet, derr error) {
	if pr.start.IsZero() {
		pr.start = p.Timestamp
	}
	rel := p.Timestamp.Sub(pr.start).Seconds()
	proto := p.Protocol()
	src, dst := endpoints(p)
	info := pr.info(p, derr)

	line := fmt.Sprintf(lineFormat,
		fmt.Sprint(n), fmt.Sprintf("%.6f", rel), proto, src, dst, fmt.Sprint(p.WireLen), info)
	fmt.Fprint(pr.w, pr.paint(protoColor(proto), line))
}

// endpoints returns "ip:port" for each side, or MAC addresses for frames
// that are not IPv4.
func endpoints(p *decode.Packet) (string, string) {
	if p.IPv4 == nil {
		if p.Ethernet.Src == nil {
			return "?", "?"
		}
		return p.Ethernet.Src.String(), p.Ethernet.Dst.String()
	}
	if sport, dport, ok := p.Ports(); ok {
		return fmt.Sprintf("%s:%d", p.IPv4.Src, sport), fmt.Sprintf("%s:%d", p.IPv4.Dst, dport)
	}
	return p.IPv4.Src.String(), p.IPv4.Dst.String()
}

// info builds the free-text column: flags, lengths, services and warnings.
func (pr *Printer) info(p *decode.Packet, derr error) string {
	var b strings.Builder
	switch {
	case p.TCP != nil:
		t := p.TCP
		seq, ack := pr.relSeq(p)
		fmt.Fprintf(&b, "[%s] seq=%d", t.FlagString(), seq)
		if t.Has(decode.TCPFlagACK) {
			fmt.Fprintf(&b, " ack=%d", ack)
		}
		fmt.Fprintf(&b, " win=%d len=%d", t.Window, len(t.Payload))
		addService(&b, "tcp", t.SrcPort, t.DstPort)
	case p.UDP != nil:
		fmt.Fprintf(&b, "len=%d", len(p.UDP.Payload))
		addService(&b, "udp", p.UDP.SrcPort, p.UDP.DstPort)
	case p.ICMP != nil:
		b.WriteString(p.ICMP.TypeName())
		if p.ICMP.Type == 0 || p.ICMP.Type == 8 {
			fmt.Fprintf(&b, " id=%d seq=%d", p.ICMP.ID, p.ICMP.Seq)
		}
	case p.IPv4 != nil && p.IPv4.FragOffset != 0:
		fmt.Fprintf(&b, "%s fragment, offset=%d bytes (no transport header)",
			decode.ProtocolName(p.IPv4.Protocol), int(p.IPv4.FragOffset)*8)
	case p.IPv4 != nil:
		fmt.Fprintf(&b, "IP protocol %d (not decoded)", p.IPv4.Protocol)
	case derr == nil && p.Ethernet.Src != nil:
		fmt.Fprintf(&b, "EtherType 0x%04x (not decoded)", p.Ethernet.EtherType)
	}

	if p.IPv4 != nil {
		if p.IPv4.MoreFrags && p.IPv4.FragOffset == 0 {
			b.WriteString(" (first fragment)")
		}
		if !p.IPv4.ChecksumOK {
			b.WriteString(pr.paint(red, " [bad IP csum]"))
		}
	}
	if p.TransportChecksum() == decode.ChecksumBad {
		b.WriteString(pr.paint(red, fmt.Sprintf(" [bad %s csum]", p.Protocol())))
	}
	if derr != nil {
		if b.Len() > 0 {
			b.WriteString(" ")
		}
		b.WriteString(pr.paint(red, "[malformed: "+derr.Error()+"]"))
	}
	return b.String()
}

// relSeq returns the sequence and acknowledgment numbers relative to the
// first sequence number of each direction, as Wireshark does by default.
//
// Each side picks a random Initial Sequence Number (ISN) when it opens a
// connection (RFC 6528, to make spoofing harder), so absolute numbers like
// 2206384254 say little. Relative to the ISN, the SYN is seq=0 and the first
// data byte is seq=1, which is much easier to follow.
func (pr *Printer) relSeq(p *decode.Packet) (seq, ack uint32) {
	t := p.TCP
	fwd := direction{
		from: netip.AddrPortFrom(p.IPv4.Src, t.SrcPort),
		to:   netip.AddrPortFrom(p.IPv4.Dst, t.DstPort),
	}
	rev := direction{from: fwd.to, to: fwd.from}

	switch _, seen := pr.base[fwd]; {
	case t.Has(decode.TCPFlagSYN):
		pr.base[fwd] = t.Seq // a SYN starts a new connection: it is seq=0
	case !seen:
		// We joined an existing connection: call its first byte seq=1.
		pr.base[fwd] = t.Seq - 1
	}
	if _, seen := pr.base[rev]; !seen && t.Has(decode.TCPFlagACK) {
		// We have not seen the other side yet: assume this ACK is for its
		// first byte, so that it shows as ack=1.
		pr.base[rev] = t.Ack - 1
	}
	// uint32 arithmetic wraps around, exactly like TCP sequence numbers.
	return t.Seq - pr.base[fwd], t.Ack - pr.base[rev]
}

// wellKnown maps a few common ports to the service usually behind them.
var wellKnown = map[string]map[uint16]string{
	"tcp": {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
		143: "IMAP", 443: "HTTPS", 3306: "MySQL", 5432: "PostgreSQL", 8080: "HTTP-alt"},
	"udp": {53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NetBIOS",
		443: "QUIC", 1900: "SSDP", 5353: "mDNS"},
}

func addService(b *strings.Builder, proto string, src, dst uint16) {
	names := wellKnown[proto]
	if s, ok := names[dst]; ok {
		b.WriteString(" " + s)
	} else if s, ok := names[src]; ok {
		b.WriteString(" " + s)
	}
}

func protoColor(proto string) string {
	switch proto {
	case "TCP":
		return cyan
	case "UDP":
		return green
	case "ICMP":
		return magenta
	case "IPv4":
		return yellow
	default:
		return gray
	}
}

// Stats prints the statistics table. elapsed is the capture duration and
// r the throughput to show.
func (pr *Printer) Stats(c *stats.Collector, elapsed time.Duration, r stats.Rate) {
	w := pr.w
	title := fmt.Sprintf("── Statistics · %s ", elapsed.Round(100*time.Millisecond))
	fmt.Fprintln(w)
	fmt.Fprintln(w, pr.paint(bold, title+strings.Repeat("─", max(0, 78-len([]rune(title))))))

	fmt.Fprintf(w, "  %-14s %s shown / %s seen   %s\n", "Packets",
		pr.paint(bold, thousands(c.Shown)), thousands(c.Seen), humanBytes(c.Bytes))
	fmt.Fprintf(w, "  %-14s %.1f pkt/s   %s\n", "Rate", r.PacketsPerSec, humanBits(r.BitsPerSec))
	problems := pr.alert(c.DecodeErrors, "malformed packet") + ", " + pr.alert(c.BadChecksums, "bad checksum")
	if c.BadChecksums > 0 {
		problems += pr.paint(dim, " (often checksum offload, see README)")
	}
	fmt.Fprintf(w, "  %-14s %s\n", "Problems", problems)

	if c.Shown > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, pr.paint(dim, fmt.Sprintf("  %-8s %8s  %s", "PROTOCOL", "PACKETS", "SHARE")))
		for _, name := range protoOrder(c.ByProto) {
			n := c.ByProto[name]
			share := float64(n) / float64(c.Shown)
			fmt.Fprintf(w, "  %s %8s  %s %5.1f%%\n",
				pr.paint(protoColor(name), fmt.Sprintf("%-8s", name)), thousands(n),
				pr.bar(share, 24, protoColor(name)), share*100)
		}
	}

	if top := c.Top(5); len(top) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, pr.paint(dim, fmt.Sprintf("  %-5s  %-21s     %-21s  %7s  %9s",
			"TOP", "ENDPOINT A", "ENDPOINT B", "PACKETS", "BYTES")))
		for _, conv := range top {
			fmt.Fprintf(w, "  %s  %-21s <-> %-21s  %7s  %9s\n",
				pr.paint(protoColor(conv.Key.Proto), fmt.Sprintf("%-5s", conv.Key.Proto)),
				endpointString(conv.Key.A), endpointString(conv.Key.B),
				thousands(conv.Packets), humanBytes(conv.Bytes))
		}
		if n := c.Conversations(); n > len(top) {
			fmt.Fprintf(w, "  %s\n", pr.paint(dim, fmt.Sprintf("... and %d more conversations", n-len(top))))
		}
	}
	fmt.Fprintln(w)
}

// protoOrder lists protocols from most to least packets.
func protoOrder(m map[string]uint64) []string {
	names := slices.Collect(maps.Keys(m))
	slices.SortFunc(names, func(a, b string) int {
		if r := cmp.Compare(m[b], m[a]); r != 0 {
			return r // more packets first
		}
		return cmp.Compare(a, b) // then alphabetical, so the order is stable
	})
	return names
}

func endpointString(e stats.Endpoint) string {
	if e.Port() == 0 {
		return e.Addr().String()
	}
	return e.String()
}

// bar draws a horizontal bar of the given width for a fraction in [0, 1].
func (pr *Printer) bar(frac float64, width int, color string) string {
	full := int(frac*float64(width) + 0.5)
	return pr.paint(color, strings.Repeat("━", full)) + pr.paint(gray, strings.Repeat("─", width-full))
}

// alert is plural, in red when the count is not zero.
func (pr *Printer) alert(n uint64, noun string) string {
	if n == 0 {
		return plural(n, noun)
	}
	return pr.paint(red, plural(n, noun))
}

// plural formats a count with a noun: "1 bad checksum", "2 bad checksums".
func plural(n uint64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return thousands(n) + " " + noun + "s"
}

// thousands formats 1234567 as "1,234,567".
func thousands(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func humanBytes(b uint64) string {
	return human(float64(b), "B")
}

func humanBits(bps float64) string {
	return human(bps, "bit/s")
}

// human uses SI prefixes (powers of 1000), like network equipment does.
func human(v float64, unit string) string {
	prefixes := []string{"", "k", "M", "G", "T"}
	i := 0
	for v >= 1000 && i < len(prefixes)-1 {
		v /= 1000
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f %s", v, unit)
	}
	return fmt.Sprintf("%.1f %s%s", v, prefixes[i], unit)
}
