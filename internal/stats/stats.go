// Package stats accumulates traffic counters.
//
// A Collector is NOT safe for concurrent use, on purpose: in the pipeline a
// single goroutine owns it and the other goroutines send it packets over a
// channel. "Don't communicate by sharing memory; share memory by
// communicating" - so there is no mutex here.
package stats

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
)

// Endpoint is one side of a conversation. Port is 0 for ICMP and other
// protocols without ports.
type Endpoint = netip.AddrPort

// ConvKey identifies a conversation in both directions: A->B and B->A
// count as the same conversation, so A is always the "smaller" endpoint.
type ConvKey struct {
	Proto string
	A, B  Endpoint
}

// Conversation holds the counters of one ConvKey.
type Conversation struct {
	Key     ConvKey
	Packets uint64
	Bytes   uint64
}

// Collector counts what goes through the pipeline.
type Collector struct {
	// Seen counts every frame read from the source and DecodeErrors the
	// malformed ones among them. Shown counts the frames that passed the
	// filter; all the other counters refer to shown packets only.
	Seen, Shown  uint64
	Bytes        uint64
	ByProto      map[string]uint64
	DecodeErrors uint64
	BadChecksums uint64

	// First and Last are the timestamps of the first and last shown packet.
	First, Last time.Time

	convs map[ConvKey]*Conversation

	// Counters at the previous Tick, to compute rates over an interval.
	tickPackets, tickBytes uint64
	tickTime               time.Time
}

// New returns an empty Collector.
func New() *Collector {
	return &Collector{
		ByProto: make(map[string]uint64),
		convs:   make(map[ConvKey]*Conversation),
	}
}

// AddSeen counts a frame read from the source, whether shown or not.
func (c *Collector) AddSeen() { c.Seen++ }

// AddDecodeError counts a frame that could not be fully decoded.
func (c *Collector) AddDecodeError() { c.DecodeErrors++ }

// Add counts a packet that passed the filter.
func (c *Collector) Add(p *decode.Packet) {
	c.Shown++
	c.Bytes += uint64(p.WireLen)
	c.ByProto[p.Protocol()]++

	if c.First.IsZero() {
		c.First = p.Timestamp
	}
	c.Last = p.Timestamp

	if (p.IPv4 != nil && !p.IPv4.ChecksumOK) || p.TransportChecksum() == decode.ChecksumBad {
		c.BadChecksums++
	}

	if p.IPv4 == nil {
		return // conversations are tracked for IPv4 only
	}
	sport, dport, _ := p.Ports()
	key := newConvKey(p.Protocol(),
		netip.AddrPortFrom(p.IPv4.Src, sport),
		netip.AddrPortFrom(p.IPv4.Dst, dport))
	conv, ok := c.convs[key]
	if !ok {
		conv = &Conversation{Key: key}
		c.convs[key] = conv
	}
	conv.Packets++
	conv.Bytes += uint64(p.WireLen)
}

func newConvKey(proto string, x, y Endpoint) ConvKey {
	if x.Compare(y) > 0 {
		x, y = y, x
	}
	return ConvKey{Proto: proto, A: x, B: y}
}

// Conversations returns the number of distinct conversations.
func (c *Collector) Conversations() int { return len(c.convs) }

// Top returns the n conversations with the most bytes, largest first.
func (c *Collector) Top(n int) []Conversation {
	all := make([]Conversation, 0, len(c.convs))
	for _, conv := range c.convs {
		all = append(all, *conv)
	}
	slices.SortFunc(all, func(a, b Conversation) int {
		if r := cmp.Compare(b.Bytes, a.Bytes); r != 0 {
			return r
		}
		// Tie-break on the key so the output is deterministic.
		if r := a.Key.A.Compare(b.Key.A); r != 0 {
			return r
		}
		return a.Key.B.Compare(b.Key.B)
	})
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// Rate is a throughput measurement.
type Rate struct {
	PacketsPerSec float64
	BitsPerSec    float64
}

// Tick returns the rate since the previous call and starts a new interval.
// It is used for the periodic statistics of a live capture; the first call
// only starts the clock and returns a zero Rate.
func (c *Collector) Tick(now time.Time) Rate {
	var r Rate
	if !c.tickTime.IsZero() {
		r = rate(c.Shown-c.tickPackets, c.Bytes-c.tickBytes, now.Sub(c.tickTime))
	}
	c.tickPackets, c.tickBytes, c.tickTime = c.Shown, c.Bytes, now
	return r
}

// Average returns the mean rate between the first and the last packet,
// measured with the packets' own timestamps (right for .pcap files, which
// are read much faster than they were captured).
func (c *Collector) Average() Rate {
	return c.Over(c.Last.Sub(c.First))
}

// Over returns the mean rate of all shown packets over a duration d (for a
// live capture: how long we have been listening).
func (c *Collector) Over(d time.Duration) Rate {
	return rate(c.Shown, c.Bytes, d)
}

func rate(packets, bytes uint64, d time.Duration) Rate {
	secs := d.Seconds()
	if secs <= 0 {
		return Rate{}
	}
	return Rate{
		PacketsPerSec: float64(packets) / secs,
		BitsPerSec:    float64(bytes) * 8 / secs,
	}
}
