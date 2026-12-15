package stats

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
)

var t0 = time.Unix(1_700_000_000, 0)

func udp(src, dst string, sport, dport uint16, size int, at time.Duration) *decode.Packet {
	return &decode.Packet{
		Timestamp: t0.Add(at),
		WireLen:   size,
		Ethernet:  decode.Ethernet{EtherType: decode.EtherTypeIPv4},
		IPv4: &decode.IPv4{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst),
			Protocol: decode.ProtoUDP, ChecksumOK: true},
		UDP: &decode.UDP{SrcPort: sport, DstPort: dport, ChecksumStatus: decode.ChecksumOK},
	}
}

func TestConversationsAreBidirectional(t *testing.T) {
	c := New()
	c.Add(udp("192.0.2.10", "198.51.100.53", 53000, 53, 100, 0))
	c.Add(udp("198.51.100.53", "192.0.2.10", 53, 53000, 200, time.Second))  // the reply
	c.Add(udp("192.0.2.10", "198.51.100.53", 53001, 53, 50, 2*time.Second)) // another flow

	if got := c.Conversations(); got != 2 {
		t.Fatalf("Conversations() = %d, want 2", got)
	}
	top := c.Top(10)
	if top[0].Packets != 2 || top[0].Bytes != 300 {
		t.Errorf("top conversation = %+v, want 2 packets / 300 bytes", top[0])
	}
	if top[1].Bytes != 50 {
		t.Errorf("second conversation = %+v, want 50 bytes", top[1])
	}
}

func TestTopLimitsAndOrders(t *testing.T) {
	c := New()
	for i := range 8 {
		c.Add(udp("192.0.2.10", "198.51.100.53", uint16(40000+i), 53, 100*(i+1), 0))
	}
	top := c.Top(3)
	if len(top) != 3 {
		t.Fatalf("len(Top(3)) = %d", len(top))
	}
	for i, want := range []uint64{800, 700, 600} {
		if top[i].Bytes != want {
			t.Errorf("Top[%d].Bytes = %d, want %d", i, top[i].Bytes, want)
		}
	}
}

func TestCounters(t *testing.T) {
	c := New()
	good := udp("192.0.2.10", "198.51.100.53", 1, 2, 100, 0)
	bad := udp("192.0.2.10", "198.51.100.53", 1, 2, 100, 0)
	bad.UDP.ChecksumStatus = decode.ChecksumBad
	arp := &decode.Packet{WireLen: 60, Ethernet: decode.Ethernet{EtherType: decode.EtherTypeARP}}

	for _, p := range []*decode.Packet{good, bad, arp} {
		c.AddSeen()
		c.Add(p)
	}
	c.AddSeen() // a packet that did not pass the filter
	c.AddDecodeError()

	if c.Seen != 4 || c.Shown != 3 {
		t.Errorf("Seen/Shown = %d/%d, want 4/3", c.Seen, c.Shown)
	}
	if c.Bytes != 260 {
		t.Errorf("Bytes = %d, want 260", c.Bytes)
	}
	if c.ByProto["UDP"] != 2 || c.ByProto["ARP"] != 1 {
		t.Errorf("ByProto = %v", c.ByProto)
	}
	if c.BadChecksums != 1 || c.DecodeErrors != 1 {
		t.Errorf("BadChecksums/DecodeErrors = %d/%d, want 1/1", c.BadChecksums, c.DecodeErrors)
	}
}

func TestRates(t *testing.T) {
	c := New()
	// 11 packets of 125 bytes over 10 seconds.
	for i := range 11 {
		c.Add(udp("192.0.2.10", "198.51.100.53", 1, 2, 125, time.Duration(i)*time.Second))
	}
	avg := c.Average()
	if math.Abs(avg.PacketsPerSec-1.1) > 1e-9 {
		t.Errorf("Average pkt/s = %v, want 1.1", avg.PacketsPerSec)
	}
	if math.Abs(avg.BitsPerSec-1100) > 1e-9 { // 11*125*8 / 10
		t.Errorf("Average bit/s = %v, want 1100", avg.BitsPerSec)
	}

	// Tick measures only what happened since the previous tick.
	c.Tick(t0.Add(10 * time.Second))
	c.Add(udp("192.0.2.10", "198.51.100.53", 1, 2, 125, 11*time.Second))
	c.Add(udp("192.0.2.10", "198.51.100.53", 1, 2, 125, 11*time.Second))
	r := c.Tick(t0.Add(12 * time.Second))
	if math.Abs(r.PacketsPerSec-1) > 1e-9 {
		t.Errorf("Tick pkt/s = %v, want 1", r.PacketsPerSec)
	}

	if got := New().Average(); got != (Rate{}) {
		t.Errorf("empty Average = %+v, want zero", got)
	}
}
