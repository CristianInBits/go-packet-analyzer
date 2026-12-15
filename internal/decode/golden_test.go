package decode_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CristianInBits/go-packet-analyzer/internal/capture"
	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
)

// expected mirrors one entry of testdata/sample.expected.json, which is what
// Scapy (an independent decoder, see scripts/gen_testdata.py) found in each
// frame of testdata/sample.pcap. Pointers distinguish "absent" from zero.
type expected struct {
	WireLen           int     `json:"wire_len"`
	EtherType         uint16  `json:"ethertype"`
	Proto             string  `json:"proto"`
	Error             bool    `json:"error"`
	Src               *string `json:"src"`
	Dst               *string `json:"dst"`
	IHL               *uint8  `json:"ihl"`
	TTL               *uint8  `json:"ttl"`
	ID                *uint16 `json:"id"`
	TotalLength       *uint16 `json:"total_length"`
	DF                *bool   `json:"df"`
	MF                *bool   `json:"mf"`
	FragOffset        *uint16 `json:"frag_offset"`
	IPChecksumOK      *bool   `json:"ip_checksum_ok"`
	SPort             *uint16 `json:"sport"`
	DPort             *uint16 `json:"dport"`
	Seq               *uint32 `json:"seq"`
	Ack               *uint32 `json:"ack"`
	Flags             *uint8  `json:"flags"`
	Window            *uint16 `json:"window"`
	DataOffset        *uint8  `json:"data_offset"`
	PayloadLen        *int    `json:"payload_len"`
	UDPLength         *uint16 `json:"udp_length"`
	ICMPType          *uint8  `json:"icmp_type"`
	ICMPCode          *uint8  `json:"icmp_code"`
	ICMPID            *uint16 `json:"icmp_id"`
	ICMPSeq           *uint16 `json:"icmp_seq"`
	TransportChecksum *string `json:"transport_checksum"`
}

// TestAgainstScapy decodes every frame of the sample capture and compares
// each field with Scapy's decoding.
func TestAgainstScapy(t *testing.T) {
	crossCheck(t, "../../testdata/sample.pcap")
}

// TestAgainstScapyExternal does the same for any capture of your own:
//
//	python scripts/gen_testdata.py --describe /path/my.pcap
//	CROSSCHECK_PCAP=/path/my.pcap go test ./internal/decode -run Scapy -v
func TestAgainstScapyExternal(t *testing.T) {
	path := os.Getenv("CROSSCHECK_PCAP")
	if path == "" {
		t.Skip("set CROSSCHECK_PCAP to cross-check your own capture")
	}
	crossCheck(t, path)
}

// crossCheck compares the decoding of pcapPath with the JSON file that
// scripts/gen_testdata.py wrote next to it.
func crossCheck(t *testing.T, pcapPath string) {
	jsonPath := strings.TrimSuffix(pcapPath, filepath.Ext(pcapPath)) + ".expected.json"
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var want []expected
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}

	src, err := capture.OpenPcap(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	for i := 0; ; i++ {
		f, err := src.ReadFrame(context.Background())
		if errors.Is(err, io.EOF) {
			if i != len(want) {
				t.Fatalf("capture has %d frames, expected file has %d", i, len(want))
			}
			t.Logf("%d frames match Scapy's decoding", i)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if i >= len(want) {
			t.Fatalf("capture has more frames than the expected file (%d)", len(want))
		}
		p, derr := decode.Decode(f.Data, f.Timestamp, f.WireLen)
		compare(t, i+1, p, derr, want[i])
	}
}

func compare(t *testing.T, n int, p *decode.Packet, derr error, w expected) {
	t.Helper()
	check := func(field string, got, want any) {
		t.Helper()
		if got != want {
			t.Errorf("packet %d: %s = %v, want %v (Scapy)", n, field, got, want)
		}
	}

	if (derr != nil) != w.Error {
		t.Errorf("packet %d: decode error = %v, want error: %v", n, derr, w.Error)
	}
	check("wire length", p.WireLen, w.WireLen)
	check("EtherType", p.Ethernet.EtherType, w.EtherType)
	check("protocol", p.Protocol(), w.Proto)

	if w.Src != nil {
		if p.IPv4 == nil {
			t.Fatalf("packet %d: IPv4 layer missing", n)
		}
		ip := p.IPv4
		check("src", ip.Src.String(), *w.Src)
		check("dst", ip.Dst.String(), *w.Dst)
		check("IHL", ip.IHL, *w.IHL)
		check("TTL", ip.TTL, *w.TTL)
		check("ID", ip.ID, *w.ID)
		check("total length", ip.TotalLength, *w.TotalLength)
		check("DF", ip.DontFrag, *w.DF)
		check("MF", ip.MoreFrags, *w.MF)
		check("fragment offset", ip.FragOffset, *w.FragOffset)
		check("IP checksum ok", ip.ChecksumOK, *w.IPChecksumOK)
	}

	switch w.Proto {
	case "TCP":
		tcp := p.TCP
		check("src port", tcp.SrcPort, *w.SPort)
		check("dst port", tcp.DstPort, *w.DPort)
		check("seq", tcp.Seq, *w.Seq)
		check("ack", tcp.Ack, *w.Ack)
		check("flags", tcp.Flags, *w.Flags)
		check("window", tcp.Window, *w.Window)
		check("data offset", tcp.DataOffset, *w.DataOffset)
		check("payload length", len(tcp.Payload), *w.PayloadLen)
	case "UDP":
		udp := p.UDP
		check("src port", udp.SrcPort, *w.SPort)
		check("dst port", udp.DstPort, *w.DPort)
		check("UDP length", udp.Length, *w.UDPLength)
		check("payload length", len(udp.Payload), *w.PayloadLen)
	case "ICMP":
		icmp := p.ICMP
		check("ICMP type", icmp.Type, *w.ICMPType)
		check("ICMP code", icmp.Code, *w.ICMPCode)
		check("ICMP id", icmp.ID, *w.ICMPID)
		check("ICMP seq", icmp.Seq, *w.ICMPSeq)
	}
	if w.TransportChecksum != nil {
		check("transport checksum", p.TransportChecksum().String(), *w.TransportChecksum)
	}
}
