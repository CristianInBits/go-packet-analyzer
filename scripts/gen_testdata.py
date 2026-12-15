"""Generate the test captures in testdata/ with Scapy.

Scapy is an independent packet library, so it serves two purposes:

1. It *builds* the packets, including awkward cases (IP options, Ethernet
   padding, fragments, wrong checksums, a malformed header...).
2. It *decodes* the resulting bytes again and writes what it sees to
   sample.expected.json. The Go tests compare their own decoding against
   that file, field by field.

All IP addresses are reserved for documentation (RFC 5737 and RFC 3849) and
the MAC addresses are locally administered, so the captures contain no real
hosts.

Usage (from the repository root):

    python scripts/gen_testdata.py                      # regenerate testdata/
    python scripts/gen_testdata.py --describe my.pcap   # write my.expected.json

The second form lets you cross-check any capture of your own:

    CROSSCHECK_PCAP=my.pcap go test ./internal/decode -run Scapy
"""

import json
import sys
from pathlib import Path

from scapy.all import (ARP, DNS, DNSQR, DNSRR, ICMP, IP, IPv6, TCP, UDP, Ether,
                       IPOption_Router_Alert, Padding, Raw, fragment, rdpcap, wrpcap)
from scapy.config import conf

conf.verb = 0

CLIENT_MAC = "02:00:5e:10:00:01"  # locally administered addresses
SERVER_MAC = "02:00:5e:10:00:02"
CLIENT = "192.0.2.10"  # TEST-NET-1
WEB = "198.51.100.7"  # TEST-NET-2
HTTP = "198.51.100.80"
DNS_SRV = "198.51.100.53"
ROUTER = "198.51.100.1"

BASE_TIME = 1_767_225_600.0  # 2026-01-01 00:00:00 UTC, fixed for reproducibility


def eth(src=CLIENT_MAC, dst=SERVER_MAC):
    return Ether(src=src, dst=dst)


def build():
    pkts = []

    # TCP three-way handshake with the usual SYN options (MSS, SACK, timestamps,
    # window scale): the TCP header is 40 bytes, Data Offset = 10.
    syn_opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1000, 0)), ("NOP", None), ("WScale", 7)]
    pkts.append(eth() / IP(src=CLIENT, dst=WEB, id=1, flags="DF", ttl=64)
                / TCP(sport=51514, dport=443, flags="S", seq=1000, window=64240, options=syn_opts))
    pkts.append(eth(SERVER_MAC, CLIENT_MAC) / IP(src=WEB, dst=CLIENT, id=0, flags="DF", ttl=57)
                / TCP(sport=443, dport=51514, flags="SA", seq=5000, ack=1001, window=65160, options=syn_opts))
    pkts.append(eth() / IP(src=CLIENT, dst=WEB, id=2, flags="DF", ttl=64)
                / TCP(sport=51514, dport=443, flags="A", seq=1001, ack=5001, window=502))

    # Plain HTTP request: PSH+ACK with a payload.
    http = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: demo\r\n\r\n"
    pkts.append(eth() / IP(src=CLIENT, dst=HTTP, id=3, flags="DF", ttl=64)
                / TCP(sport=51600, dport=80, flags="PA", seq=7000, ack=9000, window=502) / Raw(http))

    # DNS query and answer over UDP.
    pkts.append(eth() / IP(src=CLIENT, dst=DNS_SRV, id=4, ttl=64)
                / UDP(sport=53000, dport=53) / DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com")))
    pkts.append(eth(SERVER_MAC, CLIENT_MAC) / IP(src=DNS_SRV, dst=CLIENT, id=5, ttl=60)
                / UDP(sport=53, dport=53000)
                / DNS(id=0x1234, qr=1, rd=1, ra=1, qd=DNSQR(qname="example.com"),
                      an=DNSRR(rrname="example.com", ttl=300, rdata="198.51.100.80")))

    # ping: echo request and reply.
    pkts.append(eth() / IP(src=CLIENT, dst=ROUTER, id=6, ttl=64) / ICMP(type=8, id=1, seq=1) / Raw(b"x" * 32))
    pkts.append(eth(SERVER_MAC, CLIENT_MAC) / IP(src=ROUTER, dst=CLIENT, id=7, ttl=64)
                / ICMP(type=0, id=1, seq=1) / Raw(b"x" * 32))

    # IPv4 header with an option (Router Alert): IHL = 6. The frame is short,
    # so it gets Ethernet padding up to the 60-byte minimum.
    p = eth() / IP(src=CLIENT, dst=DNS_SRV, id=8, ttl=1, options=[IPOption_Router_Alert()]) \
        / UDP(sport=40000, dport=5353) / Raw(b"hi")
    pkts.append(p / Padding(b"\x00" * (60 - len(p))))

    # Tiny UDP datagram padded to 60 bytes: the decoder must use the IPv4 Total
    # Length, not the frame length, or the padding becomes "payload".
    p = eth() / IP(src=CLIENT, dst=DNS_SRV, id=9, ttl=64) / UDP(sport=40001, dport=9999) / Raw(b"ping")
    pkts.append(p / Padding(b"\x00" * (60 - len(p))))

    # A 2000-byte ping split into two IPv4 fragments: the second one has no
    # ICMP header, so its ports/type must not be decoded.
    big = IP(src=CLIENT, dst=ROUTER, id=10, ttl=64) / ICMP(type=8, id=2, seq=1) / Raw(b"y" * 2000)
    for frag in fragment(big, fragsize=1480):
        pkts.append(eth() / frag)

    # Wrong TCP checksum (what you see for outgoing packets with checksum offload).
    pkts.append(eth() / IP(src=CLIENT, dst=WEB, id=11, ttl=64)
                / TCP(sport=51514, dport=443, flags="RA", seq=1001, ack=5001, window=0, chksum=0x1234))

    # Wrong IPv4 header checksum.
    pkts.append(eth() / IP(src=CLIENT, dst=DNS_SRV, id=12, ttl=64, chksum=0xBEEF)
                / UDP(sport=40002, dport=53) / Raw(b"\x00" * 12))

    # UDP without checksum (0 is allowed over IPv4).
    pkts.append(eth() / IP(src=CLIENT, dst=DNS_SRV, id=13, ttl=64)
                / UDP(sport=40003, dport=123, chksum=0) / Raw(b"\x23" + b"\x00" * 47))

    # Non-IPv4 frames: ARP and IPv6. They are shown but not decoded further.
    p = Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT, pdst=ROUTER)
    pkts.append(p / Padding(b"\x00" * (60 - len(p))))
    pkts.append(eth() / IPv6(src="2001:db8::10", dst="2001:db8::53") / UDP(sport=40004, dport=53) / Raw(b"\x00" * 12))

    # Malformed: IHL = 4 (16 bytes), below the minimum of 5.
    pkts.append(eth() / IP(src=CLIENT, dst=WEB, id=14, ihl=4) / Raw(b"\x00" * 26))

    for i, p in enumerate(pkts):
        p.time = BASE_TIME + i * 0.0125
    return pkts


def checksum_ok(layer_cls, raw_ip):
    """Re-dissect raw_ip, recompute the checksum of layer_cls with Scapy and
    compare it with the one in the packet."""
    ip = IP(raw_ip)
    layer = ip[layer_cls]
    original = layer.chksum
    del layer.chksum
    rebuilt = IP(bytes(ip))
    return rebuilt[layer_cls].chksum == original


def describe(raw):
    """What Scapy sees in one frame, in the vocabulary of the Go decoder."""
    e = Ether(raw)
    d = {"wire_len": len(raw), "ethertype": e.type}
    if e.type != 0x0800:
        d["proto"] = {0x0806: "ARP", 0x86DD: "IPv6"}.get(e.type, hex(e.type))
        return d

    ip_bytes = raw[14:]
    ip = IP(ip_bytes)
    if ip.ihl < 5:
        d["proto"] = "IPv4"
        d["error"] = True
        return d

    d.update({
        "src": ip.src, "dst": ip.dst, "ihl": ip.ihl, "ttl": ip.ttl, "id": ip.id,
        "total_length": ip.len, "df": bool(ip.flags.DF), "mf": bool(ip.flags.MF),
        "frag_offset": ip.frag, "ip_checksum_ok": checksum_ok(IP, ip_bytes[:ip.len]),
    })
    ip_bytes = ip_bytes[:ip.len]  # drop Ethernet padding

    if ip.frag != 0:
        d["proto"] = "IPv4"
        return d
    complete = not ip.flags.MF

    if ip.proto == 6:
        t = ip[TCP]
        d.update({"proto": "TCP", "sport": t.sport, "dport": t.dport, "seq": t.seq, "ack": t.ack,
                  "flags": int(t.flags), "window": t.window, "data_offset": t.dataofs,
                  "payload_len": len(bytes(t.payload))})
        d["transport_checksum"] = ("ok" if checksum_ok(TCP, ip_bytes) else "bad") if complete else "unknown"
    elif ip.proto == 17:
        u = ip[UDP]
        d.update({"proto": "UDP", "sport": u.sport, "dport": u.dport, "udp_length": u.len,
                  "payload_len": u.len - 8})
        if u.chksum == 0:
            d["transport_checksum"] = "none"
        else:
            d["transport_checksum"] = ("ok" if checksum_ok(UDP, ip_bytes) else "bad") if complete else "unknown"
    elif ip.proto == 1:
        m = ip[ICMP]
        d.update({"proto": "ICMP", "icmp_type": m.type, "icmp_code": m.code, "icmp_id": m.id, "icmp_seq": m.seq})
        d["transport_checksum"] = ("ok" if checksum_ok(ICMP, ip_bytes) else "bad") if complete else "unknown"
    return d


def describe_file(path):
    pcap = Path(path)
    expected = [describe(bytes(p)) for p in rdpcap(str(pcap))]
    out = pcap.with_suffix(".expected.json")
    out.write_text(json.dumps(expected, indent=2) + "\n", newline="\n")
    print(f"described {len(expected)} packets in {out}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--describe":
        describe_file(sys.argv[2])
        return
    out = Path(__file__).resolve().parent.parent / "testdata"
    out.mkdir(exist_ok=True)
    pkts = build()
    wrpcap(str(out / "sample.pcap"), pkts)
    expected = [describe(bytes(p)) for p in pkts]
    (out / "sample.expected.json").write_text(json.dumps(expected, indent=2) + "\n", newline="\n")
    print(f"wrote {len(pkts)} packets to {out / 'sample.pcap'}")


if __name__ == "__main__":
    main()
