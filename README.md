# go-packet-analyzer

[![CI](https://github.com/CristianInBits/go-packet-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/CristianInBits/go-packet-analyzer/actions/workflows/ci.yml)
![Go version](https://img.shields.io/github/go-mod/go-version/CristianInBits/go-packet-analyzer)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small network traffic analyzer written in Go. It captures Ethernet frames in real time (or reads a `.pcap` file), **decodes the IPv4, TCP, UDP and ICMP headers by hand**, filters them by protocol, host and port, and shows live statistics, using a pipeline of goroutines connected by channels.

It is a learning project: the goal is to show, with as little code as possible, how packets look on the wire and how to process them concurrently in idiomatic Go. It uses **only the standard library**: no libpcap, no cgo, no gopacket.

![Live capture in WSL, then a filtered read of the sample capture](docs/demo.gif)

## Features

- **Live capture on Linux** with a raw `AF_PACKET` socket, using only the `syscall` package.
- **Reads and writes classic `.pcap` files** (the format of `tcpdump -w`), on any operating system.
- **Hand-written decoders** for Ethernet II, IPv4 (options, fragments), TCP (flags, options), UDP and ICMP, with `encoding/binary`.
- **Checksum verification**: IPv4 header checksum, and TCP/UDP checksums with the pseudo-header.
- **Filters**: `-proto tcp|udp|icmp`, `-host <ip>`, `-port <n>`, combined with AND.
- **Concurrent pipeline**: capture, decoding, filtering and output run in separate goroutines.
- **Live statistics**: packets, bytes, rates, protocol breakdown and top conversations.
- **Clean shutdown** with Ctrl+C: everything already captured is processed and the final statistics are printed.
- **Validated against Scapy**: every decoded field of the test captures is compared with an independent decoder.

## Quick start

### Linux (or WSL)

```bash
git clone https://github.com/CristianInBits/go-packet-analyzer.git
cd go-packet-analyzer
make build

./bin/packet-analyzer -r testdata/sample.pcap   # decode the sample capture
./bin/packet-analyzer -list                     # list network interfaces
sudo ./bin/packet-analyzer -i eth0              # live capture (needs root)
```

### Windows

Live capture needs Linux, but everything else works natively. From PowerShell:

```powershell
go build -o bin/packet-analyzer.exe ./cmd/packet-analyzer
.\bin\packet-analyzer.exe -r testdata\sample.pcap
```

To capture live, build the Linux binary and run it inside WSL. Because it does not use cgo, it is a static binary that runs on any 64-bit Linux:

```powershell
$env:GOOS = "linux"; go build -o bin/packet-analyzer ./cmd/packet-analyzer; Remove-Item Env:GOOS
wsl sudo ./bin/packet-analyzer -i eth0
```

> With the default NAT networking of WSL 2, `eth0` only sees the traffic of the WSL virtual machine, not the traffic of all of Windows. Generate some traffic inside WSL (`curl`, `ping`...) to see packets.

## Usage

```text
sudo packet-analyzer -i <interface> [filters] [options]
packet-analyzer -r <file.pcap> [filters] [options]
```

| Flag | Meaning |
| --- | --- |
| `-i eth0` | Capture live from an interface (Linux, needs root). |
| `-r file.pcap` | Read packets from a classic pcap file. |
| `-w out.pcap` | Also save the shown packets to a pcap file (open it in Wireshark). |
| `-proto tcp` | Show only `tcp`, `udp` or `icmp`. |
| `-host 192.0.2.10` | Show only packets from or to this IPv4 address. |
| `-port 443` | Show only packets from or to this port. |
| `-c 100` | Stop after 100 shown packets. |
| `-q` | Hide individual packets; show only statistics (refreshed in place when live). |
| `-stats 5s` | Period of the live statistics (`0` = only at the end). |
| `-no-color` | Disable colours (they are also disabled automatically when the output is not a terminal). |
| `-list` | List the network interfaces and exit. |

Examples:

```bash
sudo ./bin/packet-analyzer -i eth0 -proto udp -port 53         # DNS only
sudo ./bin/packet-analyzer -i eth0 -host 1.1.1.1 -w cf.pcap    # save a host's traffic
sudo ./bin/packet-analyzer -i eth0 -q -stats 1s                # dashboard mode
./bin/packet-analyzer -r testdata/sample.pcap -proto tcp -port 443
```

Each output row shows the packet number, the time since the first packet, the protocol, both endpoints, the length on the wire and a summary: TCP flags with relative sequence numbers, the service guessed from a well-known port, and warnings such as `[bad TCP csum]` or `[malformed: ...]`.

## Architecture

The program is a pipeline of stages. Each stage is a goroutine that reads from one channel and writes to the next, so capturing, decoding and printing overlap in time.

```mermaid
flowchart LR
    subgraph src["capture.Source (interface)"]
        live["AF_PACKET socket<br/>(Linux, live)"]
        file[".pcap file reader"]
    end
    src -- "chan Frame" --> dec["decode<br/>goroutine"]
    dec -- "chan result" --> fil["filter<br/>goroutine"]
    fil -- "chan result" --> out["stats + output<br/>(Run's goroutine)"]
    tick(["time.Ticker"]) -.-> out
    out --> term["terminal table"]
    out --> save[".pcap file (-w)"]
    sig(["Ctrl+C → context"]) -.-> src
```

| Package | Responsibility |
| --- | --- |
| [`internal/capture`](internal/capture) | Packet sources: live `AF_PACKET` socket and pcap reader/writer. |
| [`internal/decode`](internal/decode) | Ethernet, IPv4, TCP, UDP and ICMP decoders, and the Internet checksum. |
| [`internal/filter`](internal/filter) | Protocol, host and port filter. |
| [`internal/stats`](internal/stats) | Counters, rates and conversations. |
| [`internal/output`](internal/output) | Text tables and colours. |
| [`internal/pipeline`](internal/pipeline) | Goroutines, channels and shutdown. |
| [`cmd/packet-analyzer`](cmd/packet-analyzer) | Command-line flags and signal handling. |

### Clean shutdown

Cancellation flows downstream by **closing channels**:

```mermaid
sequenceDiagram
    participant U as User
    participant S as source goroutine
    participant D as decode goroutine
    participant F as filter goroutine
    participant O as output (Run)
    U->>S: Ctrl+C cancels the context
    S->>S: next read returns ctx.Err()
    S->>D: close(frames)
    D->>D: for range ends after the last frame
    D->>F: close(decoded)
    F->>O: close(filtered)
    O->>O: drain, print final statistics, return
```

1. `signal.NotifyContext` turns Ctrl+C (SIGINT) into a cancelled `context.Context`. A second Ctrl+C kills the program immediately, in case something hangs.
2. **Only the source watches the context.** The live socket has a 250 ms read timeout, so a blocked read notices the cancellation quickly.
3. Every later stage just does `for x := range in { ... }` and closes its output when its input is closed.
4. The output stage keeps reading until its channel is closed, so **no packet that was already captured is lost and no goroutine leaks**. The `-c` limit uses the same path: the output stage calls `cancel()` itself and keeps draining.

### Why there is no mutex

The statistics are owned by one goroutine (the output stage); the others only send it values over channels. This is the Go proverb *"don't communicate by sharing memory; share memory by communicating"*, and it is checked by running the tests with `go test -race`.

## How the decoding works

A captured frame is a set of nested headers. Each decoder reads its header with `encoding/binary`, checks that the lengths make sense and returns the rest of the bytes to the next layer:

```text
| Ethernet (14 B) | IPv4 (20-60 B) | TCP (20-60 B) / UDP (8 B) / ICMP (8 B) | payload |
                  ^ EtherType 0x0800 ^ Protocol 6 / 17 / 1
```

Network byte order is **big-endian**, so every multi-byte field is read with `binary.BigEndian`. The decoders do not copy data: they return slices that point into the captured buffer. This is why the live source allocates a new slice for each frame instead of reusing its read buffer: the frame travels to other goroutines that read it later.

### Ethernet II

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination MAC (6 bytes)                  |
+                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                               |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                      Source MAC (6 bytes)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           EtherType           |   Payload (IPv4, ARP, ...)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The **EtherType** says what comes next: `0x0800` IPv4, `0x0806` ARP, `0x86DD` IPv6. Only IPv4 is decoded further; other frames are shown with their MAC addresses. Ethernet frames have a minimum size of 60 bytes (plus the 4-byte FCS, which capture tools do not see), so short packets are **padded with zeros**.

### IPv4 ([RFC 791](https://www.rfc-editor.org/rfc/rfc791))

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |    DSCP   |ECN|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|     Fragment Offset     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |        Header Checksum        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options (if IHL > 5)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Version and IHL** share one byte: `b[0] >> 4` and `b[0] & 0x0F`. IHL counts 32-bit words, so the header is `IHL * 4` bytes: 20 without options, up to 60.
- **Total Length** covers header and payload. The payload is cut to this length, which removes the Ethernet padding; otherwise the padding zeros would be read as data and the UDP/TCP checksum would fail.
- **Flags**: DF (*don't fragment*) and MF (*more fragments*). The **fragment offset** counts 8-byte units. Only the first fragment carries the TCP/UDP header, so later fragments are shown as `IPv4` without ports.
- **Protocol** selects the next decoder: 1 ICMP, 6 TCP, 17 UDP.

### TCP ([RFC 9293](https://www.rfc-editor.org/rfc/rfc9293))

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Acknowledgment Number                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data |       |C|E|U|A|P|R|S|F|                               |
| Offset| Rsrvd |W|C|R|C|S|S|Y|I|            Window             |
|       |       |R|E|G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Checksum            |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options (if Data Offset > 5)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Data Offset** works like IHL: the header is `DataOffset * 4` bytes. A SYN usually carries options (MSS, SACK permitted, timestamps, window scale), so its header is 40 bytes.
- The **flags** are bits of byte 13 (`FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16`...), declared with `iota`. A handshake looks like `[SYN]`, `[SYN,ACK]`, `[ACK]`.
- **Sequence numbers are shown relative** to the first one seen in each direction, as Wireshark does. Each side starts at a random *Initial Sequence Number* ([RFC 6528](https://www.rfc-editor.org/rfc/rfc6528)), so absolute values like `2206384254` say little, while `seq=1 ack=1` is easy to follow. The subtraction uses `uint32` arithmetic, which wraps around exactly like TCP sequence numbers do.

### UDP ([RFC 768](https://www.rfc-editor.org/rfc/rfc768))

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Length             |           Checksum            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Eight bytes and no connection state: no sequence numbers, no retransmissions. **Length** covers header and payload. Over IPv4 a checksum of `0` means that the sender did not compute one.

### ICMP ([RFC 792](https://www.rfc-editor.org/rfc/rfc792))

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Type      |     Code      |          Checksum             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Identifier (echo)         |   Sequence Number (echo)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

`ping` sends *echo request* (type 8) and receives *echo reply* (type 0); the identifier and sequence number match each reply with its request.

### The Internet checksum ([RFC 1071](https://www.rfc-editor.org/rfc/rfc1071))

IPv4, TCP, UDP and ICMP use the same algorithm: add all 16-bit words in one's complement arithmetic (carries are folded back into the low 16 bits) and invert the result. A receiver can verify a header by summing it **including** the checksum field: if nothing changed, the result is zero. TCP and UDP also include a 12-byte **pseudo-header** with the source and destination addresses, the protocol and the length, so a segment delivered to the wrong host fails verification.

### Things a real capture teaches you

- **Checksum offload.** On a live capture, most packets *sent* by your own machine show `[bad TCP csum]` or `[bad UDP csum]`. The capture sees them before the network card (here, the virtual one of WSL) fills in the checksum. Wireshark disables this check by default for the same reason.
- **Segmentation and receive offload.** You can capture TCP segments larger than the MTU (for example 2,946 bytes on a 1,500-byte link): the kernel and the network card split or merge segments outside the capture point. This is why the live socket reads into a 64 KiB buffer, and why some *incoming* merged segments also show a checksum that was never recomputed.
- **Ethernet padding** appears in short frames (ARP, small UDP packets) and must not be read as data.

## Testing

```bash
make check          # gofmt, go vet and go test, as in CI
make race           # tests with the race detector (needs cgo)
```

- **Table-driven unit tests** for every layer, built byte by byte: each case breaks one field (`IHL = 4`, a data offset beyond the buffer, a UDP length below 8...) and checks the expected error with `errors.Is`.
- **Cross-check against an independent decoder.** [`scripts/gen_testdata.py`](scripts/gen_testdata.py) uses [Scapy](https://scapy.net/) to build [`testdata/sample.pcap`](testdata/sample.pcap) (18 frames covering a TCP handshake with options, HTTP, DNS, ping, IP options, Ethernet padding, fragments, wrong checksums, ARP, IPv6 and a malformed header) and writes what Scapy decodes to [`testdata/sample.expected.json`](testdata/sample.expected.json). [`TestAgainstScapy`](internal/decode/golden_test.go) compares every field of the Go decoder with it. All the IP addresses are reserved for documentation (RFC 5737 and RFC 3849) and the MAC addresses are locally administered, so the captures contain no real hosts.
- **Your own captures** can be cross-checked the same way:

  ```bash
  sudo ./bin/packet-analyzer -i eth0 -c 200 -w my.pcap
  python3 scripts/gen_testdata.py --describe my.pcap      # needs: pip install scapy
  CROSSCHECK_PCAP=my.pcap go test ./internal/decode -run Scapy -v
  ```

- **Golden output**: the full text output for the sample capture is compared with [`testdata/sample.golden.txt`](testdata/sample.golden.txt). After an intentional format change, run `go test ./internal/pipeline -update`.
- **Concurrency tests**: a fake source that never ends checks that cancelling the context (Ctrl+C) and reaching `-c` make `Run` return, with no deadlock, under `-race`.
- **GitHub Actions** runs formatting, `go vet`, the tests and the build on Linux and Windows.

## Design decisions

| Decision | Why | Trade-off |
| --- | --- | --- |
| Raw `AF_PACKET` socket instead of libpcap | No cgo and no driver to install; it shows what libpcap does underneath. | Live capture works only on Linux; no kernel BPF filters. |
| Decoders written by hand instead of gopacket | The point of the project is to understand each header field. | Fewer protocols; every rule had to be validated (hence the Scapy cross-check). |
| One goroutine per stage instead of a worker pool | Packets keep their order, and the code stays short. | A single decoder goroutine; decoding is far from being the bottleneck here. |
| Filter in user space after decoding | Easy to read and to test. | Every packet crosses into user space; tcpdump filters in the kernel with BPF. |
| Statistics owned by one goroutine | No locks, no data races by design. | Other goroutines cannot read the counters directly. |
| Classic pcap only | Simple format (24-byte header plus 16 bytes per packet). | pcapng files must be converted (Wireshark: *Save As* → pcap). |

## Limitations and ideas

- IPv6, VLAN tags (802.1Q) and ARP are recognised but not decoded.
- Live capture is not in promiscuous mode, and kernel drop counters (`PACKET_STATISTICS`) are not shown.
- Possible next steps: a memory-mapped ring buffer (`PACKET_MMAP`) for high traffic, a BPF filter attached to the socket, a worker pool that keeps packet order, pcapng support, IPv6 decoding.

## Project layout

```text
.
├── cmd/packet-analyzer/    # main: flags, signals
├── internal/
│   ├── capture/            # AF_PACKET (Linux) and pcap reader/writer
│   ├── decode/             # Ethernet, IPv4, TCP, UDP, ICMP, checksum
│   ├── filter/             # protocol / host / port filter
│   ├── output/             # terminal tables and colours
│   ├── pipeline/           # goroutines, channels, shutdown
│   └── stats/              # counters, rates, conversations
├── scripts/                # Scapy test-data generator, demo recorder
├── testdata/               # sample capture, Scapy's decoding, golden output
├── docs/                   # demo GIF and its asciicast
└── Makefile
```

The GIF was recorded with [`scripts/record_demo.py`](scripts/record_demo.py) (Python standard library only) and rendered with [agg](https://github.com/asciinema/agg).

## License

[MIT](LICENSE) © CristianInBits
