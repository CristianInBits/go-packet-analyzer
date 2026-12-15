#!/usr/bin/env bash
# The terminal session shown in the README GIF (run by record_demo.py).
# It "types" each command, generates a little traffic in the background and
# lets record_demo.py press Ctrl+C at the right moment.
set -u
cd "$(dirname "$0")/.."
BIN=./bin/packet-analyzer

type_cmd() { # print a prompt and type the command at human speed
	printf '\033[1;32m$\033[0m '
	local s="$1"
	for ((i = 0; i < ${#s}; i++)); do
		printf '%s' "${s:i:1}"
		sleep 0.03
	done
	sleep 0.4
	printf '\n'
}

# A DNS query sent straight to a public resolver (no dig needed).
dns_query() {
	python3 - "$1" <<'EOF'
import socket, struct, sys
name = sys.argv[1]
q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
q += struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(q, ("1.1.1.1", 53))
try:
    s.recv(512)
except OSError:
    pass
EOF
}

traffic() {
	sleep 1.2
	dns_query example.com
	curl -s -o /dev/null --max-time 3 https://1.1.1.1
	sleep 0.6
	dns_query example.org
	ping -c 3 -i 0.4 1.1.1.1 >/dev/null
	curl -s -o /dev/null --max-time 3 http://1.1.1.1
}

clear
sleep 0.5
type_cmd "sudo $BIN -i eth0 -stats 4s"
traffic &
echo "#CTRL-C-IN 7.5" # read (and hidden) by record_demo.py
sudo "$BIN" -i eth0 -stats 4s
wait
sleep 1.5

clear
type_cmd "$BIN -r testdata/sample.pcap -proto tcp -q"
"$BIN" -r testdata/sample.pcap -proto tcp -q
sleep 4
