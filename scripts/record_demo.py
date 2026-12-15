"""Record the README demo as an asciicast (asciinema's format) on Linux.

It runs scripts/demo.sh inside a pseudo-terminal of a fixed size, stores
every chunk of output with its timestamp, and presses Ctrl+C (writes 0x03 to
the terminal) when the demo prints the marker line "#CTRL-C-IN <seconds>".
Only the Python standard library is used.

The .cast file is then turned into a GIF with agg
(https://github.com/asciinema/agg):

    sudo python3 scripts/record_demo.py docs/demo.cast   # live capture needs root
    agg --font-size 15 docs/demo.cast docs/demo.gif
"""

import json
import os
import pty
import re
import select
import struct
import sys
import termios
import fcntl
import time

COLS, ROWS = 150, 38
MARKER = re.compile(rb"#CTRL-C-IN (\d+(?:\.\d+)?)\r?\n")


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "demo.cast"
    demo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo.sh")

    pid, fd = pty.fork()
    if pid == 0:  # child: becomes the shell inside the terminal
        os.environ.update(TERM="xterm-256color", PS1="$ ")
        os.execvp("bash", ["bash", demo])

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

    events, start, ctrl_c_at = [], time.monotonic(), None
    while True:
        timeout = None if ctrl_c_at is None else max(0, ctrl_c_at - time.monotonic())
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            os.write(fd, b"\x03")  # what the keyboard sends for Ctrl+C
            ctrl_c_at = None
            continue
        try:
            data = os.read(fd, 65536)
        except OSError:  # the child exited and the terminal closed
            break
        if not data:
            break
        m = MARKER.search(data)
        if m:  # hidden instruction from demo.sh, not shown in the recording
            ctrl_c_at = time.monotonic() + float(m.group(1))
            data = data[:m.start()] + data[m.end():]
        if data:
            events.append([round(time.monotonic() - start, 6), "o", data.decode("utf-8", "replace")])

    os.waitpid(pid, 0)
    header = {"version": 2, "width": COLS, "height": ROWS, "env": {"TERM": "xterm-256color"}}
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(header) + "\n")
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(f"wrote {len(events)} events to {out_path}")


if __name__ == "__main__":
    main()
