"""Drive the real dashboard in a Linux pseudoterminal."""

import fcntl
import json
import os
import pty
import select
import signal
import struct
import sys
import termios
import time
from pathlib import Path

import pyte


def read_until(terminal, marker):
    deadline = time.monotonic() + 10
    data = b""
    while marker not in data:
        remaining = max(0, deadline - time.monotonic())
        if not select.select([terminal], [], [], remaining)[0]:
            raise RuntimeError(f"dashboard did not display {marker!r}")
        data += os.read(terminal, 4096)
    return data


def write_capture(data, destination):
    screen = pyte.Screen(80, 24)
    pyte.Stream(screen).feed(data.decode("utf-8", "replace"))
    cells = []
    for line in range(screen.lines):
        row = []
        for column in range(screen.columns):
            cell = screen.buffer[line][column]
            row.append([cell.data, cell.fg, cell.bg, cell.bold, cell.reverse])
        cells.append(row)
    assert any("Choose a read-only host check" in row for row in screen.display)
    Path(destination).write_text(json.dumps(cells), encoding="utf-8")


def smoke(destination):
    child, terminal = pty.fork()
    if child == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        os.environ["TERM"] = "xterm"
        os.execl("./LinSecGuard.sh", "./LinSecGuard.sh", "tui")

    try:
        data = read_until(terminal, b"Full audit")
        if b"Exit" not in data:
            data += read_until(terminal, b"Exit")
        write_capture(data, destination)
        os.write(terminal, b"\r")
        read_until(terminal, b"Check exit:")
        os.write(terminal, b"\r")
        read_until(terminal, b"Choose a read-only host check")
        os.write(terminal, b"\x1b")
        for _ in range(50):
            pid, status = os.waitpid(child, os.WNOHANG)
            if pid:
                child = None
                assert status == 0, status
                return
            time.sleep(0.1)
        raise RuntimeError("dashboard did not exit after Escape")
    finally:
        os.close(terminal)
        if child is not None:
            try:
                os.kill(child, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)


if __name__ == "__main__":
    smoke(sys.argv[1])
