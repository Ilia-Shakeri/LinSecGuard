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
from tempfile import TemporaryDirectory

import pyte


def read_until(terminal, screen, stream, *markers, selected=None):
    deadline = time.monotonic() + 10
    while True:
        remaining = max(0, deadline - time.monotonic())
        if not select.select([terminal], [], [], remaining)[0]:
            raise RuntimeError(f"dashboard did not display {markers!r}\n" + "\n".join(screen.display))
        stream.feed(os.read(terminal, 4096))
        display = "\n".join(screen.display)
        if not all(marker in display for marker in markers):
            continue
        if selected is None or any(
            selected in row and screen.buffer[line][row.index(selected)].bg == "red"
            for line, row in enumerate(screen.display)
        ):
            return


def write_capture(screen, destination):
    cells = []
    for line in range(screen.lines):
        row = []
        for column in range(screen.columns):
            cell = screen.buffer[line][column]
            row.append([cell.data, cell.fg, cell.bg, cell.bold, cell.reverse])
        cells.append(row)
    assert any("Choose a read-only host check" in row for row in screen.display)
    assert any("─" in row for row in screen.display)
    Path(destination).write_text(json.dumps(cells), encoding="utf-8")


def smoke(destination, fixture_dir):
    child, terminal = pty.fork()
    if child == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        os.environ["TERM"] = "xterm"
        os.environ["PATH"] = fixture_dir + os.pathsep + os.environ["PATH"]
        os.execl("./LinSecGuard.sh", "./LinSecGuard.sh")

    try:
        screen = pyte.Screen(80, 24)
        stream = pyte.ByteStream(screen)
        # The launcher uses the C locale, so Whiptail sends DEC line graphics.
        stream.use_utf8 = False
        read_until(terminal, screen, stream, "Choose a read-only host check", "Extended host audit (Lynis)", "Exit")
        os.write(terminal, b"\r")
        read_until(terminal, screen, stream, "LinSecGuard | ssh", "Check exit:")
        os.write(terminal, b"\x1b")
        read_until(terminal, screen, stream, "Choose a read-only host check", "Exit")
        os.write(terminal, b"\x1bOB" * 8)
        read_until(terminal, screen, stream, selected="Extended host audit (Lynis)")
        write_capture(screen, destination)
        os.write(terminal, b"\r")
        read_until(terminal, screen, stream, "LinSecGuard | lynis", "Hardening index: 78/100", "Check exit: 1")
        os.write(terminal, b"\x1b")
        read_until(terminal, screen, stream, "Choose a read-only host check", "Exit")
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
    with TemporaryDirectory() as fixture_dir:
        fixture = Path(fixture_dir) / "lynis"
        fixture.write_text(
            "#!/bin/sh\n"
            "test \"$1 $2\" = 'audit system' || exit 64\n"
            "printf '%s\\n' hardening_index=78 lynis_tests_done=171 "
            "'warning[]=AUTH-1234|fixture' finish=true > \"${11}\"\n",
            encoding="ascii",
        )
        fixture.chmod(0o700)
        smoke(sys.argv[1], fixture_dir)
