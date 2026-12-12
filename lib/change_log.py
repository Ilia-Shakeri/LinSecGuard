"""Append one private change event to an operator-selected JSONL file."""

import fcntl
import json
import os
import stat
import sys
from datetime import datetime, timezone


def append_event(path, phase, change_id, operation, tool, status):
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8") as log:
        info = os.fstat(log.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise ValueError("use a private regular log owned by the current user")
        fcntl.flock(log, fcntl.LOCK_EX)
        event = {
            "schema_version": 1, "time": datetime.now(timezone.utc).isoformat(),
            "id": change_id, "phase": phase, "operation": operation, "tool": tool,
        }
        if status:
            event["native_exit_code"] = int(status)
        log.write(json.dumps(event, separators=(",", ":")) + "\n")
        log.flush()
        os.fsync(log.fileno())


if __name__ == "__main__":
    try:
        append_event(*sys.argv[1:])
    except (OSError, ValueError):
        print("Error: could not append the private change audit log.", file=sys.stderr)
        sys.exit(2)
