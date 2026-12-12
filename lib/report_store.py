"""Plan or apply report retention in a dedicated local directory."""

import argparse
import json
import os
import re
import stat
import sys
import time


def retention(directory, days, apply=False, *, now=None):
    if not 1 <= days <= 36500:
        raise ValueError("retention needs 1 to 36500 days")
    cutoff = (time.time() if now is None else now) - days * 86400
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    result = {"mode": "apply" if apply else "plan", "eligible": [], "deleted": [], "failed": []}
    try:
        root = os.fstat(descriptor)
        if root.st_uid != os.geteuid() or root.st_mode & 0o022:
            raise ValueError("use a dedicated directory owned by you and writable only by you")
        for name in sorted(os.listdir(descriptor)):
            if not re.fullmatch(r"linsecguard-audit-[A-Za-z0-9][A-Za-z0-9._-]*\.json", name):
                continue
            try:
                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mtime >= cutoff
                ):
                    continue
                result["eligible"].append(name)
                if apply:
                    if os.stat(name, dir_fd=descriptor, follow_symlinks=False) != info:
                        result["failed"].append(name)
                        continue
                    os.unlink(name, dir_fd=descriptor)
                    result["deleted"].append(name)
            except OSError:
                result["failed"].append(name)
    finally:
        os.close(descriptor)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("days", type=int)
    parser.add_argument("directory")
    args = parser.parse_args()
    try:
        outcome = retention(args.directory, args.days, args.apply)
        print(json.dumps(outcome, separators=(",", ":")))
        sys.exit(2 if outcome["failed"] else 0)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
