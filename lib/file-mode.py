"""Clear the world-write bit of one regular file."""

import os
import stat
import sys


def remove_world_write(path):
    parts = path.split("/")
    if not parts[-1] or ".." in parts:
        raise ValueError("use a file path without '..' or a trailing slash")

    directory_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/" if path.startswith("/") else ".", directory_flags)
    target = None
    try:
        for part in parts[:-1]:
            if part in {"", "."}:
                continue
            next_parent = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = next_parent

        # Pin the inode before checking it. O_PATH never opens a device or FIFO.
        target = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        mode = os.fstat(target).st_mode
        if not stat.S_ISREG(mode):
            raise ValueError("target must be a regular file, without a symlink")
        if not mode & stat.S_IWOTH:
            return
        if mode & (stat.S_ISUID | stat.S_ISGID):
            raise ValueError("review set-ID files with the host's permission tools")
        # Follow the descriptor link to the same inode, even if its name changes.
        os.chmod(f"/proc/self/fd/{target}", stat.S_IMODE(mode) & ~stat.S_IWOTH)
    finally:
        if target is not None:
            os.close(target)
        os.close(parent)


if __name__ == "__main__":
    try:
        remove_world_write(sys.argv[1])
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
