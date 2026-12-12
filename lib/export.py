"""Export an audit summary as portable CSV."""

import csv
import sys

from compare import LABELS, read_summary


def export_summary(path, output):
    profile, scope, codes = read_summary(path)
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("profile", "filesystem_scope", "check", "status", "exit_code"))
    for check, code in codes.items():
        writer.writerow((profile, scope, check, LABELS[code], code))


if __name__ == "__main__":
    try:
        export_summary(sys.argv[1], sys.stdout)
    except (OSError, ValueError, RecursionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
