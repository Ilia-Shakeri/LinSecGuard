"""Export an audit summary as portable CSV."""

import argparse
import csv
import sys

from compare import LABELS, read_summary


COLUMNS = ("profile", "filesystem_scope", "check", "status", "exit_code")


def export_summary(path, output, columns=COLUMNS):
    if not columns or len(set(columns)) != len(columns) or any(col not in COLUMNS for col in columns):
        raise ValueError("use a unique list of known CSV columns")
    profile, scope, codes = read_summary(path)
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(columns)
    for check, code in codes.items():
        row = dict(zip(COLUMNS, (profile, scope, check, LABELS[code], code)))
        writer.writerow([row[column] for column in columns])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--columns", type=lambda value: value.split(","), default=COLUMNS)
    parser.add_argument("report")
    args = parser.parse_args()
    try:
        export_summary(args.report, sys.stdout, args.columns)
    except (OSError, ValueError, RecursionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
