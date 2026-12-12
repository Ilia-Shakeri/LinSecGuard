"""Compare two LinSecGuard JSON audit summaries."""

import json
import sys
from pathlib import Path

PROFILES = {
    "quick": ("services", "permissions", "ports"),
    "full": ("ssh", "firewall", "services", "permissions", "ports", "auth", "updates"),
}
LABELS = ("complete", "finding", "incomplete")
MAX_BYTES = 16_384


def exit_code(value):
    return type(value) is int and 0 <= value < len(LABELS)


def read_summary(path):
    file = Path(path)
    if not file.is_file():
        raise ValueError("use a regular summary file")
    with file.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("summary exceeds 16 KiB")
    report = json.loads(raw)
    if (
        not isinstance(report, dict)
        or report.keys() != {"schema_version", "profile", "checks", "exit_code"}
        or type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or not isinstance(report["profile"], str)
        or report["profile"] not in PROFILES
        or not isinstance(report["checks"], list)
        or not exit_code(report["exit_code"])
    ):
        raise ValueError("expected a schema version 1 audit summary")
    expected = PROFILES[report["profile"]]
    if len(report["checks"]) != len(expected):
        raise ValueError("check list does not match the profile")
    codes = {}
    for check, row in zip(expected, report["checks"]):
        if (
            not isinstance(row, dict)
            or row.keys() != {"check", "exit_code"}
            or row["check"] != check
            or not exit_code(row["exit_code"])
        ):
            raise ValueError("invalid check row")
        codes[check] = row["exit_code"]
    if report["exit_code"] != max(codes.values()):
        raise ValueError("overall exit code does not match the checks")
    return report["profile"], codes


def compare(before_path, after_path):
    before_profile, before = read_summary(before_path)
    after_profile, after = read_summary(after_path)
    if before_profile != after_profile:
        raise ValueError("summaries must use the same audit profile")
    changed = False
    for check in before:
        if before[check] != after[check]:
            print(f"{check}: {LABELS[before[check]]} -> {LABELS[after[check]]}")
            changed = True
    if not changed:
        print("No check status changed.")
    return int(changed)


if __name__ == "__main__":
    try:
        sys.exit(compare(*sys.argv[1:]))
    except (OSError, ValueError, RecursionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
