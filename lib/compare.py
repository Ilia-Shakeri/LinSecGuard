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


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON contains a repeated field")
        result[key] = value
    return result


def read_json(path):
    file = Path(path)
    if not file.is_file():
        raise ValueError("use a regular JSON file")
    with file.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("JSON input exceeds 16 KiB")
    return json.loads(raw, object_pairs_hook=unique_fields)


def read_summary(path):
    report = read_json(path)
    if (
        not isinstance(report, dict)
        or report.keys() != {"schema_version", "profile", "filesystem_scope", "checks", "exit_code"}
        or type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or not isinstance(report["profile"], str)
        or report["profile"] not in PROFILES
        or report["filesystem_scope"] not in ("all", "single")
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
    return report["profile"], report["filesystem_scope"], codes


def compare(before_path, after_path):
    before_profile, before_scope, before = read_summary(before_path)
    after_profile, after_scope, after = read_summary(after_path)
    if (before_profile, before_scope) != (after_profile, after_scope):
        raise ValueError("summaries must use the same profile and filesystem scope")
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
