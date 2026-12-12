"""Compare two LinSecGuard JSON audit summaries."""

import argparse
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
    version = report.get("schema_version") if isinstance(report, dict) else None
    keys = {"schema_version", "profile", "filesystem_scope", "checks", "exit_code"}
    row_keys = {"check", "exit_code"}
    if version == 2:
        keys.add("report_status")
        row_keys.add("detail")
    if (
        not isinstance(report, dict)
        or report.keys() != keys
        or type(version) is not int
        or version not in (1, 2)
        or not isinstance(report["profile"], str)
        or report["profile"] not in PROFILES
        or report["filesystem_scope"] not in ("all", "single")
        or not isinstance(report["checks"], list)
        or not exit_code(report["exit_code"])
    ):
        raise ValueError("expected a schema version 1 or 2 audit summary")
    expected = PROFILES[report["profile"]]
    if len(report["checks"]) != len(expected):
        raise ValueError("check list does not match the profile")
    codes = {}
    for check, row in zip(expected, report["checks"]):
        if (
            not isinstance(row, dict)
            or row.keys() != row_keys
            or row["check"] != check
            or not exit_code(row["exit_code"])
        ):
            raise ValueError("invalid check row")
        code = row["exit_code"]
        if version == 2 and row["detail"] != LABELS[code] and (code, row["detail"]) != (2, "timeout"):
            raise ValueError("audit detail does not match the check status")
        codes[check] = code
    if report["exit_code"] != max(codes.values()):
        raise ValueError("overall exit code does not match the checks")
    if version == 2:
        expected_status = "complete"
        if all(code == 2 for code in codes.values()):
            expected_status = "unavailable"
        elif 2 in codes.values():
            expected_status = "partial"
        if report["report_status"] != expected_status:
            raise ValueError("report status does not match the checks")
    return report["profile"], report["filesystem_scope"], codes


def drift_state(before, after):
    if 2 in (before, after):
        return "unavailable"
    if before == after:
        return "open" if after == 1 else "clear"
    return "new" if after == 1 else "fixed"


def build_drift(before_path, after_path):
    before_profile, before_scope, before = read_summary(before_path)
    after_profile, after_scope, after = read_summary(after_path)
    if (before_profile, before_scope) != (after_profile, after_scope):
        raise ValueError("summaries must use the same profile and filesystem scope")
    rows = [
        {"check": check, "before": LABELS[before[check]], "after": LABELS[after[check]],
         "state": drift_state(before[check], after[check])}
        for check in before
    ]
    return {
        "schema_version": 1, "source": "linsecguard-drift", "profile": before_profile,
        "filesystem_scope": before_scope, "checks": rows, "exit_code": int(before != after),
    }


def compare(before_path, after_path, output_format="text"):
    report = build_drift(before_path, after_path)
    if output_format == "json":
        print(json.dumps(report, separators=(",", ":")))
        return report["exit_code"]
    for row in report["checks"]:
        if row["state"] != "clear":
            print(f'{row["check"]}: {row["before"]} -> {row["after"]} [{row["state"]}]')
    if report["exit_code"] == 0:
        print("No check status changed.")
    return report["exit_code"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()
    try:
        sys.exit(compare(args.before, args.after, args.format))
    except (OSError, ValueError, RecursionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
