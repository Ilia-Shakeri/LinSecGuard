"""Evaluate a local audit summary against a team policy."""

import json
import sys
from datetime import date, datetime, timezone

from compare import LABELS, PROFILES, read_json, read_summary

SEVERITIES = ("low", "medium", "high", "critical")


def read_policy(path):
    policy = read_json(path)
    if (
        not isinstance(policy, dict)
        or policy.keys() not in ({"schema_version", "rules"}, {"schema_version", "rules", "exceptions"})
        or type(policy["schema_version"]) is not int
        or policy["schema_version"] != 1
        or not isinstance(policy["rules"], dict)
        or not policy["rules"]
    ):
        raise ValueError("expected a schema version 1 policy with rules")
    rules = policy["rules"]
    for check, rule in rules.items():
        if (
            check not in PROFILES["full"]
            or not isinstance(rule, dict)
            or rule.keys() != {"severity", "fail_on_finding", "require_complete"}
            or rule["severity"] not in SEVERITIES
            or type(rule["fail_on_finding"]) is not bool
            or type(rule["require_complete"]) is not bool
        ):
            raise ValueError("invalid policy rule")
    exceptions = policy.get("exceptions", {})
    if not isinstance(exceptions, dict):
        raise ValueError("exceptions must be keyed by check")
    expiry = {}
    for check, record in exceptions.items():
        if (
            check not in rules
            or not rules[check]["fail_on_finding"]
            or not isinstance(record, dict)
            or record.keys() != {"owner", "reason", "expires_on"}
            or not all(isinstance(value, str) and value.strip() for value in record.values())
        ):
            raise ValueError("invalid policy exception")
        try:
            end_date = date.fromisoformat(record["expires_on"])
        except ValueError:
            raise ValueError("exception expiry must use YYYY-MM-DD") from None
        if end_date.isoformat() != record["expires_on"]:
            raise ValueError("exception expiry must use YYYY-MM-DD")
        expiry[check] = end_date
    return rules, expiry


def evaluate(report_path, policy_path, *, today=None):
    profile, scope, codes = read_summary(report_path)
    rules, expiry = read_policy(policy_path)
    today = today or datetime.now(timezone.utc).date()
    rows = []
    status = 0
    for check, rule in rules.items():
        code = codes.get(check)
        observed = "skipped" if code is None else LABELS[code]
        if code in (None, 2):
            decision = "unavailable"
            if rule["require_complete"]:
                status = 2
        elif code == 1 and check in expiry and today < expiry[check]:
            decision = "excepted"
        elif code == 1 and rule["fail_on_finding"]:
            decision = "fail"
            status = max(status, 1)
        elif code == 1:
            decision = "review"
        else:
            decision = "pass"
        row = {
            "check": check, "severity": rule["severity"],
            "observed": observed, "decision": decision,
        }
        if check in expiry:
            row["exception"] = "active" if today < expiry[check] else "expired"
        rows.append(row)
    return {
        "schema_version": 1, "source": "linsecguard-policy",
        "profile": profile, "filesystem_scope": scope, "rules": rows, "exit_code": status,
    }


if __name__ == "__main__":
    try:
        result = evaluate(*sys.argv[1:])
        print(json.dumps(result, separators=(",", ":")))
        sys.exit(result["exit_code"])
    except (OSError, ValueError, RecursionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)
