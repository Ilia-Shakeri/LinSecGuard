"""Evaluate a local audit summary against a team policy."""

import json
import sys

from compare import LABELS, PROFILES, read_json, read_summary

SEVERITIES = ("low", "medium", "high", "critical")


def read_policy(path):
    policy = read_json(path)
    if (
        not isinstance(policy, dict)
        or policy.keys() != {"schema_version", "rules"}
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
    return rules


def evaluate(report_path, policy_path):
    profile, scope, codes = read_summary(report_path)
    rules = read_policy(policy_path)
    rows = []
    status = 0
    for check, rule in rules.items():
        code = codes.get(check)
        observed = "skipped" if code is None else LABELS[code]
        if code in (None, 2):
            decision = "unavailable"
            if rule["require_complete"]:
                status = 2
        elif code == 1 and rule["fail_on_finding"]:
            decision = "fail"
            status = max(status, 1)
        elif code == 1:
            decision = "review"
        else:
            decision = "pass"
        rows.append({
            "check": check, "severity": rule["severity"],
            "observed": observed, "decision": decision,
        })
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
