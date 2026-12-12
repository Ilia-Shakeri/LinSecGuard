"""Local contract tests for the enterprise workflow."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from policy import evaluate


class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.policy = self.root / "policy.json"
        self.report = self.root / "audit.json"
        self.rules = {
            "permissions": {
                "severity": "high", "fail_on_finding": True, "require_complete": True,
            },
        }

    def save_policy(self):
        self.policy.write_text(json.dumps({"schema_version": 1, "rules": self.rules}))

    def save_report(self, permissions=0, ports=0):
        self.report.write_text(json.dumps({
            "schema_version": 1, "profile": "quick", "filesystem_scope": "single",
            "checks": [
                {"check": "services", "exit_code": 0},
                {"check": "permissions", "exit_code": permissions},
                {"check": "ports", "exit_code": ports},
            ],
            "exit_code": max(permissions, ports),
        }))

    def test_findings_can_fail_or_need_review(self):
        self.save_report(permissions=1)
        self.save_policy()
        actual = evaluate(self.report, self.policy)
        self.assertEqual(actual["exit_code"], 1)
        self.assertEqual(actual["rules"][0]["decision"], "fail")
        self.rules["permissions"]["fail_on_finding"] = False
        self.save_policy()
        actual = evaluate(self.report, self.policy)
        self.assertEqual(actual["exit_code"], 0)
        self.assertEqual(actual["rules"][0]["decision"], "review")

    def test_unavailable_required_check_prevents_pass(self):
        self.rules["ssh"] = dict(self.rules["permissions"])
        self.save_report(permissions=1)
        self.save_policy()
        actual = evaluate(self.report, self.policy)
        self.assertEqual(actual["exit_code"], 2)
        self.assertEqual(actual["rules"][1]["observed"], "skipped")
        self.rules["ssh"]["require_complete"] = False
        self.save_policy()
        self.assertEqual(evaluate(self.report, self.policy)["exit_code"], 1)

    def test_repeated_fields_are_rejected(self):
        self.save_report()
        self.policy.write_text('{"schema_version":1,"schema_version":1,"rules":{}}')
        with self.assertRaisesRegex(ValueError, "repeated"):
            evaluate(self.report, self.policy)


if __name__ == "__main__":
    unittest.main()
