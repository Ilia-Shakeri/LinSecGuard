"""Local contract tests for the enterprise workflow."""

import csv
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from policy import evaluate
from compare import build_drift, drift_state
from export import export_summary
from report_store import retention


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

    def save_policy(self, **fields):
        self.policy.write_text(json.dumps({"schema_version": 1, "rules": self.rules, **fields}))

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

    def test_exception_expires_and_never_waives_unavailable(self):
        self.save_policy(exceptions={
            "permissions": {"owner": "example-owner", "reason": "example-reason", "expires_on": "2030-01-02"},
        })
        self.save_report(permissions=1)
        active = evaluate(self.report, self.policy, today=date(2030, 1, 1))
        self.assertEqual(active["exit_code"], 0)
        self.assertEqual(active["rules"][0]["decision"], "excepted")
        self.assertNotIn("example-owner", json.dumps(active))
        expired = evaluate(self.report, self.policy, today=date(2030, 1, 2))
        self.assertEqual(expired["exit_code"], 1)
        self.assertEqual(expired["rules"][0]["exception"], "expired")
        self.save_report(permissions=2)
        self.assertEqual(evaluate(self.report, self.policy, today=date(2030, 1, 1))["exit_code"], 2)

    def test_exception_requires_all_fields(self):
        self.save_report(permissions=1)
        self.save_policy(exceptions={"permissions": {"owner": "", "reason": "sample", "expires_on": "2030-01-02"}})
        with self.assertRaisesRegex(ValueError, "invalid policy exception"):
            evaluate(self.report, self.policy)

    def test_drift_keeps_incomplete_results_visible(self):
        before = self.root / "before.json"
        self.save_report(permissions=1, ports=1)
        self.report.replace(before)
        self.save_report(permissions=2, ports=0)
        changes = build_drift(before, self.report)
        states = {row["check"]: row["state"] for row in changes["checks"]}
        self.assertEqual(states, {"services": "clear", "permissions": "unavailable", "ports": "fixed"})
        self.assertEqual(changes["exit_code"], 1)
        self.assertEqual(drift_state(0, 1), "new")
        self.assertEqual(drift_state(1, 1), "open")

    def test_csv_export_uses_only_validated_fields(self):
        self.save_report(permissions=1, ports=2)
        output = io.StringIO()
        export_summary(self.report, output)
        rows = list(csv.DictReader(io.StringIO(output.getvalue())))
        self.assertEqual(rows[1], {
            "profile": "quick", "filesystem_scope": "single", "check": "permissions",
            "status": "finding", "exit_code": "1",
        })
        self.assertEqual(rows[2]["status"], "incomplete")
        self.assertNotIn(str(self.root), output.getvalue())

    def test_csv_export_allows_column_projection(self):
        self.save_report(permissions=1)
        output = io.StringIO()
        export_summary(self.report, output, ("check", "status"))
        self.assertEqual(output.getvalue().splitlines()[0], "check,status")
        with self.assertRaisesRegex(ValueError, "known CSV columns"):
            export_summary(self.report, output, ("hostname",))

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses Linux directory descriptors")
    def test_retention_plans_then_deletes_only_owned_matching_old_reports(self):
        old = self.root / "linsecguard-audit-old.json"
        recent = self.root / "linsecguard-audit-recent.json"
        unrelated = self.root / "notes.json"
        for file in (old, recent, unrelated):
            file.touch()
        os.utime(old, (10, 10))
        os.utime(unrelated, (10, 10))
        link = self.root / "linsecguard-audit-link.json"
        link.symlink_to(unrelated)
        plan = retention(self.root, 1)
        self.assertEqual(plan["eligible"], [old.name])
        self.assertEqual(plan["deleted"], [])
        self.assertTrue(old.exists())
        applied = retention(self.root, 1, apply=True)
        self.assertEqual(applied["deleted"], [old.name])
        self.assertEqual(applied["failed"], [])
        self.assertTrue(recent.exists() and unrelated.exists() and link.is_symlink())


if __name__ == "__main__":
    unittest.main()
