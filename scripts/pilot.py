"""Measure a controlled permission finding and fix on a disposable Linux host."""

import json
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def audit(path, expected):
    start = time.monotonic_ns()
    run = subprocess.run(
        ["bash", str(ROOT / "LinSecGuard.sh"), "audit", "--profile", "quick",
         "--format", "json", "--one-file-system", str(path)],
        capture_output=True, check=False, timeout=60,
    )
    report = json.loads(run.stdout)
    codes = {entry["check"]: entry["exit_code"] for entry in report["checks"]}
    if run.returncode != expected or report["exit_code"] != expected or codes != {
        "permissions": expected, "ports": 0, "services": 0
    }:
        raise RuntimeError(f"Pilot check outcomes differ from the fixture: {codes}")
    return (time.monotonic_ns() - start) // 1_000_000


def main():
    start = time.monotonic_ns()
    with tempfile.TemporaryDirectory(prefix="linsecguard-pilot-") as directory:
        path = Path(directory)
        seeded = path / "seed"
        seeded.touch(mode=0o600)
        setup_ms = (time.monotonic_ns() - start) // 1_000_000
        clean_ms = audit(path, 0)
        seeded.chmod(0o666)
        finding_ms = audit(path, 1)
        start = time.monotonic_ns()
        seeded.chmod(0o640)
        fix_ms = (time.monotonic_ns() - start) // 1_000_000
        fixed_ms = audit(path, 0)

    print(json.dumps({
        "environment": "controlled Linux fixture",
        "setup_ms": setup_ms,
        "clean_audit_ms": clean_ms,
        "finding_audit_ms": finding_ms,
        "fix_fixture_ms": fix_ms,
        "fixed_audit_ms": fixed_ms,
        "seeded_findings_detected": 1,
        "clean_runs_with_findings": 0,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
