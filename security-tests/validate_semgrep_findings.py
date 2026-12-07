"""Fail the CI scan when any of DevSecBot's three custom rules stops matching."""

import json
import sys
from pathlib import Path

REPORT_PATH = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("semgrep-findings.json")

EXPECTED_RULES = {
    "test-sql-injection-fstring": "SQL Injection",
    "python-command-injection-shell-true": "Command Injection",
    "python-path-traversal": "Path Traversal",
}


def main():
    if not REPORT_PATH.is_file():
        print(f"Semgrep report not found: {REPORT_PATH}", file=sys.stderr)
        return 1

    with REPORT_PATH.open("r", encoding="utf-8") as report_file:
        report = json.load(report_file)

    results = report.get("results")
    if not isinstance(results, list):
        print("Semgrep report does not contain a results array.", file=sys.stderr)
        return 1

    detected = {
        finding.get("check_id")
        for finding in results
        if isinstance(finding, dict)
    }

    missing = []
    for rule_id, label in EXPECTED_RULES.items():
        if rule_id in detected:
            print(f"PASS: {label} rule detected ({rule_id})")
        else:
            print(f"FAIL: {label} rule was not detected ({rule_id})")
            missing.append(label)

    if missing:
        print("Missing expected detections: " + ", ".join(missing), file=sys.stderr)
        return 1

    print("All three DevSecBot vulnerability rules are detecting their test fixtures.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
