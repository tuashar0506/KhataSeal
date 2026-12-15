"""Fixed local defensive tests, isolated by pytest temporary synthetic fixtures.

No network target, arbitrary command, shell, or test selection parameters.
The report contains pytest observations, not simulated success indicators.
"""
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OBJECTIVES = {
    "test_crypto": "Confidentiality, authenticated encryption, signatures and strict transcripts",
    "test_pki": "Trusted identity bindings, certificate usage/status and independent evidence",
    "test_api": "Object authorization, CSRF, replay resistance and atomic ledger finalization",
    "test_usecases": "Independent decryption, receipt verification and integer financial balances",
}


def main():
    if len(sys.argv) != 1:
        raise SystemExit("This fixed laboratory accepts no parameters.")
    with tempfile.TemporaryDirectory(prefix="khata-lab-") as temporary:
        report = Path(temporary) / "results.xml"
        process = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "backend/tests/test_crypto.py",
                "backend/tests/test_pki.py",
                "backend/tests/test_api.py",
                "tests/test_usecases.py",
                "-q",
                f"--junitxml={report}",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if not report.exists():
            print(json.dumps({"status": "error", "exit_code": process.returncode,
                              "diagnostic": "Test runner did not produce a report."}))
            return 1
        observations = []
        for case in ET.parse(report).getroot().iter("testcase"):
            classname = case.attrib.get("classname", "")
            failure = case.find("failure")
            error = case.find("error")
            skipped = case.find("skipped")
            passed = failure is None and error is None and skipped is None
            observations.append({
                "name": case.attrib["name"],
                "objective": next((objective for module, objective in OBJECTIVES.items()
                                   if module in classname), "Security regression"),
                "expected": "All defensive assertions hold for synthetic fixtures.",
                "observed": "Assertions passed." if passed else "Inspect local pytest output.",
                "pass": passed,
                "duration_seconds": float(case.attrib.get("time", 0)),
                "diagnostic": "No confidential fixture data included.",
            })
        print(json.dumps({
            "environment": "isolated temporary SQLite databases and synthetic keys",
            "exit_code": process.returncode,
            "tests": observations,
            "limitations": [
                "CLI only; not an administrator browser laboratory.",
                "Not all 28 requested laboratory scenarios are implemented.",
                "No deployed PostgreSQL or TLS test is implied.",
            ],
        }, ensure_ascii=False, indent=2))
        return process.returncode


if __name__ == "__main__":
    raise SystemExit(main())
