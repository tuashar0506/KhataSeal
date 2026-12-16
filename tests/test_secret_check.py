import json
import subprocess
import sys
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / "scripts/check_secret_report.py"


def test_secret_review_allows_only_exact_reviewed_findings(tmp_path):
    reviewed = {"type": "Secret Keyword", "hashed_secret": "reviewed-hash", "line_number": 1,
                "is_secret": False, "review_reason": "Synthetic fixture reviewed."}
    baseline = {"results": {"fixture.py": [reviewed]}}
    (tmp_path / ".secrets.baseline").write_text(json.dumps(baseline))
    report = tmp_path / "report.json"
    report.write_text(json.dumps(baseline))
    accepted = subprocess.run([sys.executable, str(CHECKER), str(report)],
                              cwd=tmp_path, capture_output=True, check=False)
    assert accepted.returncode == 0
    reviewed["hashed_secret"] = "unreviewed-new-hash"
    report.write_text(json.dumps({"results": {"fixture.py": [reviewed]}}))
    denied = subprocess.run([sys.executable, str(CHECKER), str(report)],
                            cwd=tmp_path, capture_output=True, check=False)
    assert denied.returncode == 1
    assert b"unreviewed findings" in denied.stdout


def test_secret_review_without_baseline_fails_closed(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"results": {"fixture.py": [
        {"type": "Secret Keyword", "hashed_secret": "new-hash", "line_number": 5},
    ]}}))
    result = subprocess.run([sys.executable, str(CHECKER), str(report)],
                            cwd=tmp_path, capture_output=True, check=False)
    assert result.returncode == 1
