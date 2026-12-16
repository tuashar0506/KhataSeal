"""Fail CI for detector findings; review false positives explicitly, not silently."""
import json
import sys
from pathlib import Path

report = json.load(open(sys.argv[1], encoding="utf-8"))
baseline_path = Path(".secrets.baseline")
baseline = json.loads(baseline_path.read_text()) if baseline_path.exists() else {"results": {}}
reviewed = {
    (path, item["type"], item["hashed_secret"])
    for path, items in baseline["results"].items()
    for item in items
    if item.get("is_secret") is False and item.get("review_reason")
}
unknown = [
    (path, item["type"], item["line_number"])
    for path, items in report["results"].items()
    for item in items
    if (path, item["type"], item["hashed_secret"]) not in reviewed
]
if unknown:
    print(f"Secret scanner reported {len(unknown)} unreviewed findings. No secrets printed.")
    for path, kind, line in unknown:
        print(f"{path}:{line} ({kind})")
    raise SystemExit(1)
print("No unreviewed findings; exact public-fixture/test-literal hashes are documented.")
