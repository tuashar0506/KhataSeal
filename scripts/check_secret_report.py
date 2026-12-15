"""Fail CI for detector findings; review false positives explicitly, not silently."""
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
findings = sum(len(items) for items in report["results"].values())
if findings:
    print(f"Secret scanner reported {findings} findings. Review locally; no secrets printed.")
    raise SystemExit(1)
print("No secret detector findings.")
