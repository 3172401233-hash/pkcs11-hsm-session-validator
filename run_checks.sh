#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "== Python compile =="
python3 -m compileall -q pkcs11_session_validator tests

echo "== Unit and chaos regression tests =="
python3 -m unittest discover -s tests -v

echo "== Acceptance gates =="
mkdir -p artifacts
python3 -m pkcs11_session_validator acceptance \
  --output artifacts/acceptance-report.json

python3 - <<'PY'
import json
import sys
from pathlib import Path

report_path = Path("artifacts/acceptance-report.json")
report = json.loads(report_path.read_text(encoding="utf-8"))
print(f"acceptance report: {report_path}")
print(f"overall_ok={report['overall_ok']}")
for gate, passed in report["gates"].items():
    print(f"  {'PASS' if passed else 'FAIL'} {gate}")
if not report["overall_ok"]:
    sys.exit(1)
PY

echo "== Demo =="
python3 -m pkcs11_session_validator demo
