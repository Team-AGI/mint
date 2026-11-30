"""A repository without a licence file still records the licence its package metadata declares (QA-SA-006).

Plain unit check: intake_worker.declared_license on temporary checkouts.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "supply_chain"))
from intake_worker import declared_license  # noqa: E402

CASES = [
    ('[project]\nname = "n"\nlicense = "MIT"\n', None, "MIT"),
    ('[project]\nname = "n"\nlicense = {text = "Apache-2.0"}\n', None, "Apache-2.0"),
    ('[project]\nname = "n"\nclassifiers = ["License :: OSI Approved :: MIT License", "Programming Language :: Python"]\n', None, "MIT"),
    ('[project]\nname = "n"\nlicense = {file = "LICENSE"}\n', None, None),  # left to the licence-file scan
    ('[project]\nname = "n"\nclassifiers = ["License :: OSI Approved :: MIT License", "License :: OSI Approved :: BSD License"]\n',
     None, None),  # two licences named: not guessed
    (None, {"name": "n", "license": "ISC"}, "ISC"),
    (None, None, None),
    ("not toml [", None, None),
]

failed = 0
for pyproject, package, expected in CASES:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        if pyproject is not None:
            (root / "pyproject.toml").write_text(pyproject, encoding="utf-8")
        if package is not None:
            (root / "package.json").write_text(json.dumps(package), encoding="utf-8")
        found = declared_license(root)
        got = found["spdx"] if found else None
        ok = got == expected
        failed += not ok
        print(json.dumps({"check": f"{(pyproject or json.dumps(package))[:60]!r}", "ok": ok, "got": got, "expected": expected},
                         ensure_ascii=False))
print(json.dumps({"title": "declared licence fallback", "checks": len(CASES), "failed": failed}))
raise SystemExit(1 if failed else 0)
