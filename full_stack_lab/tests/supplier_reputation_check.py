"""Supplier reputation grading: two positive signals or a GitHub-verified organization make a known supplier."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from app.supplier_reputation import DONE, grade  # noqa: E402

done = lambda **kw: {"status": DONE, **kw}  # noqa: E731
aged = {"domain": done(age_days=4000)}
verified_org = {"github": done(found=True, verified=True, account_days=10, stars=0)}

assert grade({**aged, "registry": done(listed=True, publisher="domain")})["grade"] == "trusted"
assert grade(verified_org)["grade"] == "trusted", "a GitHub-verified organization alone is trusted"
assert grade(aged)["grade"] == "review", "one ordinary positive signal is not enough"
assert grade({**verified_org, "domain": done(age_days=5)})["grade"] == "failed", "a negative signal outranks verification"
assert grade({})["grade"] == "unknown"
print("PASS supplier_reputation_check")
