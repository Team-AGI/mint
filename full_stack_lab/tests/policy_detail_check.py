"""Policy detail data: content, basis, code and English text of organization_policies.json.

The committed JSON must be self-consistent: every code block is the exact slice of the file it names,
every basis entry has a reviewed reason in policy/source/policy_basis_map.json, and every policy has English text.
Set POLICY_XLSM to the policy workbook to also check that a fresh build reproduces the committed JSON."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "full_stack_lab" / "gateway"))
from app import organization_policy

HANGUL = re.compile(r"[가-힣]")
SOURCES = {"MCP Specification", "MCP Security Best Practices", "OWASP MCP Top 10", "OWASP MCP Security Cheat Sheet", "ISO/IEC 42001:2023",
           "NIST AI RMF 1.0", "개인정보 보호법", "인공지능기본법", "ISMS-P"}
TEXT = ["title", "content", "condition", "required_evidence", "pass_condition", "block_condition", "checkpoint", "exception_text"]
DATA = json.loads((ROOT / "full_stack_lab/gateway/app/organization_policies.json").read_text(encoding="utf-8"))
MAP = json.loads((ROOT / "policy/source/policy_basis_map.json").read_text(encoding="utf-8"))
POLICIES = DATA["policies"]


class Detail(unittest.TestCase):
    def test_the_catalog_still_loads_with_the_new_fields(self):
        loaded = organization_policy.catalog()
        self.assertEqual(loaded["source_state"], "available")
        self.assertEqual(len(loaded["policies"]), 90)
        self.assertTrue(all("risk" in p and "rego" in p and "basis" in p for p in loaded["policies"]))

    def test_every_policy_has_risk_checkpoint_and_exception_text(self):
        for p in POLICIES:
            risk = p["risk"]
            self.assertIn(risk["level"], {"Critical", "High", "Medium", "Low"}, p["id"])
            self.assertTrue(re.fullmatch(r"SR-[A-Z]-\d\d", risk["sr"]) and re.fullmatch(r"RSK-[A-Z]-\d\d", risk["rsk"]), p["id"])
            self.assertEqual(risk["score"], risk["impact"] * risk["likelihood"], p["id"])
            self.assertTrue(p["checkpoint"].strip() and p["exception_text"].strip(), p["id"])

    def test_every_code_block_is_the_exact_slice_of_its_file(self):
        for p in POLICIES:
            for block in p["rego"]:
                self.assertIn(block["kind"], {"gateway", "definition", "python"}, p["id"])
                path = ROOT / block["file"]
                self.assertTrue(path.is_file(), block["file"])
                lines = path.read_text(encoding="utf-8").split("\n")
                self.assertEqual("\n".join(lines[block["start"] - 1:block["end"]]), block["code"], (p["id"], block["file"], block["start"]))
                if block["kind"] == "python":
                    self.assertTrue(block["refs"] and all(block["start"] <= n <= block["end"] and f'"{block["rule"]}"' in lines[n - 1] for n in block["refs"]), (p["id"], block["file"]))
                    continue
                if block["kind"] == "definition":
                    self.assertTrue(f"pol_id: {p['id']}" in block["code"] or f'finding("{p["id"]}"' in block["code"], p["id"])
                else:
                    self.assertTrue(block["rule"] in p["runtime_rule_ids"] and block["rule"] in block["code"] or block["rule"].startswith("PAC-"), (p["id"], block["rule"]))

    def test_python_enforcement_shows_code_and_comes_before_gateway_and_definition_blocks(self):
        order = {"python": 0, "gateway": 1, "definition": 2}
        for p in POLICIES:
            kinds = [order[block["kind"]] for block in p["rego"]]
            self.assertEqual(kinds, sorted(kinds), p["id"])
            for block in p["rego"]:
                if block["kind"] == "python":
                    self.assertTrue(block["code"].strip() and block["end"] - block["start"] < 100, (p["id"], block["file"], block["start"]))
        e17 = [block for block in next(p for p in POLICIES if p["id"] == "POL-E-17")["rego"] if block["kind"] == "python"]
        self.assertTrue(any(block["function"] == "execute_call" and "POL-E-17" in block["code"] for block in e17))

    def test_policies_without_code_are_only_those_the_gateway_never_brokers(self):
        self.assertEqual([p["id"] for p in POLICIES if not p["rego"]], ["POL-O-05"])

    def test_every_basis_entry_has_a_reviewed_reason(self):
        self.assertLessEqual(set(MAP), {p["id"] for p in POLICIES})
        for p in POLICIES:
            self.assertLessEqual(len(p["basis"]), 4, p["id"])
            self.assertEqual([(b["source"], b["item"], b["url"]) for b in p["basis"]], [(b["source"], b["item"], b["url"]) for b in MAP.get(p["id"], [])], p["id"])
            for b in p["basis"]:
                self.assertIn(b["source"], SOURCES)
                self.assertTrue(b["url"].startswith("https://"), b)
        for pid, entries in MAP.items():
            for entry in entries:
                self.assertGreaterEqual(len(entry["reason"]), 20, (pid, entry["item"]))
            self.assertEqual(len({(e["source"], e["item"]) for e in entries}), len(entries), pid)

    def test_basis_names_in_korean_have_english(self):
        for p in POLICIES:
            for b in p["basis"]:
                for key in ("source", "item"):
                    if HANGUL.search(b[key]):
                        self.assertTrue(b[f"{key}_en"] and not HANGUL.search(b[f"{key}_en"]), (p["id"], b[key]))

    def test_every_policy_has_english_text_without_hangul(self):
        for p in POLICIES:
            for key in TEXT + (["limitation"] if p.get("limitation") else []) + ["group_title"]:
                english = p[f"{key}_en"]
                self.assertTrue(english.strip() and not HANGUL.search(english), (p["id"], key))

    @unittest.skipUnless(os.getenv("POLICY_XLSM"), "set POLICY_XLSM to rebuild from the workbook")
    def test_a_fresh_build_reproduces_the_committed_json(self):
        result = subprocess.run([sys.executable, str(ROOT / "policy/tools/build_policy_detail.py"), "--xlsm", os.environ["POLICY_XLSM"], "--check"],
                                check=False, capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
