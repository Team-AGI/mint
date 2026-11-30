"""A termination probe can call a read tool whose required arguments are not in the fixed sample list (QA-SA-012).

Plain unit check of decommission._sample against tool schemas like the ones hosted servers publish.
"""
from __future__ import annotations

import json

from jsonschema import Draft202012Validator

from app import decommission

SCHEMAS = {
    "resolve-library-id": {"type": "object", "properties": {"libraryName": {"type": "string"}, "query": {"type": "string"}},
                           "required": ["libraryName", "query"]},
    "query-docs": {"type": "object", "properties": {"libraryId": {"type": "string", "minLength": 3},
                                                     "tokens": {"type": "integer", "minimum": 1000}},
                   "required": ["libraryId", "tokens"]},
    "enum-and-array": {"type": "object", "properties": {"mode": {"enum": ["fast", "deep"]},
                                                          "tags": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                                                          "opts": {"type": "object", "properties": {"x": {"type": "boolean"}}, "required": ["x"]}},
                       "required": ["mode", "tags", "opts"]},
    "nullable": {"type": "object", "properties": {"n": {"type": ["null", "number"]}}, "required": ["n"]},
}
failed = 0
for name, schema in SCHEMAS.items():
    value = decommission._sample({"type": "object", **schema})
    ok = Draft202012Validator(schema).is_valid(value)
    failed += not ok
    print(json.dumps({"check": name, "ok": ok, "arguments": value}, ensure_ascii=False))
print(json.dumps({"title": "termination probe arguments", "checks": len(SCHEMAS), "failed": failed}))
raise SystemExit(1 if failed else 0)
