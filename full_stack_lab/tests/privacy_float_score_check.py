"""A search result's similarity scores (0.634…) are not card numbers.

Presidio reads the digits of a float as a card number; joined without the dot they pass Luhn by chance (one in ten),
so a documentation search with a dozen scored hits was withheld whole (MCP-OUTPUT-001, DeepWiki/Cloudflare Docs demo).
An integer that really is a card number is still withheld. Runs anywhere, no Presidio: the analyzer is replaced.
"""
import asyncio
import json
import sys
from unittest.mock import patch

from app import privacy

RESULTS = []


def ok(label, condition, **detail):
    RESULTS.append(bool(condition))
    print(json.dumps({"check": label, "ok": bool(condition), **detail}, ensure_ascii=False), flush=True)


def luhn_number(prefix: int, length: int) -> int:
    digits = str(prefix)
    while len(digits) < length - 1:
        digits += "0"
    for check in range(10):
        if privacy._luhn(digits + str(check)):
            return int(digits + str(check))
    raise AssertionError


async def withheld(payload) -> bool:
    async def analyzer(text, ignore=None):
        # Stand-in for Presidio's credit-card recogniser: it reports a 13-19 digit run, which for a float is the
        # fraction without "0." (as seen on a Cloudflare Docs search result).
        import re
        return [{"entity_type": "CREDIT_CARD", "start": m.start(), "end": m.end(), "score": 1.0}
                for m in re.finditer(r"\d{13,19}", text)]
    with patch.object(privacy, "analyze", analyzer):
        try:
            await privacy.mask_payload(payload)
        except privacy.InspectionUnavailable:
            return True
    return False


async def main() -> int:
    fraction = luhn_number(63472008705139, 16)
    score = {"results": [{"similarity": float(f"0.{fraction}"), "title": "Limits"}]}
    ok("the score's digits form a Luhn-valid 16-digit run", privacy._identifier_number(fraction) == "CARD_NUMBER")
    ok("a result with float similarity scores is returned", not await withheld(score), payload=score)
    card = luhn_number(4111111111111, 16)
    ok("an integer card number is still withheld", await withheld({"id": card}), id=len(str(card)))
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
