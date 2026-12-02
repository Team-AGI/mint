import test from "node:test";
import assert from "node:assert/strict";
import { splitConnections, reliesTone, feedStale } from "../gateway/app/agent_static/console-state.mjs";

const now = Date.parse("2026-12-01T10:00:00Z");
const at = (secondsAgo) => new Date(now - secondsAgo * 1000).toISOString();
const open = (i) => i.class === "shadow_or_unknown";

test("unapproved connections split into current and past by report age", () => {
  const items = [{ key: "a", class: "shadow_or_unknown", evidence_at: at(30) }, { key: "b", class: "shadow_or_unknown", evidence_at: at(7200) },
    { key: "c", class: "gateway_mcp", evidence_at: at(7200) }];
  const { current, past } = splitConnections(items, open, now);
  assert.deepEqual(current.map((i) => i.key), ["a"]);
  assert.deepEqual(past.map((i) => i.key), ["b"]);
});

test("red emphasis only for a current unapproved connection", () => {
  assert.equal(reliesTone({ class: "shadow_or_unknown", evidence_at: at(10) }, open, now), "block");
  assert.equal(reliesTone({ class: "shadow_or_unknown", evidence_at: at(7200) }, open, now), "outline");
  assert.equal(reliesTone({ class: "gateway_backend_connector", evidence_kind: "ledger", evidence_at: at(60) }, open, now), "outline");
});

test("list and distribution totals differ means the distribution is stale", () => {
  assert.equal(feedStale(26, { total: 21 }), true);
  assert.equal(feedStale(26, { total: 26 }), false);
  assert.equal(feedStale(26, null), false);
});
