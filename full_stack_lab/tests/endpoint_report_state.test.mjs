import test from "node:test";
import assert from "node:assert/strict";
import { reportState, isSilent, monitorBadges, watchStale } from "../gateway/app/agent_static/screens.mjs";

const now = Date.parse("2026-12-02T10:00:00Z");
const at = (secondsAgo) => new Date(now - secondsAgo * 1000).toISOString();
const managed = (secondsAgo) => ({ managed_state: "active", heartbeat_at: at(secondsAgo), last_seen_at: at(secondsAgo) });

test("a managed PC is disconnected once its last report is older than the blocking limit", () => {
  assert.equal(reportState(managed(120), now), "fresh");
  assert.equal(reportState(managed(181), now), "delayed");
  assert.equal(reportState(managed(300), now), "delayed");
  assert.equal(reportState(managed(90000), now), "stale");
  assert.equal(isSilent(managed(300), now), true);
});

test("the report time, not the last contact, decides for a managed PC", () => {
  assert.equal(reportState({ ...managed(600), last_seen_at: at(5) }, now), "delayed");
  assert.equal(reportState({ managed_state: "active", last_seen_at: at(5) }, now), "never");
});

test("an unmanaged agent keeps the fifteen minute window", () => {
  assert.equal(reportState({ last_seen_at: at(600) }, now), "fresh");
  assert.equal(reportState({ managed_state: "unmanaged", last_seen_at: at(1200) }, now), "delayed");
});

test("unconfirmed recovery, failed check and open alert remain distinct", () => {
  const event = {details: {state: "degraded", until: at(180)}};
  const pc = {...managed(240), watch_health: [event]};
  assert.equal(watchStale(event, now), false);
  assert.deepEqual(monitorBadges(pc, now), [["alert", "감시 이상"]]);
  event.details.until = at(181);
  pc.enforcement_checks = {kernel_watch: false};
  pc.report_lost_alert = true;
  assert.deepEqual(monitorBadges(pc, now).map(([, name]) => name),
    ["감시 이상 · 갱신 지연", "감시 점검 실패", "보고 중단 경보"]);
  event.details.state = "recovered";
  assert.equal(watchStale(event, now), false);
  assert.deepEqual(monitorBadges(pc, now), monitorBadges(pc, now, false));
  assert.deepEqual(monitorBadges(managed(300), now), []);
});
