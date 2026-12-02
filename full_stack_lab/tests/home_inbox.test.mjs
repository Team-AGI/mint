import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadInbox, inboxRoute, reviewHref } from "../gateway/app/agent_static/inbox.mjs";

const html = (strings, ...values) => strings.reduce((out, s, i) => out + s + (Array.isArray(values[i]) ? values[i].join("") : values[i] ?? ""), "");
const filterChips = (items, active) => items.map(([key, label, count, href]) => `<${key === active ? "on" : "off"} ${href}>${label}${count == null ? "" : ` ${count}`}`).join("|");
const make = (alertsPayload) => ({
  html, raw: (v) => v, chip: (tone, label) => `[${tone}:${label}]`, when: (v) => `T(${v})`, ago: () => "", short: (v) => v,
  empty: (v) => v, panel: (title, body) => body, filterChips, approvalHistory: () => "HISTORY", setLedger: () => {}, setApprovalLists: () => {},
  INTAKE_STATUS: {}, MANAGED_STATE: { pending: "활성화 대기" }, ACTION: {},
  api: async (path) => (path === "/approvals" ? { approvals: [{ id: "a1", created_at: "2026-12-02T01:00:00Z", requested_by: "u", server_id: "s", tool: "t" }], total: 1, page_size: 30 }
    : path.startsWith("/api/signup-requests") ? { requests: [{ id: 5, status: "pending", requested_at: "2026-12-02T00:00:00Z", username: "kim" }] }
    : { requests: [] }),
  gw: async (path) => {
    if (path.startsWith("audit/alerts")) return alertsPayload;
    if (path === "endpoint/inventory") return { agents: [] };
    if (path === "policy/ledger") return { policies: [] };
    return { rows: [], requests: [] };
  },
});

test("the unread alert count comes from the server and alerts are not queue rows", async () => {
  const data = await loadInbox(make({ unread_count: 7, alerts: [{ id: 1 }] }));
  assert.equal(data.unreadAlerts, 7);
  assert.deepEqual(data.items.map((i) => i.kind), ["people", "approval"]);
  assert.equal(data.failed.size, 0);
});

test("a failed alert lookup does not hide the queue", async () => {
  const c = make(null);
  c.gw = async (path) => { if (path.startsWith("audit/alerts")) throw new Error("down"); return { rows: [], requests: [], agents: [], policies: [] }; };
  const data = await loadInbox(c);
  assert.equal(data.unreadAlerts, 0);
  assert.equal(data.items.length, 2);
});

test("the todo tab has filter chips and one unread-alert link instead of KPI cards", async () => {
  const out = await inboxRoute(make({ unread_count: 3 }), new URLSearchParams("t=todo"));
  assert.equal(out.total, 5);
  assert.match(out.html, /<on #\/overview\?t=todo>전체 2/);
  assert.match(out.html, /#\/overview\?t=todo&f=approval>호출 승인 1/);
  assert.match(out.html, /<off #\/activity\?t=alerts&alert_state=new>읽지 않은 경보 3/);
  assert.doesNotMatch(out.html, /평균 대기|가장 오래된 대기|\#\/inbox/);
});

test("no alert line when nothing is unread, and history keeps the chip active", async () => {
  const out = await inboxRoute(make({ unread_count: 0 }), new URLSearchParams("t=todo&view=history"));
  assert.doesNotMatch(out.html, /읽지 않은 경보/);
  assert.match(out.html, /<on #\/overview\?t=todo&view=history>처리 이력/);
  assert.match(out.html, /HISTORY/);
});

test("a review link opens the item on the home page", () => {
  assert.equal(reviewHref({ kind: "approval", key: "approval:a1" }), "#/overview?t=todo&f=approval&open=approval%3Aa1");
});

const source = readFileSync(new URL("../gateway/app/agent_static/console.js", import.meta.url), "utf8");

test("the menu has the five groups, settings at the bottom and no separate inbox or termination page", () => {
  const pages = source.slice(source.indexOf("const PAGES = ["), source.indexOf("];", source.indexOf("const PAGES = [")));
  assert.deepEqual([...new Set([...pages.matchAll(/group: "([^"]+)"/g)].map((m) => m[1]))], ["홈", "기록", "통제", "MCP", "사람·엔드포인트", "관리"]);
  assert.match(pages, /id: "settings", label: "설정", group: "관리"/);
  assert.doesNotMatch(pages, /id: "inbox"|id: "termination"/);
});

test("old addresses are redirected and the browser no longer stores alert read state", () => {
  assert.match(source, /at\.page === "inbox"\) \{/);
  assert.match(source, /const next = go\("overview", "todo"\)/);
  assert.match(source, /at\.page === "termination" && !at\.arg\) return go\("servers", "termination"\)/);
  assert.doesNotMatch(source, /mcp-console-alerts-seen|alertsSeen|markAlertsSeen|read_ranges/);
});

test("zero unread alerts and zero queue shows the plain empty state, unread alerts become the next action", async () => {
  const none = (payload) => { const c = make(payload); c.api = async () => ({ approvals: [], total: 0, requests: [] }); c.gw = async (path) => (path.startsWith("audit/alerts") ? payload : { rows: [], requests: [], agents: [], policies: [] }); return c; };
  const quiet = await inboxRoute(none({ unread_count: 0 }), new URLSearchParams("t=todo"));
  assert.equal(quiet.total, 0);
  assert.match(quiet.html, /처리할 일 없음/);
  const alerts = await inboxRoute(none({ unread_count: 6 }), new URLSearchParams("t=todo"));
  assert.equal(alerts.total, 6);
  assert.doesNotMatch(alerts.html, /처리할 일 없음/);
  assert.match(alerts.html, /읽지 않은 경보 6건/);
  assert.doesNotMatch(alerts.html, /호출 승인 0|도입 신청 0|엔드포인트 요청 0/);
});
