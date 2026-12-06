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

test("alerts become grouped rows in the alert lane, the server count is kept", async () => {
  const alerts = [{ id: 1, kind: "unapproved-endpoint-mcp", created_at: "2026-12-02T02:00:00Z", evidence: { hostname: "pc1" } },
    { id: 2, kind: "unapproved-endpoint-mcp", created_at: "2026-12-02T03:00:00Z", evidence: { hostname: "pc1" } },
    { id: 3, kind: "call-burst", created_at: "2026-12-02T04:00:00Z", acked_at: "2026-12-02T05:00:00Z", evidence: {} }];
  const data = await loadInbox(make({ unread_count: 7, alerts }));
  assert.equal(data.unreadAlerts, 7);
  assert.deepEqual(data.items.map((i) => [i.kind, i.lane]), [["people", "decide"], ["approval", "decide"], ["alert", "alert"]]);
  const alert = data.items.find((i) => i.kind === "alert");
  assert.equal(alert.count, 2);
  assert.equal(alert.work, "미등록 MCP 사용");
  assert.deepEqual(alert.basis, ["POL-E-06"]);
  assert.equal(data.failed.size, 0);
});

test("a pending source revision update is one decide row with its range, origin and critical count", async () => {
  const c = make({ unread_count: 0, alerts: [] });
  const base = c.api;
  c.api = async (path) => path === "/api/registry/revisions/pending" ? { items: [
    { server_id: "time-a23f680f", display_name: "Time", rev: 3, from_commit: "a".repeat(40), to_commit: "b".repeat(40), ref: "v1.4.0", origin: "request", requested_by: "kim", created_at: "2026-12-02T06:00:00Z", critical: 2 },
    { server_id: "fetch-1", display_name: "Fetch", rev: 1, from_commit: "c".repeat(40), to_commit: "d".repeat(40), ref: null, origin: "watch", requested_by: null, created_at: "2026-12-02T07:00:00Z", critical: 0 }] } : base(path);
  const data = await loadInbox(c);
  const rows = data.items.filter((i) => i.kind === "revision");
  assert.equal(rows.length, 2);
  assert.deepEqual(rows.map((r) => r.lane), ["decide", "decide"]);
  const [first, second] = rows;
  assert.equal(first.key, "revision:time-a23f680f:3");
  assert.equal(first.summary, "Time");
  assert.equal(first.sub, "aaaaaaa → bbbbbbb · v1.4.0");
  assert.equal(first.who, "kim");
  assert.match(first.work, /치명적 발견 2건/);
  assert.equal(second.who, "상류 감시");
  assert.equal(second.sub, "ccccccc → ddddddd");
  assert.doesNotMatch(second.work, /치명적/);
  assert.equal(data.failed.size, 0);
});

test("a failed pending-revision lookup is named and does not hide the queue", async () => {
  const c = make({ unread_count: 0, alerts: [] });
  const base = c.api;
  c.api = async (path) => { if (path === "/api/registry/revisions/pending") throw new Error("down"); return base(path); };
  const data = await loadInbox(c);
  assert.ok(data.failed.has("revision"));
  assert.equal(data.items.length, 2);
});

test("a failed alert lookup does not hide the queue", async () => {
  const c = make(null);
  c.gw = async (path) => { if (path.startsWith("audit/alerts")) throw new Error("down"); return { rows: [], requests: [], agents: [], policies: [] }; };
  const data = await loadInbox(c);
  assert.equal(data.unreadAlerts, 0);
  assert.equal(data.items.length, 2);
  assert.ok(data.failed.has("alert"));
});

test("the todo tab shows four lanes and one table per lane with work, policy numbers and an action", async () => {
  const out = await inboxRoute(make({ unread_count: 3, alerts: [] }), new URLSearchParams("t=todo"));
  assert.equal(out.total, 2);
  for (const label of ["결정 대기", "사후 검토", "경보 대응", "운영 조치"]) assert.match(out.html, new RegExp(label));
  assert.match(out.html, /lane tone-approval[^"]*" href="#\/overview\?t=todo&f=decide"/);
  assert.match(out.html, /<b>가입 승인<\/b>/);
  assert.match(out.html, /class="pid"[^>]*>POL-R-15</);
  assert.match(out.html, />승인 검토<\/button>/);
  assert.doesNotMatch(out.html, /평균 대기|가장 오래된 대기|\#\/inbox|읽지 않은 경보 3/);
});

test("a lane filter keeps only that lane, and history replaces the tables", async () => {
  const only = await inboxRoute(make({ unread_count: 0, alerts: [] }), new URLSearchParams("t=todo&f=review"));
  assert.match(only.html, /처리할 일 없음/);
  const out = await inboxRoute(make({ unread_count: 0, alerts: [] }), new URLSearchParams("t=todo&view=history"));
  assert.match(out.html, /todo-history on/);
  assert.match(out.html, /HISTORY/);
});

test("a review link opens the item on the home page", () => {
  assert.equal(reviewHref({ kind: "approval", key: "approval:a1" }), "#/overview?t=todo&f=approval&open=approval%3Aa1");
});

const source = readFileSync(new URL("../gateway/app/agent_static/console.js", import.meta.url), "utf8");

test("the menu has the five groups, settings at the bottom and no separate inbox or termination page", () => {
  const pages = source.slice(source.indexOf("const PAGES = ["), source.indexOf("];", source.indexOf("const PAGES = [")));
  assert.deepEqual([...new Set([...pages.matchAll(/group: "([^"]+)"/g)].map((m) => m[1]))], ["홈", "기록", "MCP", "사람·엔드포인트", "통제", "관리"]);
  assert.match(pages, /id: "settings", label: "설정", group: "관리"/);
  assert.doesNotMatch(pages, /id: "inbox"|id: "termination"/);
});

test("old addresses are redirected and the browser no longer stores alert read state", () => {
  assert.match(source, /at\.page === "inbox"\) \{/);
  assert.match(source, /const next = go\("overview", "todo"\)/);
  assert.match(source, /at\.page === "termination" && !at\.arg\) return go\("servers", "termination"\)/);
  assert.doesNotMatch(source, /mcp-console-alerts-seen|alertsSeen|markAlertsSeen|read_ranges/);
});

test("an empty queue shows the plain empty state and zero lanes", async () => {
  const none = (payload) => { const c = make(payload); c.api = async () => ({ approvals: [], total: 0, requests: [] }); c.gw = async (path) => (path.startsWith("audit/alerts") ? payload : { rows: [], requests: [], agents: [], policies: [] }); return c; };
  const quiet = await inboxRoute(none({ unread_count: 0, alerts: [] }), new URLSearchParams("t=todo"));
  assert.equal(quiet.total, 0);
  assert.match(quiet.html, /처리할 일 없음/);
  assert.match(quiet.html, /lane tone-block zero/);
});
