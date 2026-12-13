import test from "node:test";
import assert from "node:assert/strict";
import { myRoute } from "../gateway/app/agent_static/my.mjs";

const html = (strings, ...values) => strings.reduce((out, s, i) => out + s + (Array.isArray(values[i]) ? values[i].join("") : values[i] ?? ""), "");
const make = (request) => ({
  html, chip: (tone, label) => `[${tone}:${label}]`, when: (v) => `T(${v})`, ago: () => "", short: (v) => v, empty: (v) => v,
  panel: (title, body) => body, head: () => "", page: ({ tabs }) => tabs.find((t) => t.key === "mine").body,
  api: async (path) => ({ "/api/mcp-requests": { requests: [request] }, "/api/approved-mcp": { servers: [{ server_id: "s1", intake_id: 7, tools: [] }] },
    "/api/self-confirmations": { confirmations: [] } }[path]),
  viewer: { managed_devices: [] }, MANAGED_STATE: {}, consentTabs: async () => [{ n: 0, body: "" }, { body: "" }], consentRows: () => [],
  approvedMcpTable: () => "", approvedMcpSearch: () => "", listToolbar: () => "", intakeNewBody: () => "",
});
const base = { id: 7, display_name: "Docs", status: "APPROVED", created_at: "x", registered_lifecycle: "OPERATING" };

test("a provisional approval is listed with its own chip, expiry and tool counts", async () => {
  const out = (await myRoute(make({ ...base, provisional: { open: true, valid_until: "2026-12-03", tools: ["a"], deferred: ["b", "c"] } }), "mine", new URLSearchParams())).html;
  assert.match(out, /\[alert:선허용\]/);
  assert.match(out, /T\(2026-12-03\)/);
  assert.match(out, /먼저 열린 도구 1개 · 정식 승인 뒤 2개/);
  assert.doesNotMatch(out, /\[allow:승인\]/);
});

test("a formal approval keeps the plain approved chip", async () => {
  const out = (await myRoute(make({ ...base, provisional: { open: false, valid_until: "2026-12-03", tools: [], deferred: [] } }), "mine", new URLSearchParams())).html;
  assert.match(out, /\[allow:승인\]/);
});

test("employee guidance distinguishes preparation, PC errors and rejection without exposing review notes", async () => {
  const request = async (overrides) => (await myRoute(make({ ...base, id: 8, ...overrides }), "mine", new URLSearchParams())).html;
  const preparing = await request({ evidence: { managed_source_pending: true } });
  assert.match(preparing, /사용 준비 중입니다/);
  assert.doesNotMatch(preparing, /사용 가능/);
  const failed = await request({ evidence: { managed_source_error: "internal detail" } });
  assert.match(failed, /PC에 연결하지 못했습니다/);
  assert.doesNotMatch(failed, /internal detail/);
  const rejected = await request({ status: "REJECTED", review_note: "private note" });
  assert.match(rejected, /재검토가 필요하면/);
  assert.doesNotMatch(rejected, /private note/);
});
