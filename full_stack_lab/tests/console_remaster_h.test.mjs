import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

globalThis.localStorage = { getItem: () => "en" };
const { makeTranslator } = await import("../gateway/app/agent_static/i18n.mjs");
const { EN } = await import("../gateway/app/agent_static/i18n-en.mjs");

const dir = new URL("../gateway/app/agent_static/", import.meta.url);
const source = readFileSync(new URL("console.js", dir), "utf8").replace(/\r\n/g, "\n");
const translate = makeTranslator(EN).translate;
const HANGUL = /[가-힣]/;

test("every enforcement rule name in the ledger has an English name", () => {
  const ledger = JSON.parse(readFileSync(new URL("../opa/policy_ledger.json", import.meta.url), "utf8")).policy_ledger;
  const missing = Object.entries(ledger).filter(([, row]) => HANGUL.test(translate(row.name))).map(([id]) => id);
  assert.deepEqual(missing, []);
});

test("the feature is called 선허용 and the admin-chosen list 사전 승인, never 임시 승인", () => {
  for (const name of readdirSync(dir)) {
    if (!/\.(js|mjs)$/.test(name) || name === "i18n-en.mjs") continue;
    assert.doesNotMatch(readFileSync(new URL(name, dir), "utf8"), /임시 승인/, name);
  }
  assert.equal(translate("선허용"), "Provisional access");
  assert.equal(translate("사전 승인"), "Pre-approval");
});

test("the policy label uses the English title and translated ledger names in English mode", () => {
  assert.match(source, /const ledgerName = .*t\(name\)/);
  assert.match(source, /const orgPolicyTitle = .*policyText\(found, "title"\)/);
  assert.match(source, /const policyLabel = \(id\) => ledgerName\(id\) \|\| orgPolicyTitle\(id\)/);
});

const procedure = (() => {
  const start = source.indexOf("function procedureState(d) {");
  const body = source.slice(start, source.indexOf("\n}\n", start) + 2);
  return new Function(`const PROCEDURE = ["a", "b", "c", "d", "e", "f", "g"];\n${body}\nreturn procedureState;`)();
})();

test("the stepper marks every step that is satisfied and the current step is the first unmet one", () => {
  const assessed = { case: { status: "ASSESSED", cutover_at: "x", grade: "T3" }, evidence: [{ meaning: { state: true } }],
    targets: [{ status: "UNVERIFIABLE" }] };
  const steps = procedure(assessed);
  assert.deepEqual(steps.map((s) => s.done), [true, true, false, false, true, true, false]);
  assert.deepEqual(steps.map((s) => s.now), [false, false, true, false, false, false, false]);
  const ready = { case: { status: "ASSESSED", cutover_at: "x", grade: "T1" }, evidence: [{ meaning: { state: true } }], targets: [{ status: "REVOKED" }] };
  assert.equal(procedure(ready)[6].now, true);
});

test("the close button is the primary action only when the closing step is current", () => {
  assert.match(source, /const closeNow = Boolean\(procedureState\(d\)\[6\]\?\.now\)/);
  assert.match(source, /c\.status === "ASSESSED" && !closeNow \? html`<button type="button" data-act="close-case">종결<\/button>`/);
  assert.match(source, /c\.status === "ASSESSED" && closeNow \? html`<button class="btn danger solid" data-act="close-case">종결<\/button>`/);
});

test("the running servers tab and the vulnerability scan use the same lifecycle rule", () => {
  assert.match(source, /const live = servers\.filter\(\(s\) => !s\.lifecycle \|\| s\.lifecycle === "OPERATING"\)/);
  assert.match(source, /label: "운영 중", n: live\.length/);
});

test("duplicate numbers are removed from tabs and headers", () => {
  assert.doesNotMatch(source, /label: "정책", n: total/);
  assert.doesNotMatch(source, /label: "집행 규칙", n: policyLedger\.length/);
  assert.doesNotMatch(source, /label: "조정 값", n: tunables\.length/);
  assert.doesNotMatch(source, /전체 누적/);
  assert.doesNotMatch(source, /label: "심사 대기", n: waiting\.length/);
  assert.doesNotMatch(source, /label: "사용자", n: rows\.length/);
  assert.match(source, /n: exceptionsActive\?\.exceptions\.length \|\| null/);
});

test("old tab addresses move to the new location", () => {
  assert.match(source, /at\.page === "activity" && t === "tools"\) return go\("activity", "live", \{ route: "endpoint" \}\)/);
  assert.match(source, /at\.page === "people" && t === "signups"\) return go\("overview", "todo", \{ f: "people" \}\)/);
  assert.match(source, /at\.page === "intake" && t === "requests"\) return go\("overview", "todo", \{ f: "endpoint" \}\)/);
  assert.match(source, /at\.page === "servers" && t === "tools"\) return go\("servers", "servers"\)/);
});

test("tool names get break opportunities only after underscore, hyphen and dot", () => {
  const line = source.split("\n").find((row) => row.startsWith("const breakName ="));
  const { breakName } = new Function(`const raw = (s) => s; const esc = (v) => String(v);\n${line}\nreturn { breakName };`)();
  assert.equal(breakName("validate_and_render-mermaid.diagram"), "validate_<wbr>and_<wbr>render-<wbr>mermaid.<wbr>diagram");
});

test("settings and credential sections no longer carry explanatory paragraphs or environment variable names", () => {
  assert.doesNotMatch(source, /UPSTREAM_CREDENTIAL_MAX_DAYS/);
  assert.doesNotMatch(source, /사전 승인한 원격 MCP 중 공급자 평판이 높고/);
  assert.match(source, /기준 일수 \$\{data\.max_days\}일\(배포 설정\)/);
});

test("the sidebar separates the people and endpoint icons and uses the glossary names", () => {
  assert.match(source, /ICON\.endpoints = '<path d="M18 5a2 2 0 0 1 2 2v8\.5/);
  assert.doesNotMatch(source, /ICON\.endpoints = ICON\.people/);
  assert.doesNotMatch(source, /<th>호스트<\/th>/);
  assert.doesNotMatch(source, /사람·기기/);
});

test("the shared request form only asks for the URL and purpose and keeps the endpoint reference", () => {
  const render = new Function("t", `
    ${source.slice(source.indexOf("class Raw "), source.indexOf("const short ="))}
    const panel = (_, body) => body, catalogResults = () => "";
    ${source.slice(source.indexOf("function intakeNewBody("), source.indexOf("ROUTES.intake ="))}
    return intakeNewBody;`)(translate);
  const markup = String(render(new URLSearchParams({ asked: "request-7", source: "https://example.org", purpose: "</textarea>" })));
  const form = markup.split("</form>")[0];
  assert.deepEqual([...form.matchAll(/name="([^"]+)"/g)].map((m) => m[1]), ["source_url", "purpose", "endpoint_request_id"]);
  assert.match(form, /type="hidden" name="endpoint_request_id" value="request-7"/);
  assert.match(form, /&lt;\/textarea&gt;/);
  assert.match(form, /placeholder="E.g. look up/);
  assert.doesNotMatch(translate("신청하면 MINT가 자동으로 검사하고 관리자에게 심사를 요청합니다."), HANGUL);
});

test("verdict chips use the column heading only in decision columns", () => {
  const helpers = source.slice(source.indexOf("class Raw "), source.indexOf("const short ="));
  const labels = source.slice(source.indexOf("const DECISION ="), source.indexOf("const ARTIFACT_KIND"));
  const verdict = source.slice(source.indexOf("const decisionChip ="), source.indexOf("const gradeChip"));
  const format = new Function(helpers + labels + verdict + "return decisionChip;")();
  assert.match(String(format("Block")), /<span>판정<\/span> 차단/);
  assert.equal(String(format("Block", { inColumn: true })), '<span class="chip verdict block">차단</span>');
  assert.match(String(format("<tag>", { inColumn: true })), /&lt;tag&gt;/);
});

test("the console logo uses black on light surfaces and retains dark mode contrast", () => {
  const css = readFileSync(new URL("console.css", dir), "utf8");
  assert.match(css, /--logo-ink:#111;/);
  assert.match(css, /\[data-theme="dark"\][^{]*\{[^}]*--logo-ink:#ecf2f8;/);
  assert.match(css, /\.app-title \.logo\{[^}]*color:var\(--logo-ink\)/);
});

test("endpoint audit distinguishes observed activity, OS receipt and rejected requests", () => {
  const body = source.slice(source.indexOf("function osEventTone("), source.indexOf("function osEventTarget("));
  const { osEventKind, osEventResult } = new Function(body + "\nreturn { osEventKind, osEventResult };")();
  for (const [action, label] of [["observed", "MCP 활동 관측"], ["blocked", "MCP 종료 요청 수락"], ["block_failed", "MCP 차단 요청 실패"]]) {
    assert.equal(osEventKind({ kind: "mcp-intercepted", details: { action } }), label);
    assert.doesNotMatch(translate(label), HANGUL);
    assert.doesNotMatch(translate(osEventResult(action)), HANGUL);
  }
  assert.equal(osEventKind({ kind: "kill-attempt", details: { method: "restart" } }), "감시 재시작");
});

test("registration uses the server mode and does not restore legacy automatic activation", () => {
  assert.match(source, /simple_allowed: select.value === "both"/);
  assert.doesNotMatch(source, /data-act-change="endpoint-auto"|body: \{ auto_activate:/);
  assert.match(source, /kit.simple_allowed === false \? raw\("checked disabled"\)/);
  assert.match(source, /typeof data.simple_allowed !== "boolean"/);
});

test("monitor health separates record loss, enforcement and recovery", () => {
  const body = source.slice(source.indexOf("function osEventTone("), source.indexOf("const MANAGED_MODE"));
  const { osEventKind, osEventTone, watchDetails, modeCoverage } = new Function("when", body +
    "\nreturn {osEventKind, osEventTone, watchDetails, modeCoverage};")((value) => value);
  const event = { kind: "watch-health", details: { sensor: "windows_watch", state: "degraded",
    cause: "etw_lost", dropped: 1, dropped_total: 3, enforcement: "unaffected" } };
  assert.equal(osEventKind(event), "감시 이상");
  assert.equal(osEventTone(event), "alert");
  const values = Object.fromEntries(watchDetails(event.details));
  assert.equal(values["집행 상태"], "집행 영향 없음");
  assert.equal(values["기동 후 누적 손실"], 3);
  assert.equal(values["마지막 정상"], "—");
  event.details.state = "recovered";
  event.details.dropped = 0;
  assert.equal(osEventKind(event), "감시 복구");
  assert.equal(osEventTone(event), "allow");
  assert.equal(Object.fromEntries(watchDetails(event.details))["구간 손실"], 0);
  Object.assign(event.details, {sensor_state: "degraded", open_causes: "scan_fallback"});
  assert.equal(osEventKind(event), "감시 일부 복구");
  assert.equal(osEventTone(event), "alert");
  assert.equal(Object.fromEntries(watchDetails(event.details))["다른 미복구 원인"], "주기 검사로 전환");
  for (const mode of ["simple", "isolated"]) assert.doesNotMatch(translate(modeCoverage(mode)), HANGUL);
});

test("an isolated-only policy preserves the update route for active standard installations", () => {
  const fn = source.slice(source.indexOf("function mayUpdateSimple("), source.indexOf("function kitView("));
  const mayUpdate = new Function(fn + "\nreturn mayUpdateSimple;")();
  const kit = { simple_allowed: false };
  const d = { platform: "Windows 11", status: "active", managed_state: "active", mode: "simple" };
  assert.equal(mayUpdate(kit, "windows", [d]), true);
  assert.equal(mayUpdate(kit, "linux", [d]), false);
  assert.equal(mayUpdate(kit, "windows", [{ ...d, status: "revoked" }]), false);
  assert.equal(mayUpdate(kit, "windows", []), false);
});
