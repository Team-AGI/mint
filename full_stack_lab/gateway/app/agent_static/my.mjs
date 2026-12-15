import { consentState, reportView } from "./dash.mjs";
const OPEN_REQUEST = ["HOLD", "VALIDATION_QUEUED", "VALIDATING", "VALIDATED", "REMOTE_REVIEWED"];
const TABS = ["available", "consent", "confirm", "mine", "new"];

const CONFIRM_STATUS = { PENDING: ["alert", "확인 필요"], CONFIRMED: ["allow", "확인함"], REJECTED: ["block", "거절"],
  USED: ["outline", "실행됨"], EXPIRED: ["outline", "만료"] };
const OPERATION = { delete: "삭제", share: "공유·권한 부여", transfer: "외부 전송", confirm: "본인 확인 지정" };

export function confirmPanel(c, rows) {
  const pending = rows.filter((r) => r.status === "PENDING");
  const table = (list) => c.html`<table class="data"><thead><tr><th>작업</th><th>대상</th><th>수신자</th><th>주요 인자</th><th>상태</th><th>시각</th><th></th></tr></thead><tbody>
    ${list.map((r) => c.html`<tr><td><b>${OPERATION[r.operation] || "—"}</b><span class="sub"><code>${r.server_id}.${r.tool_name}</code></span></td>
      <td>${r.target || "—"}</td><td>${r.recipient || "—"}</td>
      <td>${(r.display?.arguments || []).map((a) => String(a.value).length > 80
        ? c.html`<details><summary>${a.name}: ${c.short(a.value, 60)}</summary><pre class="small">${a.value}</pre></details>`
        : c.html`<div class="small">${a.name}: ${a.value}</div>`)}</td>
      <td>${c.chip(...(CONFIRM_STATUS[r.status] || ["", "—"]))}</td>
      <td class="small nowrap">${c.when(r.decided_at || r.created_at)}${r.status === "CONFIRMED" ? c.html`<span class="sub">${c.when(r.expires_at)}까지</span>` : ""}</td>
      <td class="num nowrap">${r.status === "PENDING" ? c.html`<button class="btn sm" data-act="self-confirm" data-id="${r.id}" data-decision="reject">거절</button><button class="btn sm primary" data-act="self-confirm" data-id="${r.id}" data-decision="confirm">확인하고 실행 허용</button>` : ""}</td></tr>`)}
    </tbody></table>`;
  return { n: pending.length, body: c.html`<div class="stack">
    ${c.panel("확인 요청", pending.length ? table(pending) : c.empty("확인할 요청 없음"), { flush: true })}
    ${c.panel("처리 기록", rows.length > pending.length ? table(rows.filter((r) => r.status !== "PENDING")) : c.empty("기록 없음"), { flush: true })}</div>` };
}

const CONSENT = { granted: ["allow", "동의함"], pending: ["alert", "동의 필요"], denied: ["block", "거부"], revoked: ["outline", "철회"],
  before: ["outline", "동의 전"], none: ["outline", "동의 불필요"], unknown: ["outline", "확인 불가"] };

const STAGE = { check: ["approval", "검사 중"], review: ["approval", "관리자 심사 대기"], action: ["alert", "직원 조치 필요"],
  provisional: ["alert", "선허용"], approved: ["allow", "승인"], rejected: ["block", "거부"], retired: ["block", "폐기"], withdrawn: ["block", "회수"] };
function requestStage(c, r, servers, rows) {
  if (["VALIDATION_QUEUED", "VALIDATING"].includes(r.status)) return ["check", "검사가 끝나면 관리자에게 전달됩니다."];
  if (["HOLD", "VALIDATED", "REMOTE_REVIEWED"].includes(r.status)) return ["review", "관리자가 검사 결과를 검토 중입니다."];
  if (r.status === "FAILED") return ["action", "주소 확인 후 새 신청"];
  if (r.status !== "APPROVED") return ["rejected", "재검토가 필요하면 관리자에게 문의하십시오."];
  if (["RETIRED", "TERMINATING"].includes(r.registered_lifecycle)) return ["retired", "사용 종료 · 필요하면 새 신청"];
  if (r.evidence?.deregistered) return ["withdrawn", r.evidence.provisional ? "선허용 회수 · 필요하면 새 신청"
    : "등록 해제 · 필요하면 새 신청"];
  const server = servers.find((s) => String(s.intake_id) === String(r.id));
  if (!server && r.evidence?.managed_source_error) return ["approved", "PC에 연결하지 못했습니다. 관리자에게 문의하십시오."];
  if (!server && r.evidence?.managed_source_pending) return ["approved", "사용 준비 중입니다."];
  if (!server && r.intake_kind === "repository" && !r.registered_server_id) return ["approved", "내려받기 전용"];
  if (!server) return ["approved", "사용 대상·기한 확인 필요"];
  if (["pending", "denied", "revoked"].includes(consentState(server, rows))) return ["action",
    c.html`본인 동의 필요 <a class="btn sm" href="#/my?t=consent&server=${encodeURIComponent(server.server_id)}">동의 검토</a>`];
  const trial = r.provisional;
  if (trial?.open) return ["provisional", c.html`${c.when(trial.valid_until)}까지 사용 가능
    <span class="sub">먼저 열린 도구 ${trial.tools.length}개 · 정식 승인 뒤 ${trial.deferred.length}개</span>
    <button class="btn sm" type="button" data-act="available-mcp" data-id="${server.server_id}">이용 방법</button>`];
  return ["approved", c.html`사용 가능 <button class="btn sm" type="button" data-act="available-mcp" data-id="${server.server_id}">이용 방법</button>`];
}

const consentChip = (c, rows, server) => {
  const state = consentState(server, rows);
  const [tone, label] = CONSENT[state];
  return ["pending", "denied", "revoked"].includes(state)
    ? c.html`${c.chip(tone, label)} <a class="btn sm" href="#/my?t=consent&server=${encodeURIComponent(server.server_id)}">동의 검토</a>` : c.chip(tone, label);
};

const deviceCard = (c) => {
  const devices = (c.viewer.managed_devices || []).filter((d) => d.status === "active");
  const newest = (list) => [...list].sort((a, b) => String(reportView(b).at).localeCompare(String(reportView(a).at)))[0];
  const best = newest(devices.filter((d) => d.managed_state === "active")) || devices.find((d) => d.managed_state) || devices[0];
  const view = reportView(best);
  const delayed = view.state === "active" && view.delayed;
  const label = !best ? "미연결" : delayed ? "보고 지연" : c.MANAGED_STATE[view.state] || "—";
  const tone = view.state === "active" && !delayed ? "" : "alert";
  const held = { quarantined: "관리자가 확인하기 전까지 MCP를 쓸 수 없습니다. 관리자에게 알려 주세요.",
    pending: "관리자의 활성화를 기다리는 중입니다." }[view.state];
  const report = best ? (held || `${best.hostname ? `${best.hostname} · ` : ""}${view.at ? `최근 보고 ${c.ago(view.at)}` : "보고 없음"}`) : "";
  return c.html`<div class="kpi ${tone}"><div class="label">내 PC 연결</div><div class="value">${label}</div>
    <div class="foot"><span class="delta">${report}</span>${c.viewer.kit ? c.html`<button class="btn sm" type="button" data-act="pc-kit">연결 설정</button>` : ""}</div></div>`;
};

export async function myRoute(c, tab, query) {
  const [{ requests }, { servers, stopped = [] }, consent, catalog, { confirmations }] = await Promise.all([c.api("/api/mcp-requests"), c.api("/api/approved-mcp"), c.consentTabs(query),
    tab === "new" ? c.api("/api/mcp-catalog/search") : Promise.resolve(null), c.api("/api/self-confirmations")]);
  const confirm = confirmPanel(c, confirmations);
  const [pending, history] = consent;
  const rows = c.consentRows();
  const open = requests.filter((r) => OPEN_REQUEST.includes(r.status)).length;
  const active = TABS.includes(tab) ? tab : "available";
  const tabs = [
    { key: "available", label: "사용 가능한 MCP", body: c.panel("사용 가능한 MCP",
      c.approvedMcpTable(servers, c.approvedMcpSearch(), (server) => consentChip(c, rows, server), stopped), { flush: true,
        tools: servers.length ? c.listToolbar("available-mcp", "이름 또는 기능 검색", c.approvedMcpSearch()) : "" }) },
    { key: "consent", label: "내 동의", n: pending.n || null, hot: pending.hot, body: c.html`<div class="stack">${pending.body}${history.body}</div>` },
    { key: "confirm", label: "확인 요청", n: confirm.n || null, hot: confirm.n > 0, body: confirm.body },
    { key: "mine", label: "전체 신청", n: requests.length, body: c.panel("내 신청", requests.length ? c.html`<table class="data"><thead><tr><th>서비스</th><th>상태</th><th>다음 단계</th><th>신청</th></tr></thead><tbody>
      ${requests.map((r) => { const [stage, next] = requestStage(c, r, servers, rows); return c.html`<tr><td><b>${r.display_name}</b>${r.requested_org ? c.html`<span class="sub">${r.requested_org.name} 한정</span>` : ""}</td><td class="nowrap">${c.chip(...STAGE[stage])}</td>
        <td class="small">${next}</td>
        <td class="small nowrap">${c.when(r.created_at)}</td></tr>`; })}</tbody></table>` : c.html`<div class="idle-state">${c.empty("신청 없음")}<a class="btn sm" href="#/my?t=new">새 신청</a></div>`, { flush: true }) },
    { key: "new", label: "새 신청", body: c.intakeNewBody(query, catalog) },
  ];
  const cards = c.html`<div class="kpis kpis-4 compact">${deviceCard(c)}
    <a class="kpi ${pending.n ? "alert" : ""}" href="#/my?t=consent"><div class="label">동의 필요</div><div class="value">${pending.n}</div></a>
    <a class="kpi ${confirm.n ? "alert" : ""}" href="#/my?t=confirm"><div class="label">확인 요청</div><div class="value">${confirm.n}</div></a>
    <a class="kpi" href="#/my?t=mine"><div class="label">진행 중 신청</div><div class="value">${open}</div></a></div>`;
  return { html: c.page({ head: c.head("내 MCP"), kpis: cards, tabs, active }) };
}
