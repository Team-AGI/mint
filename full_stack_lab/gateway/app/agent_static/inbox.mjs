let loaded = [];
// The home queue in four lanes by what the administrator has to do: decide, review what is already open, answer
// alerts, keep operations within their deadlines. Each row names its work in concrete terms and the policies behind it.
export const LANES = [["decide", "결정 대기"], ["review", "사후 검토"], ["alert", "경보 대응"], ["ops", "운영 조치"]];
const LANE_TONE = { decide: "approval", review: "info", alert: "block", ops: "restrict" };
const LANE_ICON = { decide: "approvals", review: "audit", alert: "coverage", ops: "settings" };
const KINDS = ["approval", "intake", "endpoint", "people", "execution", "change", "revision"];
export const KIND_LABEL = { approval: "호출 승인", intake: "도입 신청", endpoint: "엔드포인트 요청", signup: "가입 요청", device: "엔드포인트 활성화",
  execution: "실행 확인", change: "정의 변경", revision: "판 갱신" };
export const ALERTS_HREF = "#/activity?t=alerts&alert_state=new";
const INTAKE_OPEN = ["HOLD", "VALIDATED", "REMOTE_REVIEWED", "FAILED"];
const HOUR = 3600000;
const DUE_DAYS = 14;
const ALERT_KIND = { "unapproved-endpoint-mcp": "미등록 MCP 사용", "endpoint-quarantined": "엔드포인트 격리", "endpoint-report-lost": "엔드포인트 보고 중단",
  "unapproved-connection": "미승인 연결", "call-burst": "호출 급증", "policy-exception": "시한부 예외 부여", "new-tool": "새 도구",
  "package-vulnerability": "패키지 취약점", "incident-deadline": "사고 보고 기한", "policy-self-test-failed": "정책 점검 실패",
  "policy-engine-degraded": "정책 엔진 저하 판정", "database-degraded": "데이터베이스 장애 중 처리" };
const ALERT_BASIS = { "new-tool": ["POL-O-01", "POL-O-17"], "call-burst": ["POL-E-17", "POL-O-17"], "unapproved-endpoint-mcp": ["POL-E-06"],
  "unapproved-connection": ["POL-R-01"], "endpoint-quarantined": ["POL-E-06", "POL-R-18"], "endpoint-report-lost": ["POL-E-25", "POL-O-16"],
  "package-vulnerability": ["POL-O-07", "POL-O-08"], "policy-exception": ["POL-R-02", "POL-R-03"], "incident-deadline": ["POL-O-18"],
  "policy-self-test-failed": ["POL-O-16"], "policy-engine-degraded": ["POL-E-02"], "database-degraded": ["POL-E-02", "POL-E-25"] };

export function alertCallsHref(a) {
  const e = a.evidence || {};
  const at = new Date(a.created_at).getTime();
  if (!Number.isFinite(at) || !(e.server_id || e.policy_id || e.user_token)) return "";
  const q = new URLSearchParams({ since: new Date(at - HOUR).toISOString(), until: new Date(at + HOUR).toISOString() });
  if (e.server_id) q.set("server", e.server_id);
  if (e.policy_id) q.set("policy", e.policy_id);
  if (e.user_token) q.set("principal", e.user_token);
  return `#/activity?${q}`;
}

export const reviewHref = (item) => item.href || `#/overview?${new URLSearchParams({ t: "todo", f: item.kind, open: item.key })}`;

export const waitText = (ms) => {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return "방금";
  if (s < 3600) return `${Math.floor(s / 60)}분`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간`;
  return `${Math.floor(s / 86400)}일`;
};

const stamp = (value) => { const n = new Date(value).getTime(); return Number.isFinite(n) ? n : 0; };
const daysTo = (value, now = Date.now()) => (stamp(value) ? Math.floor((stamp(value) - now) / 86400000) : null);

const RISK_WORD = { very_high: "매우 높음", high: "높음" };
// The request's tools in one line for the work list (the same counts the review screen shows).
function toolLine(review) {
  if (!review) return "";
  return [`도구 ${review.tools.length}`, ...["very_high", "high"].filter((k) => review.counts[k]).map((k) => `${RISK_WORD[k]} ${review.counts[k]}`),
    ...(review.violations ? [`정책 위반 ${review.violations}`] : [])].join(" · ");
}

function intakeWork(r) {
  const remote = r.intake_kind === "remote-endpoint";
  const evidence = r.evidence || {};
  if (r.provisional?.open) {
    return { lane: "review", work: remote ? "선허용 사후 검토 · 원격 MCP" : "선허용 사후 검토 · 소스 MCP", action: "사후 검토",
      basis: ["POL-I-01", "POL-R-02", "POL-R-03"], expires: r.provisional.valid_until };
  }
  if (r.status === "APPROVED") return evidence.managed_source_error
    ? { lane: "ops", work: "PC 실행 등록 실패 · 소스 MCP", action: "원인 확인", basis: ["POL-I-08", "POL-R-18"] } : null;
  if (evidence.one_click_pending) return { lane: "decide", work: "2차 승인 · 위험 높음", action: "2차 승인", basis: ["POL-R-03", "POL-I-11"] };
  if (r.status === "FAILED") return { lane: "decide", work: "소스 검사 실패 · 재검증 또는 거부", action: "재검증", basis: ["POL-O-06", "POL-I-06"] };
  if (!remote && r.status === "HOLD") {
    return { lane: "decide", work: (evidence.reputation_summary || {}).grade === "failed" ? "소스 보류 · 악성 패키지" : "소스 보류 · 치명적 발견",
      action: "위험 검토", basis: ["POL-O-07", "POL-O-08", "POL-O-06"] };
  }
  if (!remote) return { lane: "decide", work: "소스 MCP 도입 심사", action: "심사", basis: ["POL-I-01", "POL-O-06", "POL-O-07"] };
  const grade = (evidence.supplier_reputation || {}).grade;
  return { lane: "decide", work: grade && grade !== "trusted" ? "원격 MCP 도입 심사 · 공급자 평판 확인" : "원격 MCP 도입 심사",
    action: "심사", basis: ["POL-I-01", "POL-I-04", "POL-R-03"] };
}

function alertRows(c, alerts) {
  const groups = new Map();
  for (const a of alerts) {
    if (a.acked_at || a.resolved_at || a.kind === "provisional-approval") continue;
    const e = a.evidence || {};
    const [target, href] = c.alertTarget ? c.alertTarget(a) : [e.server_id || e.hostname || "—", ""];
    const key = `${a.kind}|${target}`;
    const group = groups.get(key) || { rows: [], target, href };
    group.rows.push(a);
    groups.set(key, group);
  }
  return [...groups.values()].map(({ rows, target, href }) => {
    const first = rows.reduce((v, a) => (a.created_at < v.created_at ? a : v), rows[0]);
    const last = rows.reduce((v, a) => (a.created_at > v.created_at ? a : v), rows[0]);
    const detail = c.alertDetail ? c.alertDetail(last) : "";
    return { key: `alert:${last.id}`, kind: "alert", type: "alert", lane: "alert", at: first.created_at, last: last.created_at, count: rows.length,
      work: ALERT_KIND[last.kind] || "경보", action: "대응", basis: ALERT_BASIS[last.kind] || [], who: "",
      summary: target, sub: detail, target: href, ids: rows.map((a) => a.id), raw: last };
  });
}

export async function loadInbox(c) {
  const failed = new Set();
  const ok = (name) => () => { failed.add(name); return null; };
  const [first, intents, signups, inventory, requests, asked, alertList, ledger, registry, cases, revisions] = await Promise.all([
    c.api("/approvals").catch(ok("approval")),
    c.gw("dispatch-intents").catch(ok("execution")),
    c.api("/api/signup-requests?status=pending").catch(ok("people")),
    c.gw("endpoint/inventory").catch(ok("people")),
    c.api("/api/mcp-requests").catch(ok("intake")),
    c.gw("endpoint/requests").catch(ok("endpoint")),
    c.gw("audit/alerts?limit=200").catch(ok("alert")),
    c.gw("policy/ledger").catch(() => null),
    c.gw("registry").catch(ok("change")),
    c.gw("termination/cases?attention=overdue").catch(() => null),
    c.api("/api/registry/revisions/pending").catch(ok("revision")),
  ]);
  if (ledger) c.setLedger(ledger.policies || []);
  let pending = first?.approvals || [];
  const pages = first ? Math.min(5, Math.ceil((first.total ?? pending.length) / (first.page_size || 30))) : 0;
  if (pages > 1) {
    const more = await Promise.all(Array.from({ length: pages - 1 }, (_, i) => c.api(`/approvals?page=${i + 2}`).catch(() => null)));
    pending = pending.concat(more.flatMap((page) => page?.approvals || []));
  }
  if (first) c.setApprovalLists(first, { ...first, approvals: pending, page: 1 });
  const ruleBasis = c.ruleBasis || ((id) => (/^POL-/.test(id || "") ? [id] : []));
  const items = [];
  for (const a of pending) {
    const action = (c.ACTION || {})[a.action];
    items.push({ key: `approval:${a.id}`, kind: "approval", type: "approval", lane: "decide", at: a.created_at, expires: a.expires_at, own: a.own,
      work: action ? `호출 승인 · ${action}` : "호출 승인", action: "승인 검토", basis: [...ruleBasis(a.policy_id), "POL-I-10", "POL-E-20"],
      who: a.display_name || a.requested_by, summary: `${a.server_id}.${a.tool}`, sub: a.reason || a.summary || "", raw: a });
  }
  // A provisional registration closes on its own deadline; its review row stands for it, not a server deadline row.
  const provisionalServers = new Set((requests?.requests || []).filter((r) => r.provisional?.open && r.registered_server_id).map((r) => r.registered_server_id));
  for (const r of requests?.requests || []) {
    if (!(INTAKE_OPEN.includes(r.status) || r.status === "APPROVED")) continue;
    const work = intakeWork(r);
    if (!work) continue;
    items.push({ key: `intake:${r.id}`, kind: "intake", type: "intake", at: r.created_at, own: r.own, who: r.submitter_name || r.submitted_by_name || "—",
      summary: r.display_name, sub: [toolLine(r.tool_review), r.endpoint_url || [r.repository_url, r.repository_path].filter(Boolean).join(" · ")]
        .filter(Boolean).join(" · "),
      href: `#/intake/${encodeURIComponent(r.id)}`, raw: r, ...work });
  }
  for (const r of asked?.requests || []) {
    items.push({ key: `endpoint:${r.id}`, kind: "endpoint", type: "endpoint", lane: "decide", at: r.created_at, who: r.owner_name || r.hostname || "—",
      work: "PC 미등록 MCP 신청 보완", action: "검토", basis: ["POL-E-06", "POL-I-01"], summary: r.server_label, sub: r.purpose || "", raw: r });
  }
  for (const s of signups?.requests || []) {
    if (s.status !== "pending") continue;
    items.push({ key: `signup:${s.id}`, kind: "people", type: "signup", lane: "decide", at: s.requested_at, who: s.display_name || s.username,
      work: "가입 승인", action: "검토", basis: ["POL-R-15"], summary: s.username, sub: "", raw: s });
  }
  for (const a of inventory?.agents || []) {
    if (a.status === "revoked" || !["pending", "quarantined"].includes(a.managed_state) || !a.policy_hash) continue;
    const quarantined = a.managed_state === "quarantined";
    items.push({ key: `device:${a.endpoint_id}`, kind: "people", type: "device", lane: "decide", at: a.last_seen_at, who: a.owner_name || "—",
      work: quarantined ? "엔드포인트 격리 해제 검토" : "엔드포인트 활성화", action: "검토",
      basis: quarantined ? ["POL-R-20", "POL-E-06"] : ["POL-R-18", "POL-E-06"],
      summary: a.hostname || a.endpoint_id, sub: (c.MANAGED_STATE || {})[a.managed_state] || "", raw: a });
  }
  for (const u of intents?.rows || []) {
    items.push({ key: `execution:${u.request_id}`, kind: "execution", type: "execution", lane: "review", at: u.attempted_at, who: u.display_name || u.user_token,
      work: "실행 결과 확인", action: "확인", basis: ["POL-E-22"], summary: `${u.server_id}.${u.tool_name}`, sub: (c.ACTION || {})[u.action] || "", raw: u });
  }
  const now = Date.now();
  for (const s of registry?.servers || []) {
    const registration = registry.registrations?.[s.id];
    const href = `#/servers/${encodeURIComponent(s.id)}`;
    const name = s.display_name || s.id;
    if (s.lifecycle && s.lifecycle !== "OPERATING") continue;
    // A console-approved remote server whose tools changed waits on a tool-by-tool decision (its changed tools are blocked meanwhile).
    if (s.status === "DRIFT" && registration?.intake_id && s.deployment !== "local") {
      items.push({ key: `change:${s.id}`, kind: "change", type: "change", lane: "decide", at: s.drift_observed_at || s.last_seen_at, who: s.supplier || "—",
        work: "도구 정의 변경 재승인", action: "변경 검토", basis: ["POL-O-01", "POL-O-09"], summary: name, sub: s.status_reason || "", href, raw: s });
    }
    if (s.status === "DISABLED") {
      items.push({ key: `stopped:${s.id}`, kind: "server", type: "server", lane: "ops", at: s.disabled_at || s.last_seen_at, who: "",
        work: "긴급 중지 중 · 재개 또는 종료", action: "서버 열기", basis: ["POL-O-19"], summary: name, sub: s.status_reason || "", href, raw: s });
    }
    const left = daysTo(registration?.valid_until, now);
    if (left != null && left <= DUE_DAYS && !registration?.provisional && !provisionalServers.has(s.id)) {
      items.push({ key: `due:${s.id}`, kind: "server", type: "server", lane: "ops", at: registration.valid_until, expires: registration.valid_until,
        who: "", work: left < 0 ? "사용 기한 지남" : "사용 기한 임박", action: "기한 확인", basis: ["POL-R-02", "POL-R-03"],
        summary: name, sub: "", href, raw: s });
    }
  }
  for (const r of revisions?.items || []) {
    const range = `${String(r.from_commit || "").slice(0, 7)} → ${String(r.to_commit || "").slice(0, 7)}${r.ref ? ` · ${r.ref}` : ""}`;
    items.push({ key: `revision:${r.server_id}:${r.rev}`, kind: "revision", type: "revision", lane: "decide", at: r.created_at,
      who: r.origin === "request" ? r.requested_by || "—" : r.origin === "watch" ? "상류 감시" : "관리자 확인",
      work: r.critical ? `소스 MCP 판 갱신 · 치명적 발견 ${r.critical}건` : "소스 MCP 판 갱신", action: "판 검토",
      basis: ["POL-I-01", "POL-O-06", "POL-O-07"], summary: r.display_name || r.server_id, sub: range, raw: r });
  }
  for (const k of cases?.cases || []) {
    items.push({ key: `termination:${k.id}`, kind: "termination", type: "termination", lane: "ops", at: k.due_at, expires: k.due_at,
      who: "", work: "종료 처리 기한 지남", action: "종료 처리", basis: ["POL-D-01", "POL-D-03"],
      summary: k.engagement_label || k.server_id, sub: k.outstanding ? `회수 남음 ${k.outstanding}건` : "", href: "#/servers?t=termination", raw: k });
  }
  items.push(...alertRows(c, alertList?.alerts || []));
  items.sort((x, y) => (stamp(x.expires) || Infinity) - (stamp(y.expires) || Infinity) || (stamp(x.at) || Infinity) - (stamp(y.at) || Infinity));
  return { items, failed, approvals: first, unreadAlerts: Number(alertList?.unread_count) || 0 };
}

const policyCell = (c, ids) => {
  const list = [...new Set(ids || [])];
  if (!list.length) return c.html`<td class="todo-basis">—</td>`;
  const href = c.policyHref || ((id) => `#/policy?detail_kind=organization-policy&detail_id=${id}`);
  const title = c.policyTitle || (() => "");
  const [first, ...rest] = list;
  return c.html`<td class="todo-basis"><a class="pid" href="${href(first)}" title="${title(first)}">${first}</a><span class="ptitle">${title(first)}</span>${rest.length
    ? c.html`<span class="pmore">${rest.map((id) => c.html`<a class="pid sm" href="${href(id)}" title="${title(id)}">${id}</a>`)}</span>` : ""}</td>`;
};

const waitCell = (c, item) => {
  const age = Date.now() - stamp(item.at);
  return c.html`<td class="num nowrap" title="${c.when(item.at)}">${item.at && item.lane !== "ops" ? waitText(age) : "—"}</td>`;
};

const dueCell = (c, item) => {
  if (!item.expires) return c.html`<td class="num nowrap">—</td>`;
  const over = stamp(item.expires) <= Date.now();
  return c.html`<td class="num nowrap ${over ? "wait-over" : ""}">${c.when(item.expires)}</td>`;
};

const whoCell = (c, item) => {
  if (item.own) return c.html`<td class="cut">${c.chip("outline", "본인 요청")}</td>`;
  return c.html`<td class="cut">${item.who || "—"}</td>`;
};

const row = (c, item) => {
  const open = item.href ? c.html`data-act="goto" data-href="${item.href}"` : c.html`data-act="inbox-open" data-key="${item.key}"`;
  return c.html`<tr class="clickable" tabindex="0" ${c.raw(String(open))}>
    <td class="todo-work"><b>${item.work}</b>${item.count > 1 ? c.html`<span class="sub">발생 ${item.count}건</span>` : ""}</td>
    <td class="cut"><b>${item.summary}</b>${item.sub ? c.html`<span class="sub">${c.short(item.sub, 70)}</span>` : ""}</td>
    ${policyCell(c, item.basis)}${whoCell(c, item)}${waitCell(c, item)}${dueCell(c, item)}
    <td class="num"><button class="btn sm" type="button" ${c.raw(String(open))}>${item.action || "검토"}</button></td></tr>`;
};

const laneLead = (c, lane, rows) => {
  if (!rows.length) return "";
  if (lane === "alert") {
    const counts = {};
    for (const r of rows) counts[r.work] = (counts[r.work] || 0) + (r.count || 1);
    const [top, n] = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
    return `${top} ${n}건`;
  }
  const due = rows.filter((r) => r.expires).sort((a, b) => stamp(a.expires) - stamp(b.expires))[0];
  if (due) return `${c.when(due.expires)} ${stamp(due.expires) <= Date.now() ? "지남" : "기한"}`;
  const oldest = rows.reduce((v, r) => (stamp(r.at) && stamp(r.at) < stamp(v.at) ? r : v), rows[0]);
  return `가장 오래 ${waitText(Date.now() - stamp(oldest.at))}`;
};

const laneStrip = (c, groups, active) => c.html`<nav class="lane-strip" aria-label="용건">${LANES.map(([key, label]) => {
  const rows = groups[key];
  const n = rows.length;
  const on = active === key;
  return c.html`<a class="lane tone-${LANE_TONE[key]}${on ? " on" : ""}${n ? "" : " zero"}" href="#/overview?${new URLSearchParams(on ? { t: "todo" } : { t: "todo", f: key })}"${on ? c.raw(' aria-current="true"') : ""}>
    <span class="lane-icon">${c.icon ? c.icon(LANE_ICON[key]) : ""}</span><span class="lane-name">${label}</span><b class="lane-n">${n}</b><span class="lane-lead">${laneLead(c, key, rows) || "없음"}</span></a>`;
})}</nav>`;

const laneSection = (c, key, label, rows) => c.html`<section class="todo-lane tone-${LANE_TONE[key]}" id="lane-${key}" aria-label="${label}">
  <h2 class="todo-lane-head"><span>${label}</span><b>${rows.length}</b></h2>
  <div class="panel"><table class="data todo-table"><thead><tr><th>업무</th><th>대상</th><th>근거 정책</th><th>요청자</th>
    <th class="num">대기</th><th class="num">기한</th><th></th></tr></thead><tbody>${rows.map((item) => row(c, item))}</tbody></table></div></section>`;

// A failed lookup leaves these lanes unconfirmed: the card says so instead of showing an empty lane.
const FAILED_LANES = { approval: ["decide"], people: ["decide"], endpoint: ["decide"], change: ["decide"], revision: ["decide"],
  intake: ["decide", "review", "ops"], execution: ["review"], alert: ["alert"] };
// The home card: the four lanes and the first few items in the order the board itself sorts them (deadline, then age).
const TOP = 3;
const topBasis = (c, ids) => {
  const list = [...new Set(ids || [])];
  if (!list.length) return "";
  const href = c.policyHref || ((id) => `#/policy?detail_kind=organization-policy&detail_id=${id}`);
  const title = c.policyTitle || (() => "");
  return c.html`<span class="ti-basis"><a class="pid" href="${href(list[0])}" title="${title(list[0])}">${list[0]}</a>${list.length > 1 ? c.html`<span class="more">외 ${list.length - 1}</span>` : ""}</span>`;
};
const topItem = (c, item) => {
  const open = item.href ? c.html`data-act="goto" data-href="${item.href}"` : c.html`data-act="inbox-open" data-key="${item.key}"`;
  const over = item.expires && stamp(item.expires) <= Date.now();
  const when = item.expires ? c.html`<span class="ti-when${over ? " over" : ""}">${over ? "기한 지남" : `${c.when(item.expires)} 기한`}</span>`
    : item.at && item.lane !== "ops" ? c.html`<span class="ti-when">${waitText(Date.now() - stamp(item.at))} 대기</span>` : "";
  return c.html`<li class="todo-item tone-${LANE_TONE[item.lane]}" tabindex="0" ${c.raw(String(open))}>
    <span class="ti-dot" aria-hidden="true"></span>
    <span class="ti-main"><b>${item.work}</b><span class="ti-target">${item.summary}${item.count > 1 ? c.html` · 발생 ${item.count}건` : ""}</span></span>
    ${topBasis(c, item.basis)}${when}
    <button class="btn sm" type="button" ${c.raw(String(open))}>${item.action || "검토"}</button></li>`;
};

export function inboxCard(c, data) {
  const { items, failed } = data || { items: [], failed: new Set(["approval"]) };
  loaded = items;
  const groups = Object.fromEntries(LANES.map(([key]) => [key, items.filter((item) => item.lane === key)]));
  // Overdue first, then the oldest item of each lane in lane order, then the board order.
  const over = items.filter((item) => item.expires && stamp(item.expires) <= Date.now());
  const firsts = LANES.map(([key]) => groups[key][0]).filter(Boolean);
  const top = [...new Set([...over, ...firsts, ...items])].slice(0, TOP);
  const more = items.length - top.length;
  const unsure = new Set([...failed].flatMap((kind) => FAILED_LANES[kind] || []));
  const lead = (key, rows) => (key === "alert" && rows.length ? `발생 ${rows.reduce((n, r) => n + (r.count || 1), 0)}건` : laneLead(c, key, rows));
  const lanes = c.html`<nav class="home-lanes" aria-label="용건">${LANES.map(([key, label]) => {
    const rows = groups[key], gap = unsure.has(key);
    return c.html`<a class="home-lane tone-${LANE_TONE[key]}${rows.length ? "" : " zero"}" href="#/overview?${new URLSearchParams({ t: "todo", f: key })}">
      <span class="hl-name">${label}</span><b class="hl-n">${rows.length || !gap ? rows.length : "—"}</b><span class="hl-lead">${gap ? "조회 실패" : lead(key, rows) || "없음"}</span></a>`;
  })}</nav>`;
  const list = !data ? c.empty("업무 조회 실패", { failed: true })
    : top.length ? c.html`<ul class="todo-top">${top.map((item) => topItem(c, item))}</ul>`
      : failed.size ? c.empty("업무 조회 실패", { failed: true })
        : c.html`<p class="todo-clear">${c.icon ? c.icon("check") : ""}<span>처리할 일 없음</span></p>`;
  const partial = data && failed.size ? c.chip("alert", "일부 조회 실패") : "";
  return c.html`<section class="home-card todo-card" aria-labelledby="h-todo">
    <header class="hc-head"><h2 id="h-todo">처리할 일</h2><b class="hc-count">${items.length}</b>${partial}
      <span class="hc-links"><a href="#/overview?t=todo&amp;view=history">처리 이력</a><a href="#/overview?t=todo">전체 보기${more > 0 ? ` ${items.length}` : ""} <span aria-hidden="true">›</span></a></span></header>
    ${lanes}${list}</section>`;
}

export async function inboxRoute(c, query, data = null) {
  const raw = query.get("f") || "";
  const lane = LANES.some(([key]) => key === raw) ? raw : "";
  const kind = !lane && KINDS.includes(raw) ? raw : "";
  const history = query.get("view") === "history";
  const { items, failed } = data || await loadInbox(c);
  const groups = Object.fromEntries(LANES.map(([key]) => [key, items.filter((item) => item.lane === key)]));
  const visible = (rows) => (kind ? rows.filter((item) => item.kind === kind) : rows);
  const sections = LANES.filter(([key]) => !lane || key === lane).map(([key, label]) => [key, label, visible(groups[key])]).filter(([, , rows]) => rows.length);
  const historyLink = c.html`<a class="todo-history${history ? " on" : ""}" href="#/overview?${new URLSearchParams(history ? { t: "todo" } : { t: "todo", view: "history" })}">처리 이력</a>`;
  const body = history ? c.approvalHistory()
    : sections.length ? c.html`${sections.map(([key, label, rows]) => laneSection(c, key, label, rows))}`
      : c.empty("처리할 일 없음", { filtered: Boolean(lane || kind) });
  const status = failed.size ? c.chip("alert", `조회 실패 ${[...failed].map((key) => KIND_LABEL[key] || new Map(LANES).get(key) || key).join(", ")}`) : "";
  loaded = items;
  return {
    html: c.html`<div class="todo-board">${laneStrip(c, groups, lane)}<div class="todo-tools">${historyLink}</div>${body}</div>`,
    status, total: items.length,
    open: query.get("open") || "",
  };
}

const recentCalls = (c, rows) => (rows?.length ? c.html`<table class="data rows-32"><thead><tr><th>시각</th><th>판정</th><th>도구</th></tr></thead><tbody>
  ${rows.map((r) => c.html`<tr><td class="nowrap">${c.when(r.at)}</td><td>${c.decisionChip(r.decision, { inColumn: true })}</td><td class="cut"><code>${r.server}.${r.tool}</code></td></tr>`)}
  </tbody></table>` : c.empty("최근 호출 없음"));

const decide = (c, ...buttons) => c.html`<div class="row-actions inbox-decide">${buttons.map(([act, label, attrs]) =>
  c.html`<button class="btn" type="button" data-act="${act}" ${c.raw(attrs)}>${label}</button>`)}</div>`;

async function approvalBody(c, item) {
  const a = item.raw;
  const [recent, bundle] = await Promise.all([
    c.gw(`activity?${new URLSearchParams({ principal: a.requested_by, server: a.server_id, event_kind: "tools/call", limit: "5" })}`).catch(() => null),
    a.explanation ? c.gw(`approvals/${a.id}/evidence`).catch(() => null) : null]);
  const rows = (recent?.rows || []).slice(0, 5);
  const buttons = a.own && !c.soloApproval ? c.chip("outline", "본인 요청")
    : decide(c, ["reject", "거부", `data-id="${a.id}"`], ["approve", a.own ? "단독 승인" : "승인", `data-id="${a.id}"`]);
  return { title: item.summary, body: c.html`${c.basisPanel ? c.basisPanel(item.basis, { rule: a.policy_id }) : ""}${c.kv([
    ["요청자", `${a.display_name || a.requested_by}${a.department ? ` · ${a.department}` : ""}`],
    ["도구", c.html`<code>${a.server_id}.${a.tool}</code>`], ["행위", c.ACTION[a.action] || a.action], ["데이터 등급", c.DATA_CLASS[a.data_class] || a.data_class],
    ["승인 사유", a.reason], ["분류 근거", a.summary], ["요청 시각", c.when(a.created_at, { seconds: true })], ["만료 시각", c.when(a.expires_at)]])}
    ${bundle ? c.html`<h3>설명 증빙</h3>${c.impactExplanation(bundle.explanation)}` : ""}
    <h3>인자</h3>${c.json(a.arguments)}<h3>같은 사용자·서버 최근 호출</h3>${recentCalls(c, rows)}${buttons}` };
}

const withBasis = (c, item, body) => c.html`${c.basisPanel ? c.basisPanel(item.basis) : ""}${body}`;

const TARGET_LABEL = { "unapproved-endpoint-mcp": "미등록 MCP 목록 열기", "endpoint-quarantined": "엔드포인트 열기", "endpoint-report-lost": "엔드포인트 열기",
  "incident-deadline": "사고 보고 열기" };

const bodies = {
  approval: approvalBody,
  revision: async (c, item) => {
    const out = await c.revisionReview(item.raw.server_id, item.raw.rev);
    return { title: out.title, body: withBasis(c, item, out.body) };
  },
  alert: async (c, item) => {
    const a = item.raw;
    const calls = alertCallsHref(a);
    return { title: `${item.work} · ${item.summary}`, body: withBasis(c, item, c.html`${c.kv([["종류", item.work], ["대상", item.summary], ["내용", item.sub],
      ["발생", `${item.count}건`], ["처음", c.when(item.at)], ["마지막", c.when(item.last)]])}
      <div class="row-actions inbox-decide"><button class="btn" type="button" data-act="alert-ack" data-ids="${item.ids.join(",")}">읽음 처리</button>
      ${item.target ? c.html`<a class="btn" href="${item.target}">${TARGET_LABEL[a.kind] || "대상 열기"}</a>` : ""}
      ${calls ? c.html`<a class="btn" href="${calls}">관련 호출 보기</a>` : ""}</div>`) };
  },
  signup: async (c, item) => ({ title: item.summary, body: withBasis(c, item, c.html`${c.kv([["아이디", c.html`<code>${item.raw.username}</code>`], ["이름", item.raw.display_name],
    ["요청 시각", c.when(item.raw.requested_at)]])}${decide(c, ["signup-reject", "거부", `data-id="${item.raw.id}"`], ["signup-approve", "승인", `data-id="${item.raw.id}"`])}`) }),
  device: async (c, item) => ({ title: item.summary, body: withBasis(c, item, c.html`${c.kv([["사용자", item.who], ["호스트 이름", item.raw.hostname], ["엔드포인트", c.entityRef(item.raw.endpoint_id)],
    ["관리 상태", c.MANAGED_STATE[item.raw.managed_state]], ["마지막 보고", c.ago(item.raw.last_seen_at)]])}
    ${decide(c, ["device-activate", "활성화", `data-id="${item.raw.endpoint_id}" data-hash="${item.raw.policy_hash}"`])}`) }),
  execution: async (c, item) => ({ title: item.summary, body: withBasis(c, item, c.html`${c.kv([["사용자", item.who], ["도구", c.html`<code>${item.summary}</code>`], ["행위", item.sub],
    ["전송 시각", c.when(item.raw.attempted_at, { seconds: true })]])}
    ${item.raw.decision_id ? c.html`<a class="btn sm" href="#/activity?d=${item.raw.decision_id}">호출 기록 보기</a>` : ""}
    ${decide(c, ["intent-resolve", "실행 안 됨", `data-id="${item.raw.request_id}" data-outcome="not_executed"`],
      ["intent-resolve", "실행됨", `data-id="${item.raw.request_id}" data-outcome="executed"`])}`) }),
  endpoint: async (c, item) => {
    const r = item.raw;
    const draft = new URLSearchParams({ t: "new", name: r.server_label, purpose: r.purpose, source: r.source_url || "", asked: r.id });
    return { title: item.summary, body: withBasis(c, item, c.html`${c.kv([["엔드포인트", r.hostname], ["사용자", r.owner_name], ["MCP", r.server_label],
      ["출처", r.source_url ? c.html`<code>${c.short(r.source_url, 80)}</code>` : ""], ["사용 목적", r.purpose], ["요청 시각", c.when(r.created_at)]])}
      <div class="row-actions inbox-decide"><button class="btn" type="button" data-act="endpoint-request-close" data-id="${r.id}" data-name="${r.server_label}" data-endpoint="${r.hostname}">검토 종료</button>
      <a class="btn" href="#/intake?${draft}">검토 정보 보완</a></div>`) };
  },
};

export function inboxActions(c) {
  return {
    async "inbox-open"(el) {
      const item = loaded.find((x) => x.key === el.dataset.key);
      if (!item || !bodies[item.type]) return;
      const { title, body } = await bodies[item.type](c, item);
      c.openDrawer(title, body);
    },
  };
}
