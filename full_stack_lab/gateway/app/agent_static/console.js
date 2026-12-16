import { lang, t, clockText, dateTimeText } from "./i18n.mjs";
import { mergeRows, harnessLabel, DECISIONS, EVIDENCE,
  statusView, dedupeItems, connectorControl, pipelineOf, resourceValues, observationRows, listenerCoverage,
  msText, pctText, LATENCY_STAGE, timingRows, privacyText,
  originLabel, denialClass, provenanceView, countView, pager, denialCount,
  splitConnections, reliesTone, connectionPast, feedStale as analysisStale } from "./console-state.mjs";
import { scanSummary, intakeLights, shadowGroups, shadowPcs, seriesRows, impactRows, serverOrder, daysLeft, blockRate, caseDone, caseDue, reportState, seenAt, currentHealth, monitorBadges, watchStale, endpointCards, endpointRows, filterEndpoints, userCards, topBlocked, peopleStats, userRows } from "./screens.mjs";
import * as charts from "./charts.mjs";
import * as motion from "./motion.mjs";
import { inboxRoute, inboxCard, inboxActions, loadInbox, alertCallsHref, waitText } from "./inbox.mjs";
import { myRoute } from "./my.mjs";
import { mountPolicyEditor } from "./policy-editor.mjs";
import { purposePhrase, koStamp, koInput, koClock, koPeriod, parseKoStamp, baseline, remaining, executionView, nextStep, hostRows, mixParts, alertShort } from "./dash.mjs";

const TOKEN_KEY = "mcp-console-token";
const THEME_KEY = "mcp-console-theme";
const NAV_KEY = "mcp-console-nav-v4";
const ADMIN_IDLE_MS = 30 * 60 * 1000;
const ADMIN_MAX_MS = 8 * 60 * 60 * 1000;
const SESSION_WARNING_MS = 2 * 60 * 1000;
const token = localStorage.getItem(TOKEN_KEY);
if (!token) location.replace("/login");

function tokenTimes(value) {
  try {
    const encoded = value.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const payload = JSON.parse(atob(encoded.padEnd(Math.ceil(encoded.length / 4) * 4, "=")));
    return { issuedAt: Number(payload.iat) * 1000, expiresAt: Number(payload.exp) * 1000,
      identityBinding: payload.identity_binding || "" };
  } catch { return { issuedAt: 0, expiresAt: 0 }; }
}

const $ = (selector, root = document) => root.querySelector(selector);

class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
const raw = (s) => new Raw(String(s));
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ESC[c]);
const part = (v) => (v instanceof Raw ? v.s : Array.isArray(v) ? v.map(part).join("")
  : v === null || v === undefined || v === false ? "" : esc(v));
function html(strings, ...values) {
  let out = strings[0];
  values.forEach((value, i) => { out += part(value) + strings[i + 1]; });
  return new Raw(out);
}
const short = (text, n = 120) => { const s = String(text ?? ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };

const breakName = (name) => raw(esc(name ?? "").replace(/([_.-])/g, "$1<wbr>"));
const entityRef = (value, n = 24) => html`<span class="entity-ref mono" title="${value || ""}">${short(value || "—", n)}</span>`;
const listToolbar = (id, placeholder, value = "") => html`<label class="list-search"><input type="search" data-list-search="${id}" placeholder="${placeholder}" aria-label="${placeholder}" maxlength="120" value="${value}" /><span class="result-count" data-list-count="${id}" role="status"></span></label>`;

function detailText(detail) {
  if (!detail) return "";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((d) => d.msg || JSON.stringify(d)).join(" · ");
  return JSON.stringify(detail);
}

async function api(path, { method = "GET", body, signal } = {}) {
  const response = await fetch(path, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  const accountStatus = response.headers.get("x-account-status");
  if (response.status === 401 || accountStatus) {
    localStorage.removeItem(TOKEN_KEY);
    location.replace(`/login?${accountStatus ? "account=" + encodeURIComponent(accountStatus) : "session=authentication"}`);
    throw new Error("로그인 만료");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(typeof data.detail === "string" ? data.detail : "요청 실패");
    error.status = response.status;
    error.detail = data.detail;
    throw error;
  }
  return data;
}
const gw = (path, options) => api(`/gw/${path}`, options);

const DECISION = {
  Allow: ["allow", "허용"], Alert: ["alert", "경보"], Restrict: ["restrict", "제한 실행"],
  Approval: ["approval", "승인 대기"], Block: ["block", "차단"],
};
const ARTIFACT_KIND = { sbom: "SBOM", trivy: "Trivy", semgrep: "Semgrep", gitleaks: "Gitleaks", "exit-terms": "종료 조건" };
const NONE = html`<span class="muted">—</span>`;
const SERVER_STATUS = { READY: "정상", DRIFT: "계약 변경", PENDING: "확인 대기", DISABLED: "사용 중지", ERROR: "연결 오류" };
const serverNeedsAttention = (s) => ["ERROR", "DRIFT", "PENDING"].includes(s.status);
const LIFECYCLE = { OPERATING: "운영", TERMINATING: "차단 · 종료 중", RETIRED: "폐기" };
const GRADE = { T1: "완전 종료", T2: "부분 종료", T3: "종료 확인 불가" };
const CASE_STATUS = { OPEN: "진행", REVOKING: "회수 중", ASSESSED: "판정됨", CLOSED: "종결", REOPENED: "재개됨" };
const TARGET_KIND = {
  "gateway-route": "게이트웨이 경로", "gateway-access": "사용자 접근", "client-token": "클라이언트 토큰",
  "refresh-token": "갱신 토큰", "dynamic-registration": "동적 클라이언트 등록", session: "MCP 세션",
  "server-held-credential": "서버 보유 자격", "endpoint-config": "엔드포인트 MCP 설정", "api-key": "API 키",
  webhook: "웹훅", "cached-artifact": "캐시 산출물",
};
const HOLDER = { org: "조직", provider: "제공자", endpoint: "엔드포인트" };
const DISCOVERED = {
  "gateway-ledger": "게이트웨이 기록", "endpoint-agent": "엔드포인트 보고", "provider-disclosure": "제공자 고지",
  "operator-manual": "수동 등록", "liveness-probe": "도달 확인",
};
const VERIFICATION = {
  "gateway-probe": "게이트웨이 차단 확인", "endpoint-report": "엔드포인트 보고", "gitea-token": "조직 직접 확인",
  "provider-attestation": "제공자 증명", stateless: "만료 시각", "credential-store": "조직 보관소 확인",
};
const PROVIDER_SIDE = { rejected: "거부 확인", accepted: "수락함", unverified: "미확인" };
const TARGET_STATUS = { OUTSTANDING: ["alert", "미회수"], REVOKED: ["allow", "회수됨"], EXPIRED: ["allow", "만료"], UNVERIFIABLE: ["block", "확인 불가"] };
const COLLECTOR = {
  "config-file": "설정 파일", "proc-socket": "로컬 소켓", "windows-netstat": "로컬 소켓", lsof: "로컬 소켓",
  "network-probe": "네트워크 탐색", "process-table": "프로세스 표", "journal-apparmor": "운영체제 로그 · 실행",
  "journal-nft": "운영체제 로그 · 네트워크", "windows-event-log": "Windows 이벤트 로그", gateway: "게이트웨이",
};
const TRANSFORM = {
  command_sha256: "명령 해시화", url_sha256: "주소 해시화", drop_env_headers: "환경변수·헤더 제외", truncate: "길이 제한",
  path_to_basename: "파일명만 유지", journal_field_allowlist: "허용 필드만 추출", drop_raw_message: "원문 제외",
  event_xml_allowlist: "허용 필드만 추출",
};
const transformLabel = (step) => (step.startsWith("server:") ? "서버 · " : "") + (TRANSFORM[step.replace(/^server:/, "")] || step);
const RECORD_KIND = { config: "MCP 설정", listener: "수신기", "os-event": "엔드포인트 감시", decision: "게이트웨이 판정", "dispatch-intent": "전송 의도", "server-egress": "서버 외부 통신" };
const ENDPOINT_CLASS = { registered: ["allow", "등록 서버"], shadow: ["block", "미등록 MCP"], "retired-residue": ["alert", "폐기 잔존"] };
const CONTROL_STATE = {
  gateway_enforced: ["allow", "게이트웨이 통제"], endpoint_enforced: ["allow", "엔드포인트 통제"],
  vendor_enforced: ["brand", "벤더 통제"], observed_only: ["alert", "관찰만"],
  unknown_not_enrolled: ["outline", "엔드포인트 미등록"], bypass_possible: ["block", "조직 통제 의존"],
};
const INTEGRATION_CLASS = {
  gateway_mcp: "게이트웨이 MCP", gateway_backend_connector: "게이트웨이 연동 SaaS", vendor_native_connector: "벤더 커넥터",
  local_plugin_or_stdio: "로컬 MCP", shadow_or_unknown: "미등록 MCP",
};
const APPROVAL_STATE = {
  approved: "승인", pending: "미승인", unapproved: "미승인", expired: "기한 만료", denied: "거부", default: "기본 승인",
  drift: "계약 변경", disabled: "사용 중지", error: "연결 오류", blocked_supply_chain: "공급망 차단",
  ready: "승인", terminating: "종료 중", terminated: "종료", retired: "폐기", suspended: "중지",
};
const PLATFORM = { linux: "Linux", windows: "Windows", wsl: "WSL", macos: "macOS", other: "기타", unknown: "기타" };
const RESPONSE = {
  returned: ["allow", "응답 반환"], masked: ["restrict", "마스킹 반환"], withheld: ["block", "응답 보류"],
  unknown: ["alert", "결과 미확인"], not_executed: ["outline", "실행 안 함"],
};
const controlChip = (s) => chip(...(CONTROL_STATE[s] || ["", s]));
const TONE_DECISION = { allow: "Allow", restrict: "Restrict", alert: "Alert", approval: "Approval", block: "Block", outline: "" };
const responseChip = (s) => chip(...(RESPONSE[s] || ["", s]));
const stateLabel = (s) => (CONTROL_STATE[s] || [, s])[1];
const approvalLabel = (s) => (s ? APPROVAL_STATE[String(s).toLowerCase()] || s : "—");

function statusPair(item) {
  if (item.class === "vendor_native_connector" && item.state === "observed_only" && ["default", "approved"].includes(item.approval?.state)) {
    return html`<span class="pair">${chip("outline", item.approval.state === "default" ? "기본 승인" : "승인")}<span class="ev">벤더 경유</span></span>`;
  }
  const v = statusView(item);
  return html`<span class="pair">${chip(v.tone, stateLabel(v.state))}<span class="ev ${v.stale ? "stale" : ""}">${v.evLabel}</span></span>`;
}
function flow3(r) {
  const label = r.executed ? "실행됨" : r.attempted ? "실행 미확인" : "실행 안 함";
  const notSent = r.event_kind === "mcp-connection" ? chip("block", "연결 거부")
    : r.decision === "Block" ? chip("block", "차단")
      : r.decision === "Approval" ? chip("approval", "승인 대기")
        : chip("outline", "전송 안 함");
  return html`<span class="flow3">${label}</span>${r.executed || r.attempted ? responseChip(r.response) : notSent}`;
}
const UPSTREAM = { executed: ["allow", "실행됨"], unknown: ["alert", "실행 미확인"], not_sent: ["outline", "실행 안 함"] };
function pipeline(r, device) {
  const [, gate, endpoint, upstream, response] = pipelineOf(r);
  const stage = (n, title, body, cls = "") => html`<li class="${cls}"><span class="step-no" aria-hidden="true">${n}</span><b>${title}</b><div class="stage-body">${body}</div></li>`;
  return html`<ol class="pipe" aria-label="호출 경로">
    ${stage(1, "요청", html`<span>${r.harness ? harnessLabel(r.harness) : r.agent || "—"}</span>
      <span class="v">엔드포인트 <code>${r.workstation || "—"}</code></span>`)}
    ${stage(2, "게이트웨이", html`${decisionChip(r.decision)}
      ${gate.state === "refused-connection" ? html`<span class="v">연결 거부</span>` : ""}`, r.decision === "Block" ? "stop" : "")}
    ${stage(3, "엔드포인트", endpoint.state === "bound" ? html`${chip("brand", "인증된 엔드포인트")}${device ? statusPair(device) : ""}`
      : chip("outline", "인증 없음"), endpoint.state === "bound" ? "" : "off")}
    ${stage(4, "도구 실행", chip(...UPSTREAM[upstream.state]), upstream.state === "not_sent" ? "off" : "")}
    ${stage(5, "응답", responseChip(response.state), response.state === "withheld" ? "stop" : "")}
    </ol>`;
}

let planesCache = { at: 0, data: null };
async function planes() {
  if (!viewer.admin) return null;
  if (!planesCache.data || Date.now() - planesCache.at > 15000) planesCache = { at: Date.now(), data: await api("/api/integrations") };
  return planesCache.data;
}
const ACTION = { r: "읽기", w: "쓰기", x: "삭제·전송·실행" };
const DATA_CLASS = { public: "공개", nonimportant: "내부", important: "중요" };
const ROLE = { admin: "관리자", employee: "직원", partner: "협력사" };
const PLATFORM_KIT = { linux: "Linux", macos: "macOS", windows: "Windows" };
const KIT_FILE = { linux: "mcp-managed-setup-linux", macos: "mcp-connect-macos.command", windows: "mcp-managed-setup-windows.exe" };
function preferredKitPlatform() {
  return "windows";
}
function kitSteps(os) {
  const run = os === "linux" ? html`<li>터미널에서 실행<code>f="$(ls -t ~/Downloads/${KIT_FILE.linux}* | head -1)" && chmod +x "$f" && "$f"</code><span class="sub">관리자 암호 1회</span></li>`
    : os === "macos" ? html`<li>터미널에서 실행<code>/bin/bash "$HOME/Downloads/${KIT_FILE.macos}"</code><span class="sub">관리자 암호 1회 · 연결 파일 유효 시간 5분</span></li>`
    : html`<li>받은 .exe 파일 실행<span class="sub">관리자 권한 확인 1회</span></li>`;
  const ready = "신규 PC는 관리자 활성화 뒤 사용";
  return html`<ol class="kit-steps"><li>설치 파일 받기</li>${run}<li>${ready}</li></ol>
    ${os === "linux" ? kv([["제거", html`<code>sudo ~/mcp-managed-kit/install.sh --remove</code>`]]) : ""}`;
}
function kitView(kit, os) {
  const platforms = [...(kit.platforms || [])].sort((a, b) => Number(b === preferredKitPlatform()) - Number(a === preferredKitPlatform()));
  return html`<div class="row-actions">${chip(kit.servers ? "allow" : "outline", kit.servers ? `MCP 서버 ${kit.servers.split(",").length}개` : "사용 가능한 서버 없음")}</div>
    <div class="row-actions" role="group">${platforms.map((name) => html`<button class="btn sm ${name === os ? "primary" : ""}" type="button" aria-pressed="${String(name === os)}" data-act="pc-kit-os" data-os="${name}">${PLATFORM_KIT[name] || "—"}</button>`)}</div>
    ${platforms.includes(os) ? html`${kitSteps(os)}
      <div class="row-actions kit-download-actions"><button class="btn primary" type="button" data-act="pc-kit-download" data-os="${os}">설치 파일 받기</button></div>` : ""}`;
}
const EXIT_TERMS = {
  provider_credential_disclosure: "보유 자격 고지",
  revocation_evidence: "폐기 기록 제출",
  audit_access_retained: "종료 후 감사 접근",
};
const CRITERIA = { C1: "모집단", C2: "수행 권한", C3: "연속성", C4: "증거 접근" };
const APPROVAL_STATUS = {
  REVOKED: ["block", "승인 번복"],
  APPROVED: ["allow", "승인"], EXECUTED: ["allow", "실행됨"], REJECTED: ["block", "거부"], EXPIRED: ["outline", "만료"],
  NOT_EXECUTED: ["alert", "실행 안 됨"], UNCONFIRMED: ["alert", "실행 미확인"],
};
const REVIEW_KIND = {
  "endpoint-registration-allowed": "신규 PC 등록 제한 해제",
  "policy-editor-save": "정책 초안 저장", "policy-editor-apply": "편집 정책 적용",
  "policy-editor-rollback": "이전 정책으로 복구", "policy-editor-restore": "배포 정책으로 복구",
  "user-consent": "사용자 동의", "self-confirm": "본인 확인", "self-confirm-use": "본인 확인 사용", "self-confirm-mismatch": "본인 확인 불일치", "intake-approve": "운영자 승인", "intake-source-approve": "소스 승인", "contract-review": "계약 검토", "risk-accept": "위험 수용",
  "risk-lapse": "위험 수용 만료", "intake-reject": "거부", "intake-hold": "보류", "provenance-mismatch": "보류",
  "intake-tool-blocks": "등록 전 차단 도구 변경",
  "server-register": "게이트웨이 등록", "tool-scope-review": "범위 심사", "tool-block": "도구 차단", "tool-unblock": "도구 차단 해제", "tool-confirm-on": "본인 확인 켜기", "tool-confirm-off": "본인 확인 끄기", "tool-window-volume": "시간창 한도 변경", "residency-review": "처리 위치 검토", "intake-cosign": "1차 승인", "risk-input": "영향평가 입력", "intake-preapproval": "사전 승인", "provisional-settings": "선허용 설정",
  "tool-sunset": "자동 비활성", "tool-sunset-extension": "이용 기간 연장", "tool-sunset-review": "도구 재심사",
  "tool-sunset-check": "이용 상태 확인", "policy-exception": "시한부 예외", "server-extend": "사용 기한 연장", "tool-approval-extension": "승인 기간 연장",
  "auto-suspend-count-failed": "자동 중지 집계 실패",
  "alert-ack": "경보 확인", "baseline-adopted": "승인 기준 채택", "baseline-reapprove": "변경 승인", "intake-source-publish": "소스 재배포",
  "intake-one-click": "도입 승인",
  "mcp-source-download": "소스 다운로드",
  "local-source-download": "승인 소스 수신",
  "runtime-start": "실행 요청", "runtime-stop": "실행 중지 요청", "runtime-built": "이미지 빌드", "runtime-active": "실행 시작",
  "runtime-rollback": "실행 판본 되돌리기", "runtime-rollback-queued": "실행 판본 전환", "runtime-rollback-refused": "실행 판본 전환 거부", "runtime-rollback-request-refused": "실행 판본 되돌리기 요청 거부",
  "runtime-failed": "실행 실패", "runtime-stopped": "실행 중지", "runtime-egress": "외부 통신", "runtime-image-scan": "이미지 검사",
  "solo-mode": "단독 운영 모드", "ledger-retention": "보존 기간 변경", "audit-annotate": "감사 주석",
  "server-deregister": "게이트웨이 등록 해제", "contract-reapprove": "계약 재승인", "addon-result": "외부 게이트웨이 실행 결과",
  "litellm-sync": "외부 게이트웨이 동기화",
  "automatic-suspension": "자동 중지", "automatic-suspension-resume": "자동 중지 해제",
  "user-server-suspend": "이용 중지", "user-server-resume": "이용 재개", "account-restore": "계정 복구", "account-status": "계정 상태 변경",
  "server-audience": "사용 대상 변경", "upstream-credential-connect": "계정 연결", "upstream-credential-disconnect": "계정 연결 해제",
  "call-request": "중대 영향 요청", "call-explanation-view": "중대 영향 설명 열람", "call-approve": "중대 영향 승인",
  "call-reject": "중대 영향 거부", "call-revoke": "중대 영향 번복",
  "incident-created": "사고 기록 생성", "incident-supplement": "사고 범위 보완", "incident-report": "사고 보고 제출",
  "disposal-reconciled": "폐기 상태 복원", "disposal-integrity-failure": "폐기 목록 확인 실패",
};

const REVIEW_OUTCOME = { approved: ["allow", "승인"], rejected: ["block", "거부"], refused: ["block", "본인 승인 차단"], held: ["alert", "보류"], recorded: ["outline", "기록됨"], forced: ["alert", "단독 승인"], failed: ["block", "확인 실패"], verified: ["outline", "동기화 완료"] };
const SCAN_STATE = { DONE: ["allow", "완료"], FAILED: ["block", "실패"] };
const UNSUPPORTED_POLICY = new Set(["PAC-05-DELEGATION-UNSUPPORTED"]);
// An approved request whose server was terminated or retired says so instead of a green 「승인」 (QA-DEMO-008).
const intakeStatusChip = (r) => r.provisional?.open ? ["alert", "선허용"]
  : r.status === "APPROVED" && r.evidence?.deregistered ? ["block", r.evidence?.provisional ? "회수" : "등록 해제"]
  : r.status === "APPROVED" && r.registered_lifecycle === "RETIRED" ? ["block", "폐기"]
  : r.status === "APPROVED" && r.registered_lifecycle === "TERMINATING" ? ["alert", "종료 중"]
  // A source approval registers a server only when the scan found how to run it; otherwise it opens the download alone.
  : r.status === "APPROVED" && r.intake_kind === "repository" && !r.registered_server_id
    ? (r.evidence?.managed_source_error ? ["alert", "PC 연결 실패"] : r.evidence?.managed_source_pending ? ["approval", "등록 중"] : ["outline", "내려받기 전용"])
  : INTAKE_STATUS[r.status] || ["", r.status];
// The same test the server applies before it plans a PC run from a source approval (intake_proposal.managed_source_spec).
const sourceRunnable = (r) => { const g = r.evidence?.endpoint_source || {}; return Boolean(g.commit === r.commit_sha && g.entrypoint && (g.runtime !== "python" || g.locks)); };
const INTAKE_STATUS = {
  HOLD: ["outline", "검토 대기"], REMOTE_REVIEWED: ["approval", "계약 검토 완료"], VALIDATION_QUEUED: ["approval", "검증 대기"], VALIDATING: ["approval", "검증 중"],
  VALIDATED: ["restrict", "검증 완료"], APPROVED: ["allow", "승인"], REJECTED: ["block", "거부"], FAILED: ["alert", "검증 실패"],
};

const chip = (tone, label) => html`<span class="chip ${tone}">${label}</span>`;
const sameSite = (u) => { try { const x = new URL(u, location.href); return x.hostname === location.hostname ? x.pathname + x.search + x.hash : u; } catch { return u; } };
const decisionChip = (d, { inColumn = false } = {}) => {
  const [tone, label] = DECISION[d] || ["", d];
  return html`<span class="chip verdict ${tone}">${inColumn ? "" : html`<span>판정</span> `}${label}</span>`;
};
const gradeChip = (g, prefix = "") => (g ? chip(g, `${prefix}${GRADE[g]}`) : chip("outline", "미판정"));
const REL_STATUS = { ACTIVE: ["outline", "이용 중"], TERMINATED: ["block", "종료"], TERMINATING: ["alert", "종료 중"], SUSPENDED: ["alert", "중지"] };
const bool = (v, label) => (v ? chip("allow", label) : chip("block", label));
const pad = (n) => String(n).padStart(2, "0");
const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const dayLabel = (d) => (lang() === "en" ? `${MONTH[d.getMonth()]} ${d.getDate()}` : `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`);
function when(value, { seconds = false, year = false } = {}) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}${seconds ? `:${pad(d.getSeconds())}` : ""}`;
  if (lang() !== "en") {
    const day = `${pad(d.getMonth() + 1)}.${pad(d.getDate())}`;
    if (year) return `${d.getFullYear()}.${day} ${hm}`;
    return d.toDateString() === new Date().toDateString() ? hm : `${day} ${hm}`;
  }
  return d.toDateString() === new Date().toDateString() && !year ? hm : `${year ? `${d.getFullYear()} ` : ""}${dayLabel(d)} ${hm}`;
}
function dateTimeInput(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
function ago(value) {
  if (!value) return "—";
  const s = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  if (s < 60) return "방금";
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}
const json = (v) => html`<pre class="json">${JSON.stringify(v, null, 2)}</pre>`;
const kv = (pairs) => html`<dl class="kv">${pairs.filter(([, v]) => v !== undefined && v !== null && v !== "")
  .map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>`;
const empty = (text, { filtered = false, failed = false, href = "", action = "" } = {}) => html`<p class="empty" role="${failed ? "alert" : "status"}">${failed ? "조회 실패" : filtered ? "조건에 맞는 결과 없음" : text}${!failed && !filtered && href ? html` <a class="btn sm" href="${href}">${action}</a>` : ""}</p>`;
const OUTCOME_TONE = [["차단", "Block"], ["승인", "Approval"], ["경보", "Alert"], ["제한", "Restrict"], ["허용", "Allow"]];
const outcomeDecision = (text) => (OUTCOME_TONE.find(([word]) => String(text || "").includes(word)) || [])[1];

const ICON = {
  consent: '<path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>',
  pause: '<rect width="4" height="16" x="6" y="4" rx="1" fill="currentColor" stroke="none"/><rect width="4" height="16" x="14" y="4" rx="1" fill="currentColor" stroke="none"/>',
  play: '<path d="m7 4 13 8-13 8Z" fill="currentColor" stroke="none"/>',
  refresh: '<path d="M20 11a8.1 8.1 0 0 0-15.5-2M4 4v5h5"/><path d="M4 13a8.1 8.1 0 0 0 15.5 2M20 20v-5h-5"/>',
  overview: '<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>',
  activity: '<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>',
  audit: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="m9 15 2 2 4-4"/>',
  approvals: '<rect width="8" height="4" x="8" y="2" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="m9 14 2 2 4-4"/>',
  servers: '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
  coverage: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  people: '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
  intake: '<path d="M16 16h6M19 13v6"/><path d="M21 10V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l2-1.14"/><path d="M3.3 7 12 12l8.7-5M12 22V12"/>',
  termination: '<path d="m19 5 3-3M2 22l3-3"/><path d="M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z"/><path d="M7.5 13.5 10 11M10.5 16.5 13 14"/><path d="m12 6 6 6 2.3-2.3a2.4 2.4 0 0 0 0-3.4l-2.6-2.6a2.4 2.4 0 0 0-3.4 0Z"/>',
  git: '<line x1="6" x2="6" y1="3" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/>',
  plug: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>',
  policy: '<path d="m16 16 3-8 3 8c-.9.7-1.9 1-3 1s-2.1-.3-3-1Z"/><path d="m2 16 3-8 3 8c-.9.7-1.9 1-3 1s-2.1-.3-3-1Z"/><path d="M7 21h10M12 3v18M3 7h2c2 0 5-1 7-2 2 1 5 2 7 2h2"/>',
};
ICON.settings = '<line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/>';
ICON.endpoints = '<path d="M18 5a2 2 0 0 1 2 2v8.5a2 2 0 0 0 .2.9l1.1 2.1a1 1 0 0 1-.9 1.5H3.6a1 1 0 0 1-.9-1.5l1.1-2.1a2 2 0 0 0 .2-.9V7a2 2 0 0 1 2-2z"/><path d="M20 16H4"/>';
ICON.security = ICON.coverage;
ICON.orgs = '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>';
ICON.inbox = ICON.approvals;
ICON.connections = ICON.coverage;
ICON.my = ICON.consent;
const icon = (name) => raw(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON[name] || ""}</svg>`);

let toastTimer;
function toast(message, bad = false, label = null) {
  const el = $("#toast");
  el.innerHTML = String(kv([["상태", label || (bad ? "요청 실패" : "완료")], [bad && !label ? "사유" : "결과", message]]));
  el.setAttribute("role", bad ? "alert" : "status");
  el.className = bad ? "toast bad" : "toast";
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, bad ? 8000 : 4000);
}

let drawerReturn = null;
let detailSeq = 0;
function setDrawer(open) {
  const drawer = $("#drawer");
  if (!open && drawer.open) drawer.close();
  drawer.classList.toggle("open", open);
  drawer.setAttribute("aria-hidden", String(!open));
  drawer.inert = !open;
  if (open && !drawer.open) drawer.showModal();
  if (!open) releasePage();
}
function releasePage() {
  for (const el of document.querySelectorAll(".app-bar, .shell, .side, #view")) {
    el.inert = false;
    el.removeAttribute("inert");
    el.removeAttribute("aria-hidden");
  }
}
function openDrawer(title, body, tabs = null) {
  detailSeq += 1;
  if (!$("#drawer").classList.contains("open")) drawerReturn = document.activeElement;
  $("#drawer-title").textContent = title;
  $("#drawer-body").innerHTML = String(tabs ? html`${body}${tabBar(tabs, tabs.some((t) => t.key === current.query?.get("dt")) ? current.query.get("dt") : tabs[0].key, "d")}${tabs.map((t) => tabPanel(t.key, tabs.some((t) => t.key === current.query?.get("dt")) ? current.query.get("dt") : tabs[0].key, t.body, "d"))}` : body);
  applyWidths($("#drawer-body"));
  setDrawer(true);
  $("#drawer-body").scrollTop = 0;
}
function routeHash(q = current.query) {
  return `#/${current.page}${current.arg ? `/${encodeURIComponent(current.arg)}` : ""}${q.size ? `?${q}` : ""}`;
}
function rememberDetail(id, kind = "decision") {
  const q = new URLSearchParams(current.query);
  const opened = q.has("d") || q.has("record_id") || q.has("detail_id");
  const previous = routeHash(q);
  q.delete("d"); q.delete("record_kind"); q.delete("record_id"); q.delete("detail_kind"); q.delete("detail_id");
  if (id) {
    if (kind === "decision") q.set("d", id);
    else if (["config", "listener", "os-event"].includes(kind)) { q.set("record_kind", kind); q.set("record_id", id); }
    else { q.set("detail_kind", kind); q.set("detail_id", id); }
  } else q.delete("dt");
  if (id && ((kind === "decision" && current.query.get("d") !== String(id)) ||
      (!["decision", "config", "listener", "os-event"].includes(kind) && current.query.get("detail_id") !== String(id)) ||
      (["config", "listener", "os-event"].includes(kind) && current.query.get("record_id") !== String(id)))) q.delete("dt");
  if (q.toString() === current.query.toString()) return;
  if (id && !opened) history.pushState({ ...history.state, detailEntry: previous }, "", routeHash(q));
  else history.replaceState(history.state, "", routeHash(q));
  current.query = q;
}

function closeDrawer() {
  if (history.state?.detailEntry && (current.query?.has("d") || current.query?.has("record_id") || current.query?.has("detail_id") || current.arg)) history.back();
  else if (/^#\/servers\/./.test(location.hash)) history.replaceState(null, "", "#/servers");
  else if (current.query?.has?.("d") || current.query?.has?.("record_id") || current.query?.has?.("detail_id")) rememberDetail(null);
  const wasOpen = $("#drawer").classList.contains("open");
  setDrawer(false);
  if (wasOpen && drawerReturn?.isConnected) drawerReturn.focus();
  drawerReturn = null;
}
function ask({ title, body = "", fields = "", confirm = "확인", danger = false, disabled = false, reject = false }) {
  const dialog = $("#dialog");
  const form = $("#dialog-form");
  form.innerHTML = String(html`<h3 id="dialog-title">${title}</h3>${body ? html`<p>${body}</p>` : ""}${fields}
    <div class="row"><button class="btn ${danger ? "danger solid" : "primary"}" value="ok" ${disabled ? raw("disabled") : ""}>${confirm}</button>
    ${reject ? html`<button class="btn danger" value="reject" formnovalidate>거부</button>` : ""}
    <button class="btn" value="cancel" formnovalidate>취소</button></div>`);
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => {
      if (!["ok", "reject", "load"].includes(dialog.returnValue)) { resolve(null); return; }
      const data = new FormData(form); data.set("dialog_action", dialog.returnValue); resolve(data);
    }, { once: true });
  });
}

function tabBar(tabs, active, scope = "p") {
  return html`<div class="tabs" role="tablist">${tabs.map((t) => html`<button class="tab${t.divider ? " divider" : ""}" role="tab" type="button"
    id="${scope}-tab-${t.key}" aria-controls="${scope}-panel-${t.key}" aria-selected="${String(t.key === active)}"
    tabindex="${t.key === active ? 0 : -1}" data-act="tab" data-tab="${t.key}">${t.dividerLabel ? html`<span class="tab-group">${t.dividerLabel}</span>` : ""}${t.label}${t.n !== undefined && t.n !== null
      ? html`<span class="n ${t.hot ? "hot" : ""}">${t.n}</span>` : ""}</button>`)}</div>`;
}
function tabPanel(key, active, body, scope = "p") {
  return html`<section class="tabpanel" role="tabpanel" id="${scope}-panel-${key}" aria-labelledby="${scope}-tab-${key}"
    data-panel="${key}" ${key === active ? "" : raw("hidden")}>${body}</section>`;
}
function page({ head, kpis = "", tabs, active }) {
  const current = tabs.some((t) => t.key === active) ? active : tabs[0].key;
  return tabs.length < 2 ? html`${head}${kpis}${tabs[0].body}`
    : html`${head}${kpis}${tabBar(tabs, current)}${tabs.map((t) => tabPanel(t.key, current, t.body))}`;
}
const head = (title, { status = "", actions = "", back = "" } = {}) => html`<div class="page-head">
  ${back}<div class="heading"><h1>${title}</h1>${status ? html`<div class="status">${status}</div>` : ""}</div>
  ${actions ? html`<div class="actions">${actions}</div>` : ""}</div>`;
const kpiStrip = (items, variant = "compact") => html`<div class="kpis kpis-${items.length} ${variant}">${items.map(([label, value, tone = "", href = ""]) => [label, value,
  value == null || value === "—" || value === 0 || value === "0" ? "" : tone, href]).map(([label, value, tone, href]) => href
  ? html`<a class="kpi ${tone}" href="${href}"><div class="label">${label}</div><div class="value">${value ?? "—"}</div></a>`
  : html`<div class="kpi ${tone}"><div class="label">${label}</div><div class="value">${value ?? "—"}</div></div>`)}</div>`;
const rowMenu = (items, label = "관리") => html`<details class="row-menu"><summary class="btn sm">${label}</summary><div class="menu" role="menu">${items}</div></details>`;
const panel = (title, body, { sub = "", status = "", tools = "", flush = false, end = "" } = {}) => html`<section class="panel">
  <header><h2>${title}</h2>${status}${sub ? html`<span class="sub">${sub}</span>` : ""}${end ? html`<div class="tools-end">${end}</div>` : ""}</header>
  ${tools ? html`<div class="tools">${tools}</div>` : ""}
  <div class="body ${flush ? "flush" : ""}">${body}</div></section>`;
const chartBox = (id, label, size = "") => html`<div class="chart ${size}" id="${id}" role="img" aria-label="${label}"></div>`;
const filterChips = (items, active = "") => html`<nav class="filter-chips">${items.filter(Boolean).map(([key, label, count, href]) => html`<a class="fchip${key === active ? " on" : ""}" href="${href}"${key === active ? raw(' aria-current="true"') : ""}><span>${label}</span>${count == null ? "" : html`<b>${count}</b>`}</a>`)}</nav>`;
const settingLine = (label, value, section) => html`<p class="setting-line"><span>${label}</span><b>${value}</b><a href="#/settings?s=${section}">설정에서 변경</a></p>`;
const stateBar = (label, parts) => {
  const shown = parts.filter((p) => p.value > 0);
  return html`<div class="state-bar"><div class="state-bar-head"><span>${label}</span></div>
    ${shown.length ? html`<div class="state-bar-track" role="img" aria-label="${label}">${shown.map((p) => html`<a class="seg-part ${p.tone || ""}" data-w="${p.value}" href="${p.href || "#"}" aria-label="${p.label} ${p.value}"></a>`)}</div>` : ""}
    <div class="state-bar-legend">${parts.map((p) => html`<a href="${p.href || "#"}"><i class="${p.tone || ""}"></i>${p.label}<b>${p.value || 0}</b></a>`)}</div></div>`;
};
const applyWidths = (root) => { for (const el of root.querySelectorAll("[data-w]")) el.style.flexGrow = el.dataset.w; };
const detailHead = ({ title, status = "", primary = "", more = "" }) => html`<div class="detail-head"><div class="detail-title">${title ? html`<h3>${title}</h3>` : ""}${status}</div>${primary || more ? html`<div class="detail-actions">${primary}${more ? rowMenu(more, "더보기") : ""}</div>` : ""}</div>`;
const tabGroups = (groups, labels = []) => groups.flatMap((g, i) => g.map((t, j) => (i > 0 && j === 0 ? { ...t, divider: true, dividerLabel: labels[i] } : t)));

const PAGES = [
  { id: "overview", label: "홈", group: "홈", badge: "inbox" },
  { id: "activity", label: "호출·감사", group: "기록" },
  { id: "intake", label: "도입 심사", group: "MCP", badge: "intake" },
  { id: "servers", label: "MCP 서버", group: "MCP", badge: "termination" },
  { id: "people", label: "사용자", group: "사람·엔드포인트" },
  { id: "orgs", label: "조직", group: "사람·엔드포인트" },
  { id: "endpoints", label: "엔드포인트", group: "사람·엔드포인트" },
  { id: "policy", label: "정책", group: "통제" },
  { id: "connections", label: "연결 통제", group: "통제", badge: "coverage" },
  { id: "settings", label: "설정", group: "관리" },
];
const STAFF_PAGES = [
  { id: "my", label: "내 MCP", group: "내 이용", badge: "consent" },
  { id: "activity", label: "내 호출", group: "내 이용" },
];
let viewer = null;
let routeSeq = 0;
let current = { page: "", arg: "", query: new URLSearchParams() };
const badges = { inbox: 0, intake: 0, termination: 0, coverage: 0, consent: 0 };

function userMenu(inNav = false) {
  const items = [
    viewer.admin && viewer.pages.includes("my") && html`<a href="#/my" data-i18n-ctx="nav" title="내 MCP" aria-label="내 MCP">${icon("my")}<span>내 MCP</span>${badges.consent ? html`<span class="count">${badges.consent}</span>` : ""}</a>`,
    viewer.kit && html`<a href="#" data-i18n-ctx="nav" data-act="pc-kit" title="PC 연결 설정" aria-label="PC 연결 설정">${icon("plug")}<span>PC 연결 설정</span></a>`,
    viewer.git_url && html`<a href="${sameSite(viewer.git_url)}" data-i18n-ctx="nav" target="_blank" rel="noopener" title="승인된 MCP 저장소" aria-label="승인된 MCP 저장소">${icon("git")}<span>승인된 MCP 저장소</span><span class="ext" aria-hidden="true">↗</span></a>`,
  ].filter(Boolean);
  if (inNav) return html`<div class="mobile-account"><div class="group">${viewer.name} · ${viewer.role_label}</div>${items}</div>`;
  if (!items.length) return html`${viewer.name} · ${viewer.role_label}`;
  return html`<details class="row-menu user-menu"><summary class="btn ghost">${viewer.name} · ${viewer.role_label}</summary>
    <div class="menu" role="menu">${items}</div></details>`;
}

function renderNav(active) {
  const groups = new Map();
  for (const p of (viewer.admin ? PAGES : STAFF_PAGES).filter((x) => viewer.pages.includes(x.id))) {
    if (!groups.has(p.group)) groups.set(p.group, []);
    groups.get(p.group).push({ ...p, count: badges[p.badge] });
  }
  $("#nav").innerHTML = String(html`${[...groups].map(([group, pages]) => html`${pages.length === 1 && pages[0].label === group ? "" : html`<div class="group" data-i18n-ctx="group">${group}</div>`}${pages.map((p) => html`
    <a href="#/${p.id}" data-i18n-ctx="nav" title="${p.label}" aria-label="${p.label}" ${active === p.id ? raw('aria-current="page"') : ""}>${icon(p.id)}<span>${p.label}</span>
      ${p.count ? html`<span class="count">${p.count}</span>` : ""}</a>`)}`)}${userMenu(true)}`);
  const identity = $("#app-identity");
  if (identity) identity.innerHTML = String(userMenu());
}

function setNavCollapsed(closed) {
  document.documentElement.classList.toggle("nav-collapsed", closed);
  $("#view").inert = !closed && matchMedia("(max-width: 900px)").matches;
  const button = document.querySelector('[data-act="sidebar"]');
  button.setAttribute("aria-expanded", String(!closed));
  button.setAttribute("aria-label", closed ? "메뉴 펼치기" : "메뉴 접기");
  button.title = closed ? "메뉴 펼치기" : "메뉴 접기";
}

function parseHash() {
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [page = "", arg = ""] = path.split("/").map(decodeURIComponent);
  return { page, arg, query: new URLSearchParams(query) };
}

function canonicalRoute(at) {
  const t = at.query.get("t");
  const go = (page, tab, extra = {}) => {
    const query = new URLSearchParams(at.query);
    query.delete("t");
    query.delete("approval_view");
    if (tab) query.set("t", tab);
    for (const [key, value] of Object.entries(extra)) query.set(key, value);
    return { page, arg: "", query };
  };
  if (at.page === "consent") return go("my", "consent");
  if (at.page === "intake" && !viewer.admin) return go("my", { approved: "available", list: "mine", new: "new" }[t] || "available");
  if (!viewer.admin) return at;
  if (at.page === "security") return go("activity", { integration: "audit", incidents: "incidents" }[t] || "alerts");
  if (at.page === "inbox") {
    const f = at.query.get("f");
    if (f === "alert") return { page: "activity", arg: "", query: new URLSearchParams({ t: "alerts", alert_state: "new" }) };
    const next = go("overview", "todo");
    if (["signup", "device"].includes(f)) next.query.set("f", "people");
    else if (f && !["approval", "intake", "endpoint", "people", "execution"].includes(f)) next.query.delete("f");
    return next;
  }
  if (at.page === "activity" && t === "tools") return go("activity", "live", { route: "endpoint" });
  if (at.page === "servers" && t === "tools") return go("servers", "servers");
  if (at.page === "intake" && t === "requests") return go("overview", "todo", { f: "endpoint" });
  if (at.page === "people" && t === "signups") return go("overview", "todo", { f: "people" });
  if (at.page === "people" && t === "orgs") return go("orgs", "");
  if (at.page === "endpoints" && t === "history") return go("endpoints", "devices");
  if (at.page === "overview" && t === "latency") return { page: "settings", arg: "", query: new URLSearchParams({ s: "status" }) };
  if (at.page === "connections" && t === "credentials") return { page: "settings", arg: "", query: new URLSearchParams({ s: "credentials" }) };
  if (at.page === "people" && t === "sso") return { page: "settings", arg: "", query: new URLSearchParams({ s: "sso" }) };
  if (at.page === "intake" && t === "preapproved") return { page: "settings", arg: "", query: new URLSearchParams({ s: "preapproval" }) };
  if (at.page === "termination" && !at.arg) return go("servers", "termination");
  if (at.page === "overview" && t === "summary") return go("overview", "status");
  if (at.page === "overview" && t === "analysis") return go("activity", "stats");
  if (at.page === "overview" && t === "approvals") return go("overview", "todo", at.query.get("approval_view") === "history" ? { view: "history" } : {});
  if ((at.page === "overview" && t === "unsent") || (at.page === "activity" && t === "unsent")) return go("overview", "todo", { f: "execution" });
  if ((at.page === "activity" && t === "approval-history") || (at.page === "approvals" && t === "history")) return go("overview", "todo", { view: "history" });
  if (at.page === "approvals") return t === "consent" ? go("my", "consent") : t === "unsent" ? go("overview", "todo", { f: "execution" }) : go("overview", "todo");
  const destinations = {
    overview: at.query.get("t") === "traffic" ? ["activity", "live"] : ["connections", "items"],
    audit: at.query.get("t") === "incidents" ? ["activity", "incidents"]
      : at.query.get("t") === "siem" ? ["activity", "audit"] : ["activity", "live"],
    activity: at.query.get("t") === "siem" ? ["activity", "audit"] : ["activity", "live"],
    people: ["endpoints", at.query.get("t")],
    coverage: [at.query.get("t") === "devices" ? "endpoints" : "connections", at.query.get("t") || "items"],
    servers: at.query.get("t") === "contract" ? ["servers", "servers"] : ["connections", "shadow"],
    "sbom-impact": ["servers", "supply"],
    intake: ["servers", "supply"],
    policy: ["servers", "servers"],
  };
  const moved = (page, tab) => ({ page, arg: at.arg, query: new URLSearchParams([...at.query].map(([k, v]) => [k, k === "t" && tab ? tab : v])) });
  if (at.page === "servers" && ["items", "vendor"].includes(at.query.get("t"))) return moved("connections");
  if (at.page === "servers" && at.query.get("t") === "capabilities") return moved("servers", "servers");
  if (at.page === "servers" && at.query.get("impact") === "1" && at.query.get("t") !== "supply") return moved("servers", "supply");
  if (at.page === "endpoints" && at.query.get("t") === "shadow") return moved("connections");
  if (at.page === "activity" && !["events", "siem"].includes(at.query.get("t"))) return at;
  if (at.page === "overview" && !["planes", "traffic"].includes(at.query.get("t"))) return at;
  if (at.page === "policy" && at.query.get("t") !== "capabilities") return at;
  if (at.page === "people" && !["devices", "managed"].includes(at.query.get("t"))) return at;
  if (at.page === "servers" && !["shadow", "contract"].includes(at.query.get("t"))) return at;
  if (at.page === "intake" && at.query.get("t") !== "impact") return at;
  if (!Object.hasOwn(destinations, at.page)) return at;
  const target = destinations[at.page];
  const query = new URLSearchParams(at.query);
  query.set("t", target[1]);
  if (at.page === "sbom-impact" || (at.page === "intake" && at.query.get("t") === "impact")) query.set("impact", "1");
  if ((at.page === "audit" && target[1] === "live") || (at.page === "activity" && at.query.get("t") === "events")) {
    if (!query.has("since")) query.set("since", "");
    if (!query.has("event_kind")) query.set("event_kind", "");
  }
  if (at.page === "overview" && at.query.get("t") === "traffic") {
    if (!query.has("since")) query.set("since", new Date(Date.now() - 86400000).toISOString());
    if (!query.has("event_kind")) query.set("event_kind", "tools/call");
  }
  return { page: target[0], arg: at.page === "overview" ? "" : at.arg, query };
}

// Policy basis: which product feature satisfies which policy (policy_features.json), shown wherever a step happens.
let featureLedger = null;
const COVERAGE = { enforced: ["allow", "자동 집행"], recorded: ["approval", "기록·확인"], partial: ["alert", "일부 · 제품 밖 조치"] };
const COVERAGE_RANK = { enforced: 0, recorded: 1, partial: 2 };
async function loadFeatureLedger() {
  if (featureLedger || !viewer.admin) return featureLedger;
  const data = await gw("policy/features").catch(() => null);
  if (!data) return null;
  const byPolicy = new Map(), byWhere = new Map(), byPage = new Map();
  const add = (map, key, value) => { if (!map.has(key)) map.set(key, []); map.get(key).push(value); };
  for (const f of data.features || []) {
    for (const [pid, entry] of Object.entries(f.policies || {})) {
      add(byPolicy, pid, { feature: f, entry });
      add(byWhere, f.where, pid);
      add(byPage, f.where.split("?")[0], pid);
    }
  }
  featureLedger = { ...data, byPolicy, byWhere, byPage };
  return featureLedger;
}
const policyCoverage = (pid) => (featureLedger?.byPolicy.get(pid) || []).reduce((best, x) =>
  best == null || COVERAGE_RANK[x.entry.coverage] < COVERAGE_RANK[best] ? x.entry.coverage : best, null);
const policyHref = (id) => `#/policy?${new URLSearchParams({ detail_kind: "organization-policy", detail_id: id })}`;
const policyTitle = (id) => { const p = featureLedger?.policies?.[id]; return p ? policyText(p, "title") || "" : ""; };
const lx = (obj, key) => (lang() === "en" && obj?.[`${key}_en`]) || obj?.[key] || "";
const STAGE_RANK = { I: 0, R: 1, E: 2, O: 3, D: 4 };
const byPolicyId = (a, b) => (STAGE_RANK[a[4]] ?? 9) - (STAGE_RANK[b[4]] ?? 9) || a.localeCompare(b);
const basisLine = (ids, label = "근거 정책", limit = 8) => {
  const list = [...new Set(ids)].sort(byPolicyId);
  if (!list.length) return "";
  return html`<div class="basis-line"><span class="basis-label">${label}</span>${list.slice(0, limit).map((id) =>
    html`<a class="basis-chip" href="${policyHref(id)}" title="${policyTitle(id)}">${id}</a>`)}${list.length > limit
    ? html`<a class="basis-more" href="#/policy?t=coverage">외 ${list.length - limit}건</a>` : ""}</div>`;
};
// The policy behind one record: a decision's rule, a recorded action's kind, an alert's kind or an intake's status.
const integrationBasis = (i) => unapprovedItem(i) ? ["POL-E-06", "POL-R-01"] : String(i.class || "").startsWith("gateway") ? ["POL-R-01", "POL-E-06"]
  : i.class === "local_plugin" ? ["POL-I-08", "POL-E-06"] : ["POL-E-06"];
const ruleBasis = (rule) => !rule ? [] : /^POL-[A-Z]-\d\d$/.test(rule) ? [rule] : featureLedger?.rule_basis?.[rule] || [];
const eventBasis = (kind) => featureLedger?.event_basis?.[kind] || [];
const INTAKE_BASIS = { VALIDATION_QUEUED: ["POL-I-01", "POL-O-06"], VALIDATING: ["POL-I-01", "POL-O-06"], HOLD: ["POL-I-01", "POL-O-07"],
  VALIDATED: ["POL-I-01", "POL-O-06", "POL-O-07"], REMOTE_REVIEWED: ["POL-I-04", "POL-R-03"], APPROVED: ["POL-R-01", "POL-R-03"],
  REJECTED: ["POL-I-01"], FAILED: ["POL-O-06"] };
// One request's tools as the reviewer first sees them: what each does, how risky, what it breaks or brings in.
const TOOL_RISK = { low: ["allow", "낮음"], medium: ["alert", "보통"], high: ["block", "높음"], very_high: ["block", "매우 높음"] };
const toolReviewLine = (review) => review ? [`도구 ${review.tools.length}`, ...["very_high", "high"].filter((k) => review.counts[k])
  .map((k) => `${TOOL_RISK[k][1]} ${review.counts[k]}`), ...(review.violations ? [`정책 위반 ${review.violations}`] : [])].join(" · ") : "";
function toolReviewView(review, controls = null) {
  if (!review) return empty("도구 목록 수집 전");
  return html`<table class="data tool-review"><thead><tr><th>도구</th><th>행위</th><th>위험</th><th>발견</th><th>해당 정책</th>${controls ? html`<th class="num">차단</th>` : ""}</tr></thead><tbody>
    ${review.tools.map((t) => html`<tr class="${t.findings.some((f) => f.violation) ? "tone-block" : ""}"><td><code>${breakName(t.name)}</code></td>
      <td class="nowrap">${ACTION[t.action] || t.action}</td><td>${chip(...TOOL_RISK[t.risk])}</td>
      <td>${t.findings.length ? t.findings.map((f) => html`<div class="finding">${f.violation ? chip("block", "위반") : ""}<span>${f.label}</span>${(f.detail || []).length ? html`<span class="sub">${f.detail.join(" · ")}</span>` : ""}</div>`) : NONE}</td>
      <td>${[...new Set(t.findings.flatMap((f) => f.policies))].sort(byPolicyId).map((id) => html`<a class="basis-chip" href="${policyHref(id)}" title="${policyTitle(id)}">${id}</a>`)}</td>
      ${controls ? html`<td class="num">${controls.has(t.name) ? html`<input type="checkbox" form="${controls.form}" name="blocked_tools" value="${t.name}" aria-label="${t.name} 차단" />` : NONE}</td>` : ""}</tr>`)}
  </tbody></table>`;
}
const INBOX_BASIS = { approval: ["POL-I-10", "POL-E-20"], intake: ["POL-I-01", "POL-R-03"], endpoint: ["POL-E-06", "POL-I-01"],
  signup: ["POL-R-15"], device: ["POL-R-18", "POL-E-06"], execution: ["POL-E-22"], change: ["POL-O-01", "POL-O-09"] };
// One line under a record: the first policy with its title, the rest as numbers. Every number opens the policy.
const basisMini = (ids) => {
  const list = [...new Set(ids || [])].sort(byPolicyId);
  if (!list.length) return "";
  const [first, ...rest] = list;
  return html`<span class="basis-mini"><span class="basis-label">근거</span><a href="${policyHref(first)}" title="${policyTitle(first)}">${first}</a><span class="basis-title">${policyTitle(first)}</span>${rest.map((id) => html`<a href="${policyHref(id)}" title="${policyTitle(id)}">${id}</a>`)}</span>`;
};
const basisPanel = (ids, { tone = "", rule = "" } = {}) => {
  const list = [...new Set(ids || [])].sort(byPolicyId);
  const ruleText = rule && !/^POL-/.test(rule) ? `집행 규칙 ${policyLabel(rule) || rule} (${rule})` : "";
  if (!list.length && !ruleText) return "";
  return html`<section class="basis-panel ${tone ? `tone-${tone}` : ""}" aria-label="근거 정책"><div class="basis-panel-head"><b>근거 정책</b>${ruleText ? html`<span>${ruleText}</span>` : ""}</div>
    ${list.length ? html`<ul>${list.map((id) => html`<li><a href="${policyHref(id)}"><code>${id}</code><span>${policyTitle(id) || "—"}</span></a></li>`)}</ul>` : ""}</section>`;
};

// Signals carry the policy they come from in their tooltip; actions and details show their own basis.
const SIGNAL_BASIS = { DRIFT: ["POL-O-01", "POL-O-09"], DISABLED: ["POL-O-19"], TERMINATING: ["POL-D-01"], RETIRED: ["POL-D-01", "POL-D-09"],
  "new-tool": ["POL-O-01", "POL-O-17"], "call-burst": ["POL-E-17", "POL-O-17"], "unapproved-endpoint-mcp": ["POL-E-06"], "unapproved-connection": ["POL-R-01"],
  "endpoint-registration": INBOX_BASIS.device, "endpoint-registration-conflict": INBOX_BASIS.device,
  "endpoint-replaced": INBOX_BASIS.device,
  "endpoint-quarantined": ["POL-E-06", "POL-R-18"], "endpoint-report-lost": ["POL-E-25", "POL-O-16"], "package-vulnerability": ["POL-O-07", "POL-O-08"],
  "provisional-approval": ["POL-I-01", "POL-R-02"], "policy-exception": ["POL-R-02", "POL-R-03"], "incident-deadline": ["POL-O-18"], "policy-self-test-failed": ["POL-O-16"],
  "policy-engine-degraded": ["POL-E-02"], "database-degraded": ["POL-E-02", "POL-E-25"] };
const signalTitle = (key) => (SIGNAL_BASIS[key] || []).map((id) => `${id} ${policyTitle(id)}`.trim()).join(" · ");

async function route() {
  detailSeq += 1;
  if (matchMedia("(max-width: 900px)").matches) setNavCollapsed(true);
  stopLive();
  stopSystemMetrics();
  stopIntake();
  stopDashboardRefresh();
  setDrawer(false);
  charts.disposeAll();
  const requested = parseHash();
  const at = canonicalRoute(requested);
  if (at !== requested) history.replaceState(null, "", `#/${at.page}${at.arg ? `/${encodeURIComponent(at.arg)}` : ""}?${at.query}`);
  const id = viewer.pages.includes(at.page) ? at.page : viewer.pages[0];
  if (id !== at.page) { history.replaceState(null, "", `#/${id}`); return route(); }
  current = at;
  renderNav(id);
  const seq = ++routeSeq;
  const view = $("#view");
  const moved = view.dataset.at !== `${id}/${at.arg}`;
  // A request or case detail replaces the whole page and can take seconds (it reads the remote contract again).
  if (view.dataset.page !== id || (moved && ["intake", "termination"].includes(id))) view.innerHTML = '<p class="skeleton">불러오는 중…</p>';
  view.dataset.page = id;
  if (moved && ["servers", "endpoints", "connections"].includes(id)) resetCoveragePaging();
  view.dataset.at = `${id}/${at.arg}`;
  try {
    await loadFeatureLedger();
    const out = await ROUTES[id](at.arg, at.query.get("t") || "", at.query);
    if (seq !== routeSeq) return;
    view.innerHTML = String(out.html ?? out) + String(out.dock ?? "");
    const activeTab = $(".tabs [aria-selected=true]", view);
    if (activeTab) activeTab.parentElement.scrollLeft = activeTab.offsetLeft - activeTab.parentElement.offsetLeft;
    applyWidths(view);
    if (id === "intake") intakeRendered = String(out.html);
    charts.register(out.charts);
    charts.mountVisible(view);
    if (moved) motion.enter(view);
    const h1 = $("h1", view);
    if (h1) {
      document.title = `${t(h1.textContent.trim())} · MINT`;
      if (moved) { h1.tabIndex = -1; h1.focus(); }
    }
    releasePage();
    out.after?.();
    if (at.query.get("d") && /^\d+$/.test(at.query.get("d"))) await showDecision(at.query.get("d"));
    else if (["config", "listener", "os-event"].includes(at.query.get("record_kind")) && /^\d+$/.test(at.query.get("record_id") || ""))
      await ACTIONS["endpoint-record"]({ dataset: { kind: at.query.get("record_kind"), id: at.query.get("record_id") } });
    else if (["approval", "audit-event", "alert-detail", "incident-evidence", "integration", "policy", "organization-policy", "connector", "target", "endpoint-device", "person", "org-unit"].includes(at.query.get("detail_kind")) && at.query.get("detail_id"))
      await ACTIONS[at.query.get("detail_kind")]({ dataset: { id: at.query.get("detail_id"), key: at.query.get("detail_id") } });
  } catch (error) {
    if (seq === routeSeq) view.innerHTML = String(empty("", { failed: true }));
  }
}
const reload = () => current.page === "intake" && !current.arg && parseHash().page === "intake"
  && parseHash().query.get("t") !== "new" ? refreshIntake() : route();

function rememberTab(key) {
  const q = new URLSearchParams(current.query);
  q.set("t", key);
  current.query = q;
  history.replaceState(history.state, "", routeHash(q));
}

const ALERT_KIND = { "endpoint-registration": "장치 등록 요청", "endpoint-registration-conflict": "장치 등록 충돌",
  "endpoint-replaced": "장치 교체", "unapproved-endpoint-mcp": "미등록 MCP 사용", "endpoint-quarantined": "엔드포인트 격리", "endpoint-report-lost": "엔드포인트 보고 중단", "unapproved-connection": "미승인 연결", "call-burst": "호출 급증", "policy-exception": "시한부 예외",
  "new-tool": "새 도구", "provisional-approval": "선허용", "package-vulnerability": "패키지 취약점", "incident-deadline": "사고 보고 기한", "policy-self-test-failed": "정책 점검 실패",
  "policy-engine-degraded": "정책 엔진 저하 판정", "database-degraded": "데이터베이스 장애 중 처리" };
const RESOLVED_REASON = { "report-resumed": "정상 보고 재개", decommissioned: "PC 등록 해제" };
function showAlertCount(n) {
  const count = $("#alert-count");
  count.hidden = !n;
  count.textContent = n > 99 ? "99+" : String(n);
  $("#alert-bell").setAttribute("aria-label", n ? `읽지 않음 ${n}건` : "읽지 않음");
}
async function refreshAlertBell() {
  if (!viewer.admin) return;
  $("#alert-bell").hidden = false;
  try {
    const data = await gw("audit/alerts?limit=1");
    showAlertCount(data.unread_count ?? 0);
  } catch {  }
}
function shadowLink(endpoint, kind, id) {
  const q = new URLSearchParams({ t: "shadow" });
  if (endpoint) q.set("endpoint", endpoint);
  if (["config", "listener", "os-event"].includes(kind) && /^\d+$/.test(String(id || ""))) {
    q.set("record_kind", kind); q.set("record_id", id);
  }
  return `#/connections?${q}`;
}
const alertTarget = (a) => {
  const e = a.evidence || {};
  const person = a.owner_name || e.owner_name;
  const target = [...new Set([a.hostname || e.hostname, person].filter(Boolean))].join(" · ") || "—";
  if ((e.policy_id || "").startsWith("MCP-SHADOW-") || a.kind === "unapproved-endpoint-mcp") return [target, shadowLink(e.endpoint_id, e.record_kind, e.record_id)];
  if (["endpoint-registration", "endpoint-registration-conflict", "endpoint-replaced"].includes(a.kind))
    return [target === "—" ? e.endpoint_id || "—" : target, `#/endpoints?t=devices&endpoint=${encodeURIComponent(e.endpoint_id || "")}`];
  if (a.kind === "endpoint-quarantined" || a.kind === "endpoint-report-lost") return [target, `#/endpoints?t=devices&endpoint=${encodeURIComponent(e.endpoint_id || "")}`];
  if (a.kind === "incident-deadline") return [`${e.jurisdiction || ""} ${e.stage || ""}`.trim() || "—", "#/activity?t=audit"];
  if (a.kind === "provisional-approval" && e.intake_id) return [e.label || e.server_id, `#/intake/${encodeURIComponent(e.intake_id)}`];
  if (e.server_id) return [a.server_name || e.server_id, `#/servers/${encodeURIComponent(e.server_id)}`];
  return ["—", ""];
};
const alertReason = (a) => alertShort(a.kind, alertDetail(a));
const alertDetail = (a) => {
  const e = a.evidence || {};
  if (e.reason) return e.reason;
  if (a.kind === "unapproved-endpoint-mcp") return [e.channel, e.place].filter(Boolean).join(" · ");
  if (a.kind === "endpoint-quarantined") return [...(e.files || []).map((f) => `${f} 변경`), ...(e.checks || []).map((c) => `${CHECK_LABEL[c] || "점검"} 실패`)].join(" · ");
  if (a.kind === "endpoint-registration-conflict") return e.owner_mismatch ? "소유자 불일치 · 기존 등록 유지" : "기존 장치 인증 미확인";
  if (a.kind === "endpoint-registration") return e.additional_device ? "추가 PC 등록" : "자산·소유자 확인 대기";
  if (a.kind === "endpoint-replaced") return e.activation_required ? "교체 장치 · 활성화 대기" : "재설치 · 활성 유지";
  if (a.kind === "endpoint-report-lost") return "점검 보고 만료 후 연결 요청이 거부되었습니다";
  if (a.kind === "new-tool") return (e.added || []).join(", ");
  if (a.kind === "provisional-approval") return `읽기 도구 ${(e.tools || []).length}개 · 사후 검토 필요`;
  return e.policy_id ? policyLabel(e.policy_id) : "";
};

async function refreshBadges() {
  try {
    badges.consent = new Set((await api("/api/consents")).consents.filter((c) => c.status === "PENDING").map((c) => c.server_id)).size
      + (await api("/api/self-confirmations")).confirmations.filter((c) => c.status === "PENDING").length;
  } catch {  }
  if (!viewer.pages.includes("overview")) return renderNav($("#view").dataset.page);
  try {
    const [o, conn, queue] = await Promise.all([gw("overview"), api("/api/connectors?summary=1"), loadInbox(inboxContext()).catch(() => null)]);
    badges.inbox = queue ? queue.items.length : o.pending_approvals;
    badges.intake = o.intake_actions || 0;
    badges.termination = o.termination?.overdue || 0;
    badges.coverage = conn.summary.pending + conn.summary.expired;
    renderNav($("#view").dataset.page);
  } catch {  }
}

const modeChip = (mode) => chip(mode === "enforce" ? "allow" : "alert", mode === "enforce" ? "집행 모드" : "관찰 모드");
const HEALTH_LABEL = { gateway: "게이트웨이", postgresql: "데이터베이스", opa: "정책 엔진",
  presidio_analyzer: "개인정보 분석기", presidio_anonymizer: "개인정보 익명화기" };
function componentHealth(health) {
  if (!health?.components) return chip("alert", "구성 요소 확인 불가");
  const issues = Object.entries(HEALTH_LABEL).filter(([key]) => health.components[key] !== true).map(([, label]) => label);
  if (health.policy?.matches === false) issues.push("정책 설정");
  if (health.status !== "ok" && !issues.length && health.components.jaeger !== false) issues.push("상태 상세 확인");
  const tracingIssue = health.components.jaeger === false;
  return html`${chip(issues.length ? "alert" : "allow", issues.length ? "구성 요소 확인 필요" : "구성 요소 정상")}
    ${issues.length || tracingIssue ? html`<span class="health-detail">${[...issues, ...(tracingIssue ? ["추적 수집기"] : [])].join(", ")}</span>` : ""}`;
}

const decisionReason = (r) => ({ "P-RATE-003": "중복 호출 차단", "P-CONSENT-001": "이용 동의 필요" }[r.policy_id]
  || ledgerName(r.policy_id) || orgPolicyTitle(r.policy_id) || "사유 미확인");
function decisionRow(r) {
  return html`<tr class="clickable tone-${(DECISION[r.decision] || ["none"])[0]}" tabindex="0" data-act="decision" data-id="${r.id}">
    <td class="t">${when(r.at, { seconds: true })}</td>
    <td>${decisionChip(r.decision, { inColumn: true })}${r.invalid ? chip("outline", "무효 처리") : ""}</td>
    <td class="who-cell"><b>${r.who}</b></td>
    <td><b>${r.server_name || r.server}</b><span class="sub mono">${breakName(r.tool)}</span>${r.decision === "Block" ? html`<span class="sub">${decisionReason(r)}</span>` : ""}</td>
    <td>${TOOL_PATH.gateway[1]}</td><td>${r.outcome_axes?.execution || "—"}</td><td>${outcomeSummary({ task: r.outcome_axes?.task })}</td></tr>`;
}
const OUTCOME_LABELS = { route: "경로", connection: "연결", decision: "정책 판정", execution: "도구 실행", task: "업무 결과", effect: "독립 효과" };
function outcomeChips(axes) {
  const tone = (value) => ["연결 성공", "허용", "업무 성공", "실행됨"].includes(value) ? "allow"
    : ["연결 실패", "정책 거부", "통제 장애 차단", "도구 오류", "제공자 인증 실패", "제공자 접근 거부", "제공자 한도 초과"].includes(value) ? "block" : "outline";
  return html`<div class="outcome-axes">${Object.entries(OUTCOME_LABELS).map(([key, label]) => html`<div class="row-actions"><span>${label}</span>${chip(tone(axes?.[key]), axes?.[key] || "—")}</div>`)}</div>`;
}
function outcomeSummary(axes) {
  const bad = ["연결 실패", "정책 거부", "통제 장애 차단", "도구 오류", "제공자 인증 실패", "제공자 접근 거부", "제공자 한도 초과"];
  const key = Object.keys(OUTCOME_LABELS).find((k) => bad.includes(axes?.[k]));
  if (key) return html`${chip("block", axes[key])}<span class="sub">${OUTCOME_LABELS[key]}</span>`;
  const done = axes?.task || axes?.connection;
  return done ? html`${chip(["업무 성공", "연결 성공"].includes(done) ? "allow" : "outline", done)}${axes?.effect ? html`<span class="sub">${OUTCOME_LABELS.effect} ${axes.effect}</span>` : ""}` : "—";
}
const decisionTable = (rows, id = "") => html`<table class="data call-table"><thead><tr><th>시각</th><th>판정</th><th>사용자</th>
  <th>도구</th><th>경로</th><th>도구 실행</th><th>업무 결과</th></tr></thead><tbody ${id ? raw(`id="${id}"`) : ""}>${rows.map(decisionRow)}</tbody></table>`;

const VALIDITY = { 1: "1일", 30: "30일", 90: "90일", 180: "180일", 365: "1년" };
const AUDIENCE = { all: "전체 직원", requester: "신청자만", selected: "지정 직원", departments: "지정 조직" };
let orgUnitList = [];
let orgUnitsFailed = false;
async function loadOrgUnits() {
  orgUnitsFailed = false;
  orgUnitList = viewer.admin ? (await api("/api/org-units").catch(() => { orgUnitsFailed = true; return { units: [] }; })).units || [] : [];
  return orgUnitList;
}
const orgChecks = (name, chosen = [], skip = "") => orgUnitsFailed ? empty("", { failed: true }) : orgUnitList.filter((u) => u.id !== skip).length
  ? html`<div class="check-list">${orgUnitList.filter((u) => u.id !== skip).map((u) => html`<label class="check"><input type="checkbox" name="${name}" value="${u.id}" ${chosen.includes(u.id) ? raw("checked") : ""} />${u.name}<span class="muted small">${u.members}명</span></label>`)}</div>`
  : html`<p class="small muted">조직 없음 · <a href="#/orgs">조직 추가</a></p>`;
const orgOptions = (none = "") => Object.fromEntries([...(none ? [["", none]] : []), ...orgUnitList.map((u) => [u.id, u.name])]);
const audienceFields = (cur, orgIds = []) => html`<label>사용 대상<select name="audience" data-audience>${Object.entries(AUDIENCE).map(([v, l]) =>
  html`<option value="${v}" ${v === cur ? raw("selected") : ""}>${l}</option>`)}</select></label>
  <label data-audience-users ${cur === "selected" ? "" : raw("hidden")}>지정 직원<input name="audience_users" maxlength="2000" placeholder="아이디, 아이디" /></label>
  <fieldset data-audience-departments ${cur === "departments" ? "" : raw("hidden")}><legend>지정 조직</legend>${orgChecks("audience_org_ids", orgIds)}</fieldset>`;
const audienceBody = (fd) => {
  const audience = String(fd.get("audience") || "all");
  const list = (name) => String(fd.get(name) || "").split(",").map((v) => v.trim()).filter(Boolean);
  return { audience, audience_users: audience === "selected" ? list("audience_users") : [],
    audience_org_ids: audience === "departments" ? fd.getAll("audience_org_ids").map(String) : [] };
};
const actorName = (r, who) => who === "automatic" ? "자동 집행(선허용)" : who && who === r.submitted_by ? r.submitter_name || who : who;
const audienceText = (principals, departments = []) => departments?.length ? `조직 ${departments.join(", ")} · ${(principals || []).length}명`
  : (principals || []).includes("*") ? AUDIENCE.all : (principals || []).join(", ") || NONE;
function validityChip(registration) {
  const until = registration?.valid_until ? new Date(registration.valid_until).getTime() : NaN;
  if (!Number.isFinite(until)) return NONE;
  const days = Math.ceil((until - Date.now()) / 86400000);
  if (registration.provisional && days > 0) return chip("alert", `선허용 · ${days}일 남음`);
  return days <= 0 ? chip("block", "만료") : chip(days <= 14 ? "alert" : "outline", `${days}일 남음`);
}

const ROUTES = {};

let metricsTimer = null;
let metricsRequest = null;
function stopSystemMetrics() {
  clearInterval(metricsTimer);
  metricsTimer = null;
  metricsRequest?.abort();
  metricsRequest = null;
}
function metricsCards(sample, failure = false) {
  const values = resourceValues(sample);
  return html`<div class="system-values">${[
    ["CPU 부하", values.cpu], ["메모리 사용", values.memory], ["콘솔 서버 → 게이트웨이 연결 시간", values.latency],
  ].map(([label, value]) => html`<div class="system-stat"><span>${label}</span><b>${value}</b></div>`)}</div>
    <div class="system-time">${failure ? "확인 실패" : values.measuredAt
      ? `확인 ${clockText(new Date(values.measuredAt))}` : sample ? "갱신 필요" : "미측정"}</div>`;
}
function latencyCards(lat) {
  return html`<div class="system-values">${[
    ["전체 처리", lat.total, lat.calls, "게이트웨이에서 측정한 도구 호출 처리 시간입니다. 직원 PC의 통신 시간과 AI 모델 응답 시간은 포함하지 않습니다."],
    ["게이트웨이 처리", lat.gateway, lat.calls, "전체 처리 시간에서 MCP 통신 및 처리 시간을 제외한 값입니다."],
    ["MCP 통신 및 처리", lat.upstream, lat.dispatched, "도구 전송 구간이 기록된 호출의 서버 연결, 계약 재확인, 도구 처리와 세션 종료 시간을 합산합니다."],
  ].map(([label, values, n, description]) => html`<div class="system-stat"><span title="${description}">${label}</span><b>${msText(values?.p50)}</b>
    <small>중앙값</small><small title="측정값의 95%가 이 시간 이하입니다."><span>95백분위</span> ${msText(values?.p95)}</small>
    <small><span>측정 호출</span> ${n ?? "—"}</small></div>`)}</div>`;
}
function performancePanels(lat, net, serverName) {
  const p95 = html`<span title="측정값의 95%가 이 시간 이하입니다.">95백분위</span>`;
  const failed = html`<div class="note bad">조회 실패</div>`;
  const stages = lat?.stages || [], servers = lat?.servers || [], devices = net?.devices || [];
  const end = lat?.window_end || new Date().toISOString();
  const start = lat?.window_start || new Date(new Date(end).getTime() - 86400000).toISOString();
  const records = (server) => `#/activity?${new URLSearchParams({ server, since: start, until: end, event_kind: "tools/call" })}`;
  return html`<div class="stack">
    ${panel("호출 처리 성능", lat === null ? failed : lat?.calls > 0 ? latencyCards(lat) : empty("측정된 호출 없음"), {
      sub: html`<span>최근 24시간</span> <span>조회 시각</span> ${when(lat?.checked_at)}`,
      end: html`<button class="btn sm" data-act="performance-refresh">새로고침</button>` })}
    ${lat?.calls > 0 ? html`${panel("MCP 서버별 통신 및 처리", servers.length ? html`<table class="data"><thead><tr><th>MCP 서버</th><th class="num">측정 호출</th><th class="num">중앙값</th><th class="num">${p95}</th><th class="num"><span title="허용 후 MCP 처리를 완료하지 못한 건수이며 실제 실행 여부를 뜻하지 않습니다.">MCP 처리 오류</span></th></tr></thead><tbody>
        ${servers.map((r) => html`<tr class="clickable" tabindex="0" data-act="goto" data-href="${records(r.server_id)}"><td><b>${serverName[r.server_id] || r.server_id}</b></td><td class="num">${r.n}</td><td class="num">${msText(r.p50)}</td><td class="num">${msText(r.p95)}</td><td class="num ${r.failed > 0 ? "bad-text" : ""}">${r.failed ?? "—"}</td></tr>`)}</tbody></table>` : empty("MCP 통신 측정 없음"), { flush: true, sub: "95백분위 높은 순, 최대 12개" })}
      ${panel("구간별 처리 시간", stages.length ? html`<table class="data"><thead><tr><th>구간</th><th class="num">측정 호출</th><th class="num">중앙값</th><th class="num">${p95}</th></tr></thead><tbody>
      ${stages.map((r) => html`<tr><td>${LATENCY_STAGE[r.stage] || "—"}</td><td class="num">${r.n ?? "—"}</td><td class="num">${msText(r.p50)}</td><td class="num">${msText(r.p95)}</td></tr>`)}</tbody></table>` : empty("구간별 측정 없음"), { flush: true })}` : ""}
    ${panel("엔드포인트 → 게이트웨이 통신", net === null ? failed : devices.length ? html`<table class="data endpoint-communication-table"><colgroup span="1"></colgroup><colgroup span="3"></colgroup><colgroup span="2"></colgroup><colgroup span="2"></colgroup><thead>
      <tr><th scope="col" rowspan="2">엔드포인트</th><th scope="colgroup" colspan="3">연결 시간</th><th scope="colgroup" colspan="2">점검</th><th scope="colgroup" colspan="2">측정</th></tr>
      <tr><th scope="col" class="num"><span title="엔드포인트에서 게이트웨이로 연결을 맺는 시간의 중앙값입니다.">중앙값</span></th><th scope="col" class="num"><span title="연결 시간의 95백분위수(P95)로, 측정된 연결 시간의 약 95%가 이 값 이하입니다.">P95</span></th><th scope="col" class="num"><span title="연속된 연결 시간 측정값 사이 차이의 절댓값을 평균한 값입니다.">변동</span></th><th scope="col" class="num"><span title="연결 점검과 게이트웨이 상태 확인 요청의 실패 비율이며 패킷 손실률이 아닙니다.">실패율</span></th><th scope="col" class="num"><span title="연결 점검과 게이트웨이 상태 확인 요청 횟수의 합계입니다.">횟수</span></th><th scope="col">최근 시각</th><th scope="col">상태</th></tr></thead><tbody>
      ${devices.map((d) => html`<tr><td>${d.hostname ? html`<b>${d.hostname}</b><span class="sub">${entityRef(d.endpoint_id)}</span>` : entityRef(d.endpoint_id)}</td>
        <td class="num">${d.state === "fresh" ? msText(d.rtt_p50_ms) : "—"}</td><td class="num">${d.state === "fresh" ? msText(d.rtt_p95_ms) : "—"}</td><td class="num">${d.state === "fresh" ? msText(d.jitter_ms) : "—"}</td><td class="num">${d.state === "fresh" ? pctText(d.failure_pct) : "—"}</td>
        <td class="num">${d.probes ?? "—"}</td><td class="small">${when(d.measured_at)}</td><td>${d.state === "fresh" ? d.rtt_p50_ms == null ? chip("alert", "측정 실패") : html`<span title="조회 시각 기준 최근 3분 이내의 측정입니다.">${chip("outline", "최근")}</span>` : d.state === "stale" ? chip("alert", "오래됨") : chip("outline", "미측정")}</td></tr>`)}</tbody></table>` : empty("측정 대상 엔드포인트 없음", { href: "#/endpoints", action: "엔드포인트 보기" }), { flush: true, sub: html`<span>조회 시각</span> ${when(net?.checked_at)}` })}
    ${panel("시스템 자원", html`<div id="system-metrics" aria-live="polite">${metricsCards(null)}</div>`)}
  </div>`;
}
function startSystemMetrics() {
  if (!$("#system-metrics")) return;
  const seq = routeSeq;
  let busy = false;
  let lastSample = null;
  let failing = false;
  const refresh = async () => {
    if (seq === routeSeq && $("#system-metrics")) $("#system-metrics").innerHTML = String(metricsCards(lastSample, failing));
    if (busy || seq !== routeSeq || document.hidden) return;
    busy = true;
    const controller = new AbortController();
    metricsRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const sample = await api("/api/system/metrics", { signal: controller.signal });
      lastSample = sample;
      failing = false;
      if (seq === routeSeq && $("#system-metrics")) $("#system-metrics").innerHTML = String(metricsCards(sample));
    } catch {
      lastSample = null;
      failing = true;
      if (seq === routeSeq && $("#system-metrics")) $("#system-metrics").innerHTML = String(metricsCards(null, true));
    } finally {
      clearTimeout(timeout);
      if (metricsRequest === controller) metricsRequest = null;
      busy = false;
    }
  };
  refresh();
  metricsTimer = setInterval(refresh, 10000);
}

const signupPendingTotal = (data) => data.pending_total ?? data.requests.filter((r) => r.status === "pending").length;
const listPageNumber = (query, key) => Math.max(1, Math.floor(Number(query.get(key)) || 1));
function listPager(data, href) {
  const page = data.page || 1, pages = Math.max(1, Math.ceil((data.total || 0) / data.page_size));
  return pages > 1 ? html`<div class="row-actions">${page > 1 ? html`<a class="btn sm" href="${href(page - 1)}">이전</a>` : ""}<span>${page} / ${pages}</span>${page < pages ? html`<a class="btn sm" href="${href(page + 1)}">다음</a>` : ""}</div>` : "";
}
let homeTimer = null, homeTicks = 0;
function stopDashboardRefresh() { clearInterval(homeTimer); homeTimer = null; }
function startDashboardRefresh() {
  stopDashboardRefresh();
  homeTicks = 0;
  homeTimer = setInterval(() => {
    if (current.page !== "overview") { stopDashboardRefresh(); return; }
    homeTicks += 1;
    if (!$("#p-panel-status")?.hidden && homeTicks % 2) return;
    if (document.hidden || $("#drawer").classList.contains("open") || $("#dialog").open || document.activeElement?.closest?.("#view table, #view .dash-bar")) return;
    reload();
  }, 15000);
}

const DASH_RANGES = { "24h": ["24시간", 86400000], "7d": ["7일", 604800000], "30d": ["30일", 2592000000] };
function dashboardRange(query) {
  const key = DASH_RANGES[query.get("range")] ? query.get("range") : query.get("range") === "custom" ? "custom" : "24h";
  const now = Date.now();
  let until = now, since = now - DASH_RANGES["24h"][1];
  if (key === "custom") {
    const from = Date.parse(query.get("since")), to = Date.parse(query.get("until"));
    if (Number.isFinite(to)) until = to;
    since = Number.isFinite(from) && from < until ? from : until - DASH_RANGES["24h"][1];
  } else since = now - DASH_RANGES[key][1];
  const length = until - since;
  return { key, since: new Date(since), until: new Date(until), length, previousSince: new Date(since - length), previousUntil: new Date(since) };
}
const dashboardScope = (since, until, server, extra = {}) => new URLSearchParams({ event_kind: "tools/call", source: "business", since: since.toISOString(), until: until.toISOString(), ...(server ? { server } : {}), ...extra });
const dashboardHref = (page, params) => `#/${page}?${params}`;
const decisionOf = (name) => DECISIONS.find((d) => [charts.DECISION_LABEL[d], DECISION[d][1]].some((label) => name === label || name === t(label)));
const bucketLength = (data) => (data?.bucket === "day" ? 86400000 : data?.bucket === "month" ? 2678400000 : 3600000);


function dashboardTotals(data) {
  const totals = Object.fromEntries(DECISIONS.map((d) => [d, 0]));
  for (const row of data?.series || []) if (row.decision in totals) totals[row.decision] += Number(row.n) || 0;
  return totals;
}

function kpiCard(label, value, foot, { href = "", tone = "", trend = "", of = null } = {}) {
  const body = html`<div class="label">${label}</div><div class="value">${value ?? "—"}${of == null ? "" : html`<small class="of">/ ${of}</small>`}</div><div class="foot">${foot}${trend ? raw(trend) : ""}</div>`;
  return href ? html`<a class="kpi ${tone}" href="${href}">${body}</a>` : html`<div class="kpi ${tone}">${body}</div>`;
}

function engineChip(deployment) {
  if (typeof deployment?.rules_match !== "boolean" || typeof deployment?.data_match !== "boolean") return chip("outline", "정책 엔진 확인 불가");
  const same = deployment.rules_match && deployment.data_match;
  return html`<span title="${`룰셋 ${deployment.rules_match ? "일치" : "불일치"} · 정책 데이터 ${deployment.data_match ? "일치" : "불일치"}`}">${chip(same ? "allow" : "alert", same ? "정책 엔진 일치" : "정책 엔진 불일치")}</span>`;
}


function dashboardCharts(m) {
  const { r } = m, cur = m.cur || {}, prev = m.prev || {};
  const serverName = Object.fromEntries((m.o.servers || []).map((s) => [s.id, s.display_name || s.id]));
  const series = analysisSeries(cur);
  const go = (href) => { location.hash = href; };
  const logs = (extra = {}) => dashboardScope(r.since, r.until, m.server, extra);
  const around = (b) => ({ since: new Date(b.at).toISOString(), until: new Date(b.at + bucketLength(cur)).toISOString() });
  const known = (rows) => (rows || []).filter((row) => !row.other && row.key);
  const policies = known(cur.policies).slice(0, 5), people = known(cur.people).slice(0, 10);
  const hosts = hostRows(cur.endpoints, m.inventory.agents).slice(0, 10);
  const violations = (b) => (b.Block || 0) + (b.Alert || 0);
  const earlier = (b) => {
    const from = b.at - r.length, to = from + bucketLength(cur);
    return analysisSeries(prev).filter((p) => p.at >= from && p.at < to).reduce((sum, p) => sum + violations(p), 0);
  };
  return {
    "c-dash-trend": () => ({ ...charts.decisionColumns(series.map((b) => b.label), series), onClick: (p) => {
      const b = series[p.dataIndex], decision = decisionOf(p.seriesName);
      if (b) go(dashboardHref("activity", logs({ ...around(b), ...(decision ? { decision } : {}) })));
    } }),
    "c-dash-policies": () => charts.bars(policies.map((p) => ({ name: policyLabel(p.key), value: (p.Block || 0) + (p.Alert || 0), color: charts.color(p.Block >= p.Alert ? "Block" : "Alert") })),
      { labelWidth: 220, wrap: true, onClick: (p) => { const row = policies[p.dataIndex]; if (row) go(`#/policy?detail_kind=policy&detail_id=${encodeURIComponent(row.key)}`); } }),
    "c-dash-servers": () => charts.decisionColumns((cur.servers || []).map((x) => (x.other ? "기타" : serverName[x.key] || x.key)), cur.servers || [], { horizontal: true,
      onClick: (p) => { const row = (cur.servers || [])[p.dataIndex]; if (row && !row.other) go(`#/servers/${encodeURIComponent(row.key)}`); } }),
    "c-dash-violations": () => charts.lines(series.map((b) => b.label), [
      { name: "차단·경보", data: series.map(violations), color: charts.color("Block"), area: true },
      ...(prev.total ? [{ name: baseline(r.key), data: series.map(earlier), color: "#8c9bb1", dashed: true }] : [])],
    { onClick: (p) => { const b = series[p.dataIndex]; if (b) go(dashboardHref("activity", logs(around(b)))); } }),
    "c-dash-people": () => charts.bars(people.map((p) => ({ name: p.key, value: p.total })),
      { onClick: (p) => { const row = people[p.dataIndex]; if (row) go(dashboardHref("activity", logs({ person: row.key }))); } }),
    "c-dash-endpoints": () => charts.bars(hosts.map((h) => ({ name: h.name, value: h.value })),
      { labelWidth: 200, wrap: true, onClick: (p) => { const row = hosts[p.dataIndex]; if (row?.key) go(dashboardHref("activity", logs({ endpoint: row.key }))); } }),
    "c-dash-responses": () => charts.donut(Object.entries(RESPONSE).map(([k, [tone, label]]) => ({ name: label,
      value: Number((cur.responses || []).find((row) => row.response === k)?.n) || 0, color: charts.color(TONE_DECISION[tone]) })).filter((g) => g.value)),
  };
}

function mixBar(totals, href) {
  const parts = mixParts(totals, DECISIONS);
  let x = 0;
  const segments = parts.filter((p) => p.value).map((p) => { const rect = html`<rect class="mix-${p.key}" x="${x.toFixed(2)}" y="0" width="${p.pct.toFixed(2)}" height="8" />`; x += p.pct; return rect; });
  return html`<div class="mix" role="img" aria-label="판정 분포"><svg viewBox="0 0 100 8" preserveAspectRatio="none" class="mix-bar" aria-hidden="true"><rect class="mix-none" x="0" y="0" width="100" height="8" />${segments}</svg>
    <ul class="mix-legend">${parts.map((p) => html`<li class="${p.value ? "" : "is-zero"}">${href ? html`<a href="${href(p.key)}">${decisionChip(p.key)} <b>${p.value}</b></a>` : html`${decisionChip(p.key)} <b>${p.value}</b>`}</li>`)}</ul></div>`;
}


function dashboardAnalysis(m) {
  const box = (cls, title, id, label, size) => html`<div class="${cls}">${panel(title, chartBox(id, label, size))}</div>`;
  return html`<div class="dash-grid">
    ${box("c6", "상위 차단·경보 정책", "c-dash-policies", "상위 차단·경보 정책", "d220")}
    ${box("c6", "차단·경보 추이", "c-dash-violations", "차단·경보 추이", "d220")}
    ${box("c6", "서버별 호출", "c-dash-servers", "서버별 호출 판정", "d220")}
    ${box("c6", "응답 처리", "c-dash-responses", "응답 처리 비율", "d220")}
    ${box("c6", "사용자별 호출", "c-dash-people", "사용자별 호출", "d220")}
    ${box("c6", "엔드포인트별 호출", "c-dash-endpoints", "엔드포인트별 호출", "d220")}
  </div>`;
}

function credentialChips(c) {
  if (!c) return "";
  return html`${c.no_expiry ? html`<a href="#/settings?s=credentials">${chip("alert", `만료 없는 운영자 자격 ${c.no_expiry}건`)}</a>` : ""}${c.over_limit ? html`<a href="#/settings?s=credentials">${chip("alert", `만료가 ${c.max_days}일 넘게 남은 운영자 자격 ${c.over_limit}건`)}</a>` : ""}`;
}

function dashboardStatus(m) {
  const health = componentHealth(m.health);
  const deployment = m.ledger?.deployment;
  return html`${m.o.enforcement === "enforce" ? "" : html`<a href="#/settings?s=mode">${modeChip(m.o.enforcement)}</a>`}${String(health).includes("확인 필요") ? health : ""}${deliveryChip(m.alerts?.delivery, "#/settings?s=alerts")}${credentialChips(m.credentials)}${deployment?.rules_match === true && deployment?.data_match === true ? "" : engineChip(deployment)}`;
}


function dashboardGo(patch) {
  const q = new URLSearchParams(current.query);
  for (const [key, value] of Object.entries(patch)) { if (value) q.set(key, value); else q.delete(key); }
  location.hash = `#/overview?${q}`;
}


async function homeModel(query) {
  const r = dashboardRange(query);
  const soft = (promise) => promise.catch(() => null);
  const [o, inventory, cur, blocked, health, alerts, ledger, queue, credentials, prev, blockedBy] = await Promise.all([
    gw("overview"), soft(gw("endpoint/inventory")), soft(gw(`activity/analysis?${dashboardScope(r.since, r.until, "")}`)),
    soft(gw(`activity?${dashboardScope(r.since, r.until, "", { decision: "Block", limit: 10 })}`)),
    soft(gw("health")), soft(gw("audit/alerts?limit=1")), soft(gw("policy/ledger")), soft(loadInbox(inboxContext())), soft(gw("ops/credentials")),
    soft(gw(`activity/analysis?${dashboardScope(r.previousSince, r.previousUntil, "", { series_only: "true" })}`)),
    soft(gw(`activity/analysis?${dashboardScope(r.since, r.until, "", { decision: "Block" })}`))]);
  return { r, server: "", o, inventory, cur, blocked, health, alerts, ledger, queue, credentials, prev, blockedBy };
}

// Home: work first (the to-do card and the current state of servers and endpoints), then the chosen period's calls.
ICON.check = '<path d="M20 6 9 17l-5-5"/>';
const HOME_LIVE = (s) => s.lifecycle !== "RETIRED";
function serverStates(m) {
  const servers = (m.o.servers || []).filter(HOME_LIVE);
  const live = servers.filter((s) => s.lifecycle !== "TERMINATING");
  const check = live.filter(serverNeedsAttention).length;
  const stopped = live.filter((s) => !serverNeedsAttention(s) && s.status === "DISABLED").length;
  return { total: servers.length, ok: live.length - check - stopped, check, stopped, ending: servers.length - live.length };
}
function endpointStates(m) {
  if (!m.inventory) return null;
  const agents = (m.inventory.agents || []).filter((a) => a.status !== "revoked");
  const kind = (a) => (a.managed_state === "quarantined" ? "quarantined" : a.managed_state === "pending" ? "pending" : reportState(a) === "fresh" ? "ok" : "silent");
  const n = (key) => agents.filter((a) => kind(a) === key).length;
  return { total: agents.length, ok: n("ok"), silent: n("silent"), quarantined: n("quarantined"), pending: n("pending") };
}

function opsGroup(label, href, state, parts, none) {
  if (!state) return html`<div class="ops-group"><div class="og-head"><a href="${href}">${label}</a></div>${empty("조회 실패", { failed: true })}</div>`;
  return html`<div class="ops-group"><div class="og-head"><a href="${href}">${label}</a>
      ${state.total ? html`<span class="og-n"><b>${state.ok.toLocaleString()}</b> / ${state.total.toLocaleString()}</span>` : ""}</div>
    ${state.total ? html`<div class="og-track" role="img" aria-label="${parts.map((p) => `${p.label} ${p.value}`).join(", ")}">${parts.filter((p) => p.value)
      .map((p) => html`<i class="seg-part ${p.tone}" data-w="${p.value}"></i>`)}</div>
    <div class="og-legend">${parts.map((p) => html`<a class="${p.value ? "" : "zero"}" href="${p.href}"><i class="${p.tone}"></i><span>${p.label}</span><b>${p.value}</b></a>`)}</div>`
      : html`<p class="og-none">${none}</p>`}</div>`;
}

function homeOps(m) {
  const s = serverStates(m), e = endpointStates(m);
  return html`<section class="home-card ops-card" aria-labelledby="h-ops"><header class="hc-head"><h2 id="h-ops">운영 상태</h2></header>
    ${opsGroup("MCP 서버", "#/servers", s, [
      { label: "운영", value: s.ok, tone: "allow", href: "#/servers?t=servers" },
      { label: "점검 필요", value: s.check, tone: "alert", href: "#/servers?t=servers&attention=required" },
      { label: "긴급 중지", value: s.stopped, tone: "block", href: "#/servers?t=servers&f=disabled" },
      { label: "종료 중", value: s.ending, tone: "info", href: "#/servers?t=termination" }], "등록된 서버 없음")}
    ${opsGroup("엔드포인트", "#/endpoints?t=devices", e, e ? [
      { label: "정상", value: e.ok, tone: "allow", href: "#/endpoints?t=devices&normal=1" },
      { label: "보고 이상", value: e.silent, tone: "alert", href: "#/endpoints?t=devices&silent=1" },
      { label: "격리", value: e.quarantined, tone: "block", href: "#/endpoints?t=devices&state=quarantined" },
      { label: "활성화 대기", value: e.pending, tone: "info", href: "#/endpoints?t=devices&state=pending" }] : [], "등록된 엔드포인트 없음")}</section>`;
}

// The period's buckets over the whole chosen range: hours up to two days, days beyond.
function rangeSeries(data, r) {
  const rows = analysisSeries(data, r);
  if (r.length <= 172800000 || data?.bucket !== "hour") return { rows, step: data?.bucket === "day" ? 86400000 : 3600000 };
  const days = new Map();
  for (const b of rows) {
    const d = new Date(b.at); d.setHours(0, 0, 0, 0);
    const day = days.get(d.getTime()) || { at: d.getTime(), label: dayLabel(d), ...Object.fromEntries(DECISIONS.map((k) => [k, 0])) };
    for (const k of DECISIONS) day[k] += b[k] || 0;
    days.set(d.getTime(), day);
  }
  return { rows: [...days.values()], step: 86400000 };
}

function sparkLine(values) {
  const v = values.map((x) => Number(x) || 0);
  if (v.length < 2 || !v.some(Boolean)) return "";
  const w = 96, h = 34, top = Math.max(...v) || 1;
  const pts = v.map((n, i) => [1 + i / (v.length - 1) * (w - 6), h - 3 - n / top * (h - 8)]);
  const line = pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const [lx, ly] = pts.at(-1);
  return raw(`<svg class="hk-spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true"><polygon points="1,${h - 3} ${line} ${lx.toFixed(1)},${h - 3}" fill="currentColor" opacity=".12"/>`
    + `<polyline points="${line}" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/><circle cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="3" fill="currentColor"/></svg>`);
}

function homeKpis(m, series) {
  const cur = dashboardTotals(m.cur), prev = m.prev ? dashboardTotals(m.prev) : null;
  const sum = (t) => DECISIONS.reduce((n, d) => n + (t[d] || 0), 0);
  const calls = sum(cur), before = prev ? sum(prev) : null;
  const span = m.r.key === "custom" ? "직전 기간" : `직전 ${(DASH_RANGES[m.r.key] || ["24시간"])[0]}`;
  const delta = (now, then, risk) => {
    if (then == null) return html`<span class="hk-delta">비교 불가</span>`;
    if (now === then) return html`<span class="hk-delta">${span}과 같음</span>`;
    if (!then) return html`<span class="hk-delta ${risk ? "up" : ""}">${span} 0건</span>`;
    const d = now - then;
    return html`<span class="hk-delta ${d > 0 ? (risk ? "up" : "") : risk ? "down" : ""}">${span} 대비 <b>${d > 0 ? "▲" : "▼"} ${Math.abs(d).toLocaleString()}건</b></span>`;
  };
  const scope = (extra = {}) => dashboardHref("activity", dashboardScope(m.r.since, m.r.until, "", extra));
  const card = (tone, label, value, before, values, href, risk) => html`<a class="home-kpi tone-${tone}${value || !risk ? "" : " zero"}" href="${href}">
    <span class="hk-label">${label}<span aria-hidden="true">›</span></span>
    <span class="hk-value"><b>${m.cur ? value.toLocaleString() : "—"}</b><small>건</small></span>${sparkLine(values)}
    <span class="hk-foot">${m.cur ? delta(value, before, risk) : html`<span class="hk-delta">조회 실패</span>`}${risk && calls ? html`<span class="hk-rate">${(value / calls * 100).toFixed(1)}%</span>` : ""}</span></a>`;
  return html`<div class="home-kpis">
    ${card("info", "도구 호출", calls, before, series.map(sum), scope(), false)}
    ${card("block", "차단", cur.Block || 0, prev ? prev.Block || 0 : null, series.map((b) => b.Block), scope({ decision: "Block" }), true)}
    ${card("alert", "경보", cur.Alert || 0, prev ? prev.Alert || 0 : null, series.map((b) => b.Alert), scope({ decision: "Alert" }), true)}
    ${card("restrict", "제한", cur.Restrict || 0, prev ? prev.Restrict || 0 : null, series.map((b) => b.Restrict), scope({ decision: "Restrict" }), true)}</div>`;
}

function homeRank(m) {
  const rows = (m.blockedBy?.policies || []).filter((p) => !p.other && Number(p.Block) > 0).sort((a, b) => b.Block - a.Block).slice(0, 5);
  const top = rows[0]?.Block || 1;
  const href = (key) => dashboardHref("activity", dashboardScope(m.r.since, m.r.until, "", { decision: "Block", ...(key ? { policy: key, policy_exact: "1" } : {}) }));
  return html`<section class="home-card rank-card" aria-labelledby="h-rank"><header class="hc-head"><h2 id="h-rank">차단 정책 상위 5</h2></header>
    ${!m.blockedBy ? empty("정책 조회 실패", { failed: true }) : rows.length ? html`<ol class="rank">${rows.map((p) => html`<li><a href="${href(p.key)}">
      <span class="rk-name" title="${policyLabel(p.key) || p.key}">${p.key ? policyLabel(p.key) || p.key : "정책 미확인"}</span><b class="rk-n">${Number(p.Block).toLocaleString()}건</b>
      <span class="rk-track"><i data-w="${p.Block}"></i><span data-w="${top - p.Block}"></span></span></a></li>`)}</ol>` : empty("차단 내역 없음")}</section>`;
}

function homeTrend(m, totals) {
  const link = (d) => dashboardHref("activity", dashboardScope(m.r.since, m.r.until, "", { decision: d }));
  return html`<section class="home-card trend-card" aria-labelledby="h-trend"><header class="hc-head"><h2 id="h-trend">차단·경보 추이</h2>
    <span class="hc-legend">${["Block", "Alert"].map((d) => html`<a href="${link(d)}"><i class="${d === "Block" ? "block" : "alert"}"></i>${charts.DECISION_LABEL[d]} <b>${(totals[d] || 0).toLocaleString()}</b>건</a>`)}</span></header>
    ${!m.cur ? empty("추이 조회 실패", { failed: true }) : (totals.Block || 0) + (totals.Alert || 0) ? chartBox("c-home-trend", "차단·경보 추이", "home-trend")
      : empty(Object.values(totals).some(Boolean) ? "차단·경보 없음" : "호출 기록 없음")}</section>`;
}

function homeRecent(m) {
  const rows = [...(m.blocked?.rows || [])].sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, 5);
  const today = new Date().toDateString();
  return html`<section class="home-card recent-card" aria-labelledby="h-recent"><header class="hc-head"><h2 id="h-recent">최근 차단</h2>
    <span class="hc-links"><a href="${dashboardHref("activity", dashboardScope(m.r.since, m.r.until, "", { decision: "Block" }))}">호출 기록 <span aria-hidden="true">›</span></a></span></header>
    ${rows.length ? html`<div class="table-wrap"><table class="data recent-blocks"><thead><tr><th>시각</th><th>사용자</th><th>MCP 서버</th><th>도구</th><th>차단 사유</th></tr></thead><tbody>
    ${rows.map((r) => html`<tr class="clickable" tabindex="0" data-act="decision" data-id="${r.id}">
      <td class="nowrap num-time">${new Date(r.at).toDateString() === today ? when(r.at, { seconds: true }) : when(r.at)}</td><td class="nowrap cut rb-who">${r.who}</td>
      <td class="cut"><b>${r.server_name || r.server}</b></td><td class="cut"><code>${breakName(r.tool)}</code></td><td class="cut">${decisionReason(r)}</td></tr>`)}</tbody></table></div>`
      : empty(m.blocked ? "차단된 호출 없음" : "기록 조회 실패", { failed: !m.blocked })}</section>`;
}

function homeOverview(m, todo) {
  const { rows } = rangeSeries(m.cur, m.r);
  const totals = dashboardTotals(m.cur);
  return html`<div class="home">
    <div class="home-top">${todo}${homeOps(m)}</div>
    <section class="home-calls" aria-labelledby="h-calls">
      <div class="home-section-head"><h2 id="h-calls">호출 현황</h2><span class="period">${koPeriod(m.r.since, null)}</span>
        <div class="seg" role="group" aria-label="기간">${Object.entries(DASH_RANGES).map(([k, [label]]) => html`<button class="seg-btn" type="button" data-act="dash-range" data-range="${k}" aria-pressed="${String(m.r.key === k)}">${label}</button>`)}</div></div>
      ${homeKpis(m, rows)}
      <div class="home-mid">${homeTrend(m, totals)}${homeRank(m)}</div>
      ${homeRecent(m)}</section></div>`;
}

function homeCharts(m) {
  const { r } = m;
  const { rows, step } = rangeSeries(m.cur, r);
  const go = (href) => { location.hash = href; };
  return {
    "c-home-trend": () => charts.trend(rows.map((b) => b.label),
      ["Block", "Alert"].map((d) => ({ name: charts.DECISION_LABEL[d], color: charts.color(d), data: rows.map((b) => b[d] || 0) })),
      { onClick: (p) => {
        const b = rows[p.dataIndex], decision = decisionOf(p.seriesName);
        const since = new Date(Math.max(b?.at, r.since.getTime())), until = new Date(Math.min(b?.at + step, r.until.getTime()));
        if (b) go(dashboardHref("activity", dashboardScope(r.since, r.until, "", { since: since.toISOString(), until: until.toISOString(), ...(decision ? { decision } : {}) })));
      } }),
  };
}

ROUTES.overview = async (arg, tab, query = new URLSearchParams()) => {
  const m = await homeModel(query);
  policyLedger = m.ledger?.policies || policyLedger;
  organizationPolicies = m.ledger?.organization?.policies || organizationPolicies;
  feed.rows = mergeRows([], m.blocked?.rows || []);
  const inbox = await inboxRoute(inboxContext(), query, m.queue);
  const todo = inboxCard(inboxContext(), m.queue);
  return {
    html: page({
      head: head("홈", { status: html`${dashboardStatus(m)}${inbox.status}`,
        actions: html`<span class="home-clock">${koClock()} 기준</span><button class="btn sm" type="button" data-act="dash-refresh">${icon("refresh")}<span>새로고침</span></button>` }),
      active: tab === "todo" || (tab !== "status" && (query.has("f") || query.has("open") || query.get("view") === "history")) ? "todo" : "status",
      tabs: [
        { key: "status", label: "개요", body: homeOverview(m, todo) },
        { key: "todo", label: "처리할 일", n: inbox.total, hot: inbox.total > 0, body: inbox.html },
      ],
    }),
    charts: homeCharts(m),
    after: () => {
      startDashboardRefresh();
      if (inbox.open) {
        const next = new URLSearchParams(current.query);
        next.delete("open");
        current.query = next;
        history.replaceState(history.state, "", routeHash(next));
        ACTIONS["inbox-open"]({ dataset: { key: inbox.open } });
      }
      if (arg) showApproval(arg);
    },
  };
};

const FEED_FILTERS = ["decision", "server", "since", "until", "execution", "person", "endpoint", "policy", "policy_exact", "event_kind", "principal", "trace_id", "before", "source"];
let auditExportPage = null;
async function exportCallEvidence(next = false) {
  if (!viewer.admin) return;
  const key = feedQuery().toString();
  if (next && (!auditExportPage || auditExportPage.key !== key)) return;
  const q = feedQuery({ view: "calls", limit: 500 });
  if (next) q.set("before", auditExportPage.before);
  const result = await gw(`audit/export?${q}`);
  lastDocument = result;
  ACTIONS["save-json"]({ dataset: { name: "mcp-audit-evidence.json" } });
  auditExportPage = result.payload.has_more ? { key, before: result.payload.next_before } : null;
  if (current.page === "activity" && key === feedQuery().toString()) {
    const button = $("#audit-export-next");
    if (button) button.hidden = !auditExportPage;
  }
  const intact = result.payload.verification.intact;
  toast([`${result.manifest.count}건 내보냄`, result.payload.has_more ? "다음 페이지 있음" : "", intact ? "무결성 정상" : "무결성 손상"].filter(Boolean).join(" / "), !intact);
}
const FEED_PAGE_SIZE = 50;
let feedDefaultSince = "";
const defaultFeedFilters = () => {
  feedDefaultSince = new Date(Date.now() - 86400000).toISOString();
  return { ...Object.fromEntries(FEED_FILTERS.map((key) => [key, ""])), since: feedDefaultSince, event_kind: "tools/call" };
};
const feedFiltered = () => !!feed.query || Object.entries(feed.filters).some(([key, value]) => value
  && !(key === "event_kind" && value === "tools/call") && !(key === "since" && value === feedDefaultSince));
const feed = { rows: [], pending: [], cursor: 0, filters: defaultFeedFilters(), query: "",
  live: true, servers: [], lastOk: 0, failing: false, gen: 0, page: 1, pageSize: FEED_PAGE_SIZE,
  total: 0, filteredTotal: 0, highlight: [], analysis: null, analysisKey: "", analysisAt: 0 };
let liveTimer = null;
function stopLive() { clearInterval(liveTimer); liveTimer = null; feed.gen += 1; }
const feedQuery = (extra) => new URLSearchParams({ ...Object.fromEntries(Object.entries(feed.filters).filter(([, v]) => v)
  .map(([key, value]) => [key,
    ["since", "until"].includes(key) ? new Date(value).toISOString() : value])),
  ...(feed.query ? { q: feed.query } : {}), ...extra });
function analysisEndpoints(data) {
  const rows = data?.endpoints || [];
  return rows.length ? html`<table class="data"><thead><tr><th>엔드포인트</th><th class="num">호출 수</th><th>판정 분포</th><th>마지막 호출</th></tr></thead><tbody>
    ${rows.map((row) => html`<tr><td>${row.other ? "기타" : row.key ? entityRef(row.key) : chip("outline", "엔드포인트 미확인")}</td><td class="num">${row.total}</td>
      <td><div class="row-actions">${DECISIONS.filter((d) => row[d] > 0).map((d) => html`<span class="pair">${chip(...DECISION[d])}<b>${row[d]}</b></span>`)}</div></td>
      <td class="small">${when(row.last_call)}</td></tr>`)}</tbody></table>` : empty("조건에 맞는 호출 없음");
}
function renderAnalysisDetails() {
  const endpoints = $("#analysis-endpoints");
  if (endpoints) endpoints.innerHTML = String(analysisEndpoints(feed.analysis));
}

function rememberFeed() {
  const q = new URLSearchParams(current.query);
  for (const key of FEED_FILTERS) q.set(key, ["since", "until"].includes(key) && feed.filters[key]
    ? new Date(feed.filters[key]).toISOString() : feed.filters[key]);
  if (feed.filters.since === feedDefaultSince) q.delete("since");
  q.set("q", feed.query);
  q.set("page", feed.page);
  current.query = q; history.replaceState(history.state, "", routeHash(q));
}

function renderFeedStatus() {
  const status = $("#feed-status");
  if (!status) return;
  const start = feed.rows.length ? (feed.page - 1) * feed.pageSize + 1 : 0;
  const end = feed.rows.length ? start + feed.rows.length - 1 : 0;
  status.textContent = `조회 ${feed.filteredTotal}건 · ${start}–${end}`;
  const stamp = $("#analysis-updated-time");
  if (stamp && analysisStale(feed.filteredTotal, feed.analysis)) stamp.textContent = "갱신 중";
  $("#feed-live-state").textContent = feed.failing ? "갱신 실패" : feed.live ? "실시간" : "일시정지";
  $("#feed-live-time").textContent = feed.lastOk ? koClock(new Date(feed.lastOk)) : "연결 중";
  $("#feed-dot").className = `dot ${feed.failing ? "bad" : feed.live ? "on" : "paused"}`;
  const note = $("#feed-empty");
  if (note) {
    note.hidden = feed.rows.length > 0;
    note.innerHTML = String(html`${empty("호출 없음", { failed: feed.failing, filtered: feedFiltered() })}
      ${!feed.failing && feedFiltered() ? html`<button class="btn sm" type="button" data-act="feed-reset">조건 초기화</button>` : ""}`);
  }
}

// The API buckets in Korean time and sends the wall-clock time without an offset.
const kstTime = (at) => new Date(typeof at === "string" && !/(Z|[+-]\d\d:?\d\d)$/.test(at) ? `${at}+09:00` : at).getTime();
function analysisSeries(data, range = null) {
  const occupied = new Map();
  for (const row of data?.series || []) {
    const key = kstTime(row.at);
    if (!occupied.has(key)) occupied.set(key, Object.fromEntries(DECISIONS.map((decision) => [decision, 0])));
    if (DECISIONS.includes(row.decision)) occupied.get(key)[row.decision] = Number(row.n) || 0;
  }
  const series = [];
  const times = [...occupied.keys()].sort((a, b) => a - b);
  if (times.length) {
    let first = times[0], end = times[times.length - 1];
    const step = data.bucket === "day" ? 86400000 : 3600000;
    if (range && data.bucket !== "month") {
      while (first > range.since.getTime()) first -= step;
      while (end + step <= range.until.getTime()) end += step;
    }
    const cursor = new Date(first);
    while (cursor.getTime() <= end) {
      const at = cursor.getTime();
      const label = data.bucket === "hour" ? `${dayLabel(cursor)} ${pad(cursor.getHours())}${lang() === "en" ? ":00" : "시"}`
        : data.bucket === "day" ? `${cursor.getFullYear()}-${pad(cursor.getMonth() + 1)}-${pad(cursor.getDate())}`
          : `${cursor.getFullYear()}-${pad(cursor.getMonth() + 1)}`;
      series.push({ label, at, ...(occupied.get(at) || Object.fromEntries(DECISIONS.map((decision) => [decision, 0]))) });
      if (data.bucket === "month") cursor.setMonth(cursor.getMonth() + 1);
      else cursor.setTime(cursor.getTime() + (data.bucket === "day" ? 86400000 : 3600000));
    }
  }
  return series;
}

function feedCharts() {
  const data = feed.analysis || { series: [], hours: [], responses: [], harnesses: [], servers: [], people: [] };
  return {
    "c-by-server": () => charts.decisionColumns(data.servers.map((x) => x.key), data.servers, { horizontal: true, grouped: true }),
    ...(viewer.admin ? { "c-by-person": () => charts.decisionColumns(data.people.map((x) => x.key), data.people, { horizontal: true, grouped: true }) } : {}),
    "c-by-response": () => charts.donut(Object.entries(RESPONSE).map(([k, [tone, label]]) => ({ name: label,
      value: Number(data.responses.find((row) => row.response === k)?.n) || 0, color: charts.color(TONE_DECISION[tone]) })).filter((g) => g.value)),
    ...(viewer.admin ? {
      "c-policy-outcomes": () => charts.stacked((data.policies || []).map((p) => p.other ? "기타" : p.key ? policyLabel(p.key) : "—"),
        ["Block", "Alert"].map((d) => ({ name: DECISION[d][1], color: charts.color(d), data: (data.policies || []).map((p) => p[d] || 0) })), { horizontal: true, grouped: true }),
    } : {}),
  };
}

function applyFeedFilters(values) {
  Object.assign(feed.filters, values);
  feed.page = 1;
  rememberFeed();
  reload();
}

function renderFeed(newIds = []) {
  const body = $("#feed");
  if (!body) return;
  const focused = document.activeElement?.closest?.("#feed tr")?.dataset.id;
  body.innerHTML = String(html`${feed.rows.map(callRow)}`);
  const fresh = new Set(newIds.map(String));
  for (const row of body.querySelectorAll("tr[data-id]")) row.classList.toggle("new-call", fresh.has(row.dataset.id));
  if (focused) $(`#feed tr[data-id="${CSS.escape(focused)}"]`)?.focus();
  const pages = Math.max(1, Math.ceil(feed.filteredTotal / feed.pageSize));
  for (const pager of document.querySelectorAll("[data-feed-pager]")) pager.innerHTML = String(html`<button class="pager-button" type="button" data-act="feed-page" data-page="${feed.page - 1}" aria-label="이전 페이지" title="이전 페이지" ${feed.page <= 1 ? raw("disabled") : ""}>‹</button>
    <span>${feed.page} / ${pages}</span>
    <button class="pager-button" type="button" data-act="feed-page" data-page="${feed.page + 1}" aria-label="다음 페이지" title="다음 페이지" ${feed.page >= pages ? raw("disabled") : ""}>›</button>`);
  for (const [id, build] of Object.entries(feedCharts())) charts.redraw(id, build);
  renderFeedStatus();
}

function refreshStaleAnalysis() {
  if (feed.analysisBusy || !$("#analysis-total") || !analysisStale(feed.filteredTotal, feed.analysis)) return;
  feed.analysisBusy = true;
  Promise.resolve(ACTIONS["analysis-refresh"]()).catch(() => {}).finally(() => { feed.analysisBusy = false; renderFeedStatus(); });
}

function startLive() {
  stopLive();
  const gen = feed.gen;
  liveTimer = setInterval(async () => {
    if (document.hidden) return;
    try {
      const data = await gw(`activity?${feedQuery({ after: feed.cursor, limit: 100 })}`);
      if (gen !== feed.gen) return;
      feed.cursor = Math.max(feed.cursor, data.cursor || 0);
      feed.lastOk = Date.now();
      feed.failing = false;
      if (feed.live && feed.page === 1 && data.rows.length) {
        const existing = new Set(feed.rows.map((row) => String(row.id)));
        const fresh = data.rows.filter((row) => !existing.has(String(row.id)));
        if (fresh.length) {
          feed.rows = mergeRows(feed.rows, data.rows, feed.pageSize);
          feed.filteredTotal += fresh.length;
          if (!feed.query && !Object.values(feed.filters).some(Boolean)) feed.total += fresh.length;
          renderFeed(fresh.map((row) => row.id));
          refreshStaleAnalysis();
        } else renderFeedStatus();
      } else {
        feed.pending = mergeRows(feed.pending, data.rows);
        renderFeedStatus();
      }
    } catch {
      if (gen === feed.gen) { feed.failing = true; renderFeedStatus(); }
    }
  }, 5000);
}

const nextCell = (r) => {
  const next = nextStep(r, decisionReason(r));
  if (next.kind === "none") return html`<span class="muted">—</span>`;
  const action = next.href ? html`<a class="btn sm" href="${next.href}">${next.label}</a>` : html`<button class="btn sm" type="button" data-act="decision" data-id="${r.id}">${next.label}</button>`;
  return html`<span class="next-text">${next.text}</span>${action}`;
};
const callRow = (r) => {
  const run = executionView(r);
  if (viewer.admin) {
    return html`<tr class="clickable tone-${(DECISION[r.decision] || ["none"])[0]}" tabindex="0" data-act="decision" data-id="${r.id}">
    <td class="nowrap">${when(r.at, { seconds: true })}</td>
    <td class="cut"><b>${r.who}</b>${r.workstation ? html`<span class="sub mono">${r.workstation}</span>` : ""}</td>
    <td><b>${r.server_name || r.server}</b><span class="sub mono">${breakName(r.tool)}</span></td>
    <td>${decisionChip(r.decision)}${r.invalid ? chip("outline", "무효 처리") : ""}${run.unknown ? html`${chip(run.tone, html`<span aria-hidden="true">!</span> ${run.label}`)}<a class="sub" href="#/inbox?f=execution">실행 확인</a>` : ""}
      ${["Block", "Alert", "Approval"].includes(r.decision) && r.policy_id ? html`<span class="sub">${decisionReason(r)}</span>` : ""}${basisMini(ruleBasis(r.policy_id))}</td>
    <td class="chev" aria-hidden="true">›</td></tr>`;
  }
  return html`<tr class="clickable tone-${(DECISION[r.decision] || ["none"])[0]}" tabindex="0" data-act="decision" data-id="${r.id}">
    <td class="nowrap">${when(r.at, { seconds: true })}</td><td>${decisionChip(r.decision, { inColumn: true })}${r.invalid ? chip("outline", "무효 처리") : ""}${basisMini(ruleBasis(r.policy_id))}</td>
    <td><b>${r.server_name || r.server}</b><span class="sub mono">${breakName(r.tool)}</span></td><td>${nextCell(r)}</td>
    <td class="nowrap">${chip(run.tone, run.unknown ? html`<span aria-hidden="true">!</span> ${run.label}` : run.label)}</td><td class="chev" aria-hidden="true">›</td></tr>`;
};
const callTable = (rows, id = "") => html`<table class="data rows-32 calls"><thead>${viewer.admin
  ? html`<tr><th>시각</th><th>사용자 · 엔드포인트</th><th class="col-tool">MCP · 도구</th><th>결과</th><th></th></tr>`
  : html`<tr><th>시각</th><th>판정</th><th class="col-tool">MCP · 도구</th><th class="col-next">사유 · 다음 조치</th><th>실행</th><th></th></tr>`}</thead><tbody ${id ? raw(`id="${id}"`) : ""}>${rows.map(callRow)}</tbody></table>`;

ROUTES.activity = async (arg, tab, query) => {
  for (const key of FEED_FILTERS) feed.filters[key] = query.get(key) || "";
  if (!query.has("since")) feed.filters.since = defaultFeedFilters().since;
  if (!query.has("event_kind")) feed.filters.event_kind = feed.filters.execution === "connection-denied" ? "mcp-connection" : "tools/call";
  feed.query = query.get("q") || "";
  feed.page = Math.max(1, Number(query.get("page")) || 1);
  const analysisKey = feedQuery({}).toString();
  const [data, analysis] = await Promise.all([
    gw(`activity?${feedQuery({ limit: FEED_PAGE_SIZE, page: feed.page })}`),
    feed.analysis && feed.analysisKey === analysisKey && Date.now() - feed.analysisAt < 30000
      ? Promise.resolve(feed.analysis) : gw(`activity/analysis?${analysisKey}`),
  ]);
  feed.rows = mergeRows([], data.rows);
  feed.pending = [];
  feed.cursor = data.cursor;
  feed.page = data.page || feed.page;
  feed.pageSize = data.page_size || FEED_PAGE_SIZE;
  feed.total = data.total || 0;
  feed.filteredTotal = data.filtered_total || 0;
  feed.analysis = analysis;
  feed.analysisKey = analysisKey;
  feed.analysisAt = Date.now();
  feed.lastOk = Date.now();
  feed.failing = false;
  if (viewer.admin && !feed.servers.length) feed.servers = (await gw("registry")).servers.map((s) => s.id);
  const alertQuery = new URLSearchParams({ limit: "200", ...(tab === "alerts" ? Object.fromEntries([...query].filter(([k, v]) => ["hours", "before"].includes(k) && v)) : {}) });
  const [toolData, ledger, siem, alertData, incidentData, retention, recipients] = viewer.admin ? await Promise.all([gw("endpoint/tool-events?limit=100").catch(() => null),
    gw("policy/ledger").catch(() => null), gw("audit/siem").catch(() => null), gw(`audit/alerts?${alertQuery}`).catch(() => null),
    gw("audit/incidents").catch(() => null), gw("audit/retention").catch(() => null), gw("ops/alert-recipients").catch(() => null)]) : [null, null, null, null, null, null, null];
  if (ledger) { policyLedger = ledger.policies || []; organizationPolicies = ledger.organization?.policies || organizationPolicies; }
  loadedAlerts = alertData?.alerts || [];
  const servers = viewer.admin ? feed.servers : [...new Set(feed.rows.map((r) => r.server))].sort();
  const option = (value, label, cur) => html`<option value="${value}" ${value === cur ? raw("selected") : ""}>${label}</option>`;
  const f = feed.filters;
  const advancedOpen = ["event_kind", "execution", "person", "endpoint", "policy", "principal", "trace_id", "before", "source"].some((key) => f[key] && !(key === "event_kind" && f[key] === "tools/call"));
  const span = f.since ? Date.now() - Date.parse(f.since) : null;
  const preset = !f.since && !f.until ? "0" : f.until ? "custom" : ["24", "168", "720"].find((h) => Math.abs(span - Number(h) * 3600000) < 900000) || "custom";
  const presets = [["24", "24시간"], ["168", "7일"], ["720", "30일"], ["0", "전체"]];
  const endpointRoute = viewer.admin && (query.get("route") === "endpoint" || tab === "tools");
  const routeSelect = viewer.admin ? html`<label>경로<select data-act-change="feed-route" aria-label="경로">${option("gateway", "게이트웨이", endpointRoute ? "endpoint" : "gateway")}${option("endpoint", "엔드포인트 관찰", endpointRoute ? "endpoint" : "gateway")}</select></label>` : "";
  const filtersFor = (lead) => html`<div class="filters filters-compact">${lead}
            <div class="seg" role="group" aria-label="기간">${presets.map(([h, label]) => html`<button class="seg-btn" type="button" data-act="feed-window" data-hours="${h}" aria-pressed="${String(preset === h)}">${label}</button>`)}<button class="seg-btn" type="button" data-act="feed-custom" aria-pressed="${String(preset === "custom")}">직접</button></div>
            <span class="muted period">${koPeriod(f.since, f.until)}</span>
            <label class="grow">검색<input data-feed-search type="search" maxlength="120" value="${feed.query}" placeholder="${viewer.admin ? "사용자, 엔드포인트, 도구, 정책" : "서버, 도구, 사유"}" aria-label="호출 검색" /></label>
            <label>판정<select data-filter="decision" aria-label="판정">${option("", "모든 판정", f.decision)}
              ${Object.entries(DECISION).map(([k, [, label]]) => option(k, label, f.decision))}</select></label>
            <label>MCP 서버<select data-filter="server" aria-label="서버">${option("", "모든 서버", f.server)}${servers.map((s) => option(s, s, f.server))}</select></label>
            <div class="feed-custom" ${preset === "custom" ? "" : raw("hidden")}>
              <label>시작<input data-filter="since" data-ko="1" type="text" inputmode="numeric" placeholder="2026.11.13 18:28" value="${koInput(f.since)}" aria-label="조회 시작 시각" /></label>
              <label>종료<input data-filter="until" data-ko="1" type="text" inputmode="numeric" placeholder="현재" value="${koInput(f.until)}" aria-label="조회 종료 시각" /></label></div>
            <details class="feed-advanced" ${advancedOpen ? raw("open") : ""}><summary>상세 필터</summary><div class="advanced-filters">
              <label>호출 유형<select data-filter="event_kind" aria-label="호출 유형">${option("tools/call", "도구 호출", f.event_kind)}${option("mcp-connection", "MCP 연결", f.event_kind)}${option("", "전체", f.event_kind)}</select></label>
              ${viewer.admin ? html`<label>호출 출처<select data-filter="source" aria-label="호출 출처">${option("", "모든 호출", f.source)}${option("business", "업무 호출만", f.source)}${option("check", "종료 점검만", f.source)}</select></label>` : ""}
              <label>실행 결과<select data-filter="execution" aria-label="실행 결과">${option("", "모든 실행 결과", f.execution)}${option("executed", "실행됨", f.execution)}${option("not-sent", "실행 안 됨", f.execution)}${option("unknown", "미확인", f.execution)}${option("withheld", "응답 보류", f.execution)}${option("connection-denied", "연결 거부", f.execution)}</select></label>
              ${viewer.admin ? html`<label>사용자<input data-filter="person" type="search" maxlength="150" placeholder="이름 또는 계정" value="${f.person}" aria-label="사용자" /></label><label>사용자 ID<input data-filter="principal" type="search" maxlength="150" value="${f.principal}" aria-label="사용자 ID" /></label>
              <label>엔드포인트<input data-filter="endpoint" type="search" maxlength="200" placeholder="엔드포인트 ID" value="${f.endpoint}" aria-label="엔드포인트" /></label>
              <label>정책<input data-filter="policy" type="search" maxlength="150" placeholder="정책 ID" value="${f.policy}" aria-label="정책" /></label>
              <label>추적 ID<input data-filter="trace_id" type="search" maxlength="128" value="${f.trace_id}" aria-label="추적 ID" /></label>` : ""}
              ${f.before ? html`<label>기록 번호 상한<input data-filter="before" type="number" min="0" step="1" value="${f.before}" aria-label="기록 번호 상한" /></label>` : ""}
            </div></details>
          </div>`;
  const filters = filtersFor(routeSelect);
  return {
    html: page({
      head: head(viewer.admin ? "호출·감사" : "내 호출", { status: viewer.admin ? html`<a href="#/activity?t=audit">${siemChip(siem)}</a>${deliveryChip(alertData?.delivery)}` : "" }),
      active: tab === "incidents" ? "audit" : tab === "tools" ? "live" : tab || "live",
      tabs: [
        { key: "live", label: viewer.admin ? "호출" : "호출 기록", body: endpointRoute
          ? html`<section class="panel feed-panels"><div class="filters filters-compact">${routeSelect}</div></section>${endpointCallsPanel(toolData)}`
          : html`<section class="panel feed-panels">${filters}</section><div class="feed-toolbar">
          <span class="live"><span class="dot" id="feed-dot"></span><span id="feed-live-state"></span><span aria-hidden="true">|</span><span id="feed-live-time"></span>
            <button class="feed-live-toggle" type="button" data-act="live" aria-pressed="${String(!feed.live)}" aria-label="${feed.live ? "일시정지" : "실시간 재개"}" title="${feed.live ? "일시정지" : "실시간 재개"}">${icon(feed.live ? "pause" : "play")}</button></span>
          <span class="feed-count"><span id="feed-status"></span></span>
        </div>
        <section class="panel feed-panels"><div class="body flush"><div class="pager" data-feed-pager></div>${callTable([], "feed")}<div id="feed-empty" hidden></div><div class="pager" id="feed-pager" data-feed-pager></div></div></section>` },
        ...(viewer.admin ? [{ key: "alerts", label: "경보", n: alertData ? freshAlertGroups(alertData.alerts) : undefined, hot: alertData ? freshAlertGroups(alertData.alerts) > 0 : false, body: alertsTab(alertData, query, recipients) }] : []),
        { key: "stats", label: "분석", body: html`<section class="panel feed-panels">${filtersFor("")}</section><div class="feed-toolbar analysis-toolbar">
          <span class="analysis-total" id="analysis-total">전체 ${analysis.total ?? 0}건</span>
          <span class="analysis-updated">갱신 시각 <span id="analysis-updated-time">${koClock()}</span></span>
          <button class="analysis-refresh" type="button" data-act="analysis-refresh" aria-label="분석 새로고침" title="분석 새로고침">${icon("refresh")}</button>
        </div><div class="stack">
          ${viewer.admin ? panel("정책별 차단 및 경보", chartBox("c-policy-outcomes", "정책별 차단 및 경보 건수", "lg")) : ""}
          ${panel("서버별 호출 판정", chartBox("c-by-server", "전체 호출의 서버별 판정"))}
          ${viewer.admin ? html`${panel("엔드포인트별 호출", html`<div id="analysis-endpoints">${analysisEndpoints(analysis)}</div>`, { flush: true })}
            ${panel("사용자별 호출 판정", chartBox("c-by-person", "전체 호출의 사용자별 판정", "lg"))}` : ""}
          ${panel("응답 처리", chartBox("c-by-response", "전체 호출의 응답 처리 비율", "sm"))}</div>` },
        ...(viewer.admin ? [{ key: "audit", label: "감사 증빙", body: auditTab(retention, incidentData) }] : []),
      ],
    }),
    charts: feedCharts(),
    after: () => { if (endpointRoute) { stopLive(); return; } const highlighted = feed.highlight; feed.highlight = []; renderFeed(highlighted); startLive(); },
  };
};

function timingView(timings) {
  const { rows, total } = timingRows(timings);
  if (!rows.length) return empty("측정 없음");
  return html`<table class="data"><thead><tr><th>구간</th><th class="num">시간</th><th class="num">비율</th></tr></thead><tbody>
    ${rows.map((r) => html`<tr><td>${r.label}</td><td class="num">${msText(r.ms)}</td><td class="num">${r.share == null ? "—" : `${r.share}%`}</td></tr>`)}
    <tr><td><b>전체</b></td><td class="num"><b>${msText(total)}</b></td><td class="num"></td></tr></tbody></table>`;
}

const MCP_EVIDENCE_LABEL = { confirmed: "MCP 응답 확인", suspected: "MCP로 추정", unknown: "MCP 여부 미확인" };
function relatedBody(related) {
  if (!related) return empty("확인 불가");
  if (!related.records.length) return empty("연관 기록 없음");
  const evidence = (x) => (x.link_basis || []).map((key) => ({ request_id: "요청 ID", trace_id: "추적 ID",
    decision_id: "판정 ID", same_endpoint: "같은 엔드포인트", same_principal: "같은 주체", time_window: "시간 창",
    same_server: "같은 서버", dispatch_interval: "호출 실행 구간" })[key] || key).join(" · ");
  const state = { pending: "대기", resolved: "확정", uncertain: "미확인", confirmed_executed: "실행 확인", confirmed_not_executed: "미실행 확인" };
  const egressState = { connected: "연결 확인", blocked: "프록시에서 차단", connect_failed: "연결 실패" };
  const identifier = (x) => x.kind === "decision" ? `판정 ${x.id} · 추적 ID ${x.trace_id || "—"}`
    : x.kind === "dispatch-intent" ? `요청 ID ${x.request_id}` : `${x.kind === "os-event" ? "이벤트" : "기록"} ${x.id}`;
  return html`<table class="data"><thead><tr><th>시각</th><th>종류</th><th>ID</th><th>내용</th><th>상태</th><th>연관 근거</th></tr></thead><tbody>
    ${related.records.map((x) => html`<tr><td class="small nowrap">${when(x.at, { seconds: true })}</td><td>${chip("outline", RECORD_KIND[x.kind] || x.kind)}</td>
      <td class="small"><code>${identifier(x)}</code></td>
      <td class="small">${x.kind === "decision" ? html`${decisionChip(x.decision)} <code>${x.title}</code>` : html`${x.denial_class ? chip(...denialClass(x.denial_class)) : ""} ${x.title || "—"}`}</td>
      <td class="small">${x.kind === "server-egress" ? egressState[x.state] || "—" : x.kind === "dispatch-intent" ? state[x.state] || "—" : x.policy_id || "—"}</td>
      <td class="small">${evidence(x)} · ${x.link_strength === "exact" ? "정확 연결" : "보조 근거"}</td></tr>`)}
    </tbody></table><span class="small muted">±${Math.round(related.window_seconds / 60)}분</span>`;
}

function decisionAction(r) {
  if (!["Block", "Alert", "Approval"].includes(r.decision)) return "";
  const consent = /CONSENT/.test(r.policy_id || "");
  const ownConsent = consent && (!viewer.admin || r.principal === viewer.principal);
  const href = ownConsent ? `#/my?${new URLSearchParams({ t: "consent", server: r.server || r.server_id || "", tool: r.tool || r.tool_name || "" })}`
    : /SHADOW/.test(r.policy_id || "") ? shadowLink(r.device_id || r.evidence?.endpoint_id, r.evidence?.record_kind, r.evidence?.record_id) : "";
  const stop = viewer.admin && !r.invalid && r.decision === "Block" && r.principal && r.principal !== viewer.principal
    && ["employee", "partner"].includes(r.role);
  const serverHref = viewer.admin && r.server_name ? `#/servers/${encodeURIComponent(r.server)}` : "";
  const grantable = viewer.admin && !r.invalid && r.decision === "Block" && r.policy_id === "POL-E-17" && r.user_id && r.server && r.tool;
  const personHref = viewer.admin && r.user_id && r.principal !== viewer.principal ? `#/people?${new URLSearchParams({ t: "accounts", detail_kind: "person", detail_id: r.user_id })}` : "";
  return kv([["사유", r.reason || policyLabel(r.policy_id) || "—"],
    ["실행", r.outcome_axes?.execution || (r.executed ? "실행됨" : r.attempted ? "실행 미확인" : "실행 안 함")],
    ["조치", href || stop || serverHref || grantable || personHref ? html`<div class="row-actions">
      ${grantable ? html`<button class="btn sm" data-act="exception-grant" data-user="${r.user_id}" data-who="${r.who}" data-server="${r.server}" data-tool="${r.tool}">시한부 예외</button>` : ""}
      ${href ? html`<a class="btn sm" href="${href}">${ownConsent ? "도구 이용 동의" : "미등록 MCP 보기"}</a>` : ""}
      ${stop ? html`<button class="btn sm danger" data-act="account-stop" data-principal="${r.principal}" data-decision="${r.id}">계정 중지</button>` : ""}
      ${personHref ? html`<a class="btn sm" href="${personHref}">사용자 상세</a>` : ""}
      ${serverHref ? html`<a class="btn sm" href="${serverHref}">MCP 서버 보기</a>` : ""}
    </div>` : ""]]);
}

async function showDecision(id) {
  const seq = routeSeq, detail = ++detailSeq;
  const r = feed.rows.find((row) => String(row.id) === String(id))
    || (await gw(`activity?decision_id=${encodeURIComponent(id)}&limit=1`).catch(() => ({ rows: [] }))).rows?.[0];
  if (seq !== routeSeq || detail !== detailSeq) return;
  if (!r) { toast("호출 기록을 찾을 수 없습니다.", true); return; }
  if (seq !== routeSeq || detail !== detailSeq) return;
  rememberDetail(r.id);
  const [related, device] = viewer.admin ? await Promise.all([
    gw(`endpoint/correlation?decision_id=${encodeURIComponent(r.id)}`).catch(() => null),
    r.device_id ? planes().then((p) => p?.devices.find((d) => d.endpoint_id === r.device_id)).catch(() => null) : null]) : [null, null];
  const conflictChip = (c) => chip((DECISION[c.decision] || [""])[0], `${(DECISION[c.decision] || [, c.decision])[1]} ${c.policy_id}`);
  if (seq !== routeSeq || detail !== detailSeq) return;
  openDrawer(`호출 #${r.id}`, html`<div class="drawer-summary"><span class="tool">${r.server_name || r.server} · ${r.tool}</span>
    ${decisionChip(r.decision)}${r.invalid ? chip("outline", "무효 처리") : ""}<span class="muted small">${koStamp(r.at, { seconds: true, full: true })}</span>${viewer.admin ? html`<button class="btn" data-act="audit-event" data-id="${r.id}">감사 증빙</button>` : ""}</div>
    ${basisPanel(ruleBasis(r.policy_id), { tone: (DECISION[r.decision] || [""])[0], rule: r.policy_id })}${decisionAction(r)}${outcomeChips(r.outcome_axes)}`, [
    { key: "flow", label: "요약", body: pipeline(r, device) },
    { key: "policy", label: "판정", body: html`
      <div class="decision-reason"><span>판정 사유</span><p>${r.reason || "—"}</p>${String(r.policy_id || "").startsWith("MCP-SHADOW-")
        ? html`<a href="${shadowLink(r.device_id)}">미등록 MCP 보기</a>` : ""}</div>${kv([
        ["적용 정책", policyLabel(r.policy_id)],
        ["실행 권한 위반", (r.pac_failures || []).length ? html`${r.pac_failures.map((x) => chip("block", x))}` : "없음"],
        ["함께 적용된 정책", (r.conflicts || []).length ? html`${r.conflicts.map(conflictChip)}` : "없음"],
        ["행위", r.action_ko || ACTION[r.action] || "—"], ["데이터 등급", r.data_class_ko], ["분류 근거", r.summary],
        ["개인정보", privacyText(r.privacy_types)], ["연쇄 탐지", (r.sequence_flags || []).join(", ")],
        ["무효 처리", r.invalid ? `${r.invalid.reason} · ${r.invalid.by} · ${when(r.invalid.at)}` : ""],
        ["적용된 예외", r.exception_id ? html`<a href="#/policy?t=exceptions">시한부 예외로 실행됨</a>` : ""],
        ["승인 요청", r.approval_id], ["집행 모드", r.enforcement === "monitor" ? "관찰" : r.enforcement === "enforce" ? "집행" : r.enforcement],
        ["관찰 판정", r.would_decision ? (DECISION[r.would_decision]?.[1] || r.would_decision) : ""]])}` },
    { key: "call", label: "요청", body: kv([
      ["사용자", r.who], ["현재 조직", r.department],
      ["역할", ROLE[r.role] || r.role],
      // Names first, internal identifiers beneath (QA-DEMO-004).
      ["엔드포인트", device?.hostname ? html`${device.hostname}<span class="sub mono">${r.workstation}</span>` : r.workstation],
      ["하네스", r.harness ? harnessLabel(r.harness) : r.agent],
      ["이벤트", r.event_kind === "mcp-connection" ? "연결 거부" : ""],
      ["MCP 서버", r.server_name && r.server_name !== r.server ? html`${r.server_name}<span class="sub mono">${r.server}</span>` : r.server], ["도구", html`<code>${r.tool}</code>`], ["대상", r.target ? html`<code>${r.target}</code>` : ""]]) },
    { key: "execution", label: "실행 결과", body: html`${outcomeChips(r.outcome_axes)}${kv([
      ["MCP 서버 전송", r.attempted ? "시도" : "전송 안 함"],
      ["도구 실행", r.executed ? "실행됨" : r.attempted ? "실행 미확인" : "실행 안 함"],
      ["응답 처리", RESPONSE[r.response]?.[1] || r.response || "—"],
      ["응답 크기", r.response_bytes != null ? `${r.response_bytes} 바이트` : ""],
      ["응답 형식", (r.response_types || []).join(", ")],
      ["마스킹 항목", (r.masked_types || []).join(", ")],
      ["오류", r.error]])}<details><summary>자세히</summary>${kv([
      ["응답 해시", r.response_sha256 ? html`<code>${r.response_sha256}</code>` : ""],
      ["감사 해시", r.evidence_sha256 ? html`<code>${r.evidence_sha256}</code>` : ""],
      ["추적 ID", r.trace_id ? (viewer.admin && /^[0-9a-f]{32}$/.test(r.trace_id)
        ? html`<a href="/jaeger/trace/${r.trace_id}" target="_blank" rel="noopener"><code>${r.trace_id}</code></a>`
        : html`<code>${r.trace_id}</code>`) : ""], ["추적 문맥", r.traceparent ? html`<code>${r.traceparent}</code>` : ""],
      ["작업 ID", r.task_id]])}<h4>처리 시간</h4>${timingView(r.timings)}
      ${viewer.admin ? html`<h4>연관 이벤트</h4>${relatedBody(related)}` : ""}</details>` },
  ]);
}

let approvalRows = [];
let approvalPending = [];
let approvalHistoryRows = [];
function setApprovalLists(first, selected) {
  const firstPage = first.approvals.map((a) => ({ ...a, pending: true }));
  approvalPending = selected.approvals.map((a) => ({ ...a, pending: true }));
  approvalHistoryRows = first.history;
  approvalRows = [...approvalPending, ...firstPage, ...approvalHistoryRows];
}
function approvalHistory() {
  const history = approvalHistoryRows;
  return panel("승인 처리 이력", history.length ? html`<table class="data"><thead><tr><th>요청자</th><th>도구</th><th>결과</th><th>처리 시각</th><th>검토자</th></tr></thead><tbody>
            ${history.map((h) => html`<tr class="clickable" tabindex="0" data-act="${h.explanation ? "approval" : ""}" data-id="${h.id}"><td class="who-cell"><b>${h.display_name || h.requested_by}</b><span class="sub">${h.department || ""}</span></td>
              <td><code>${h.server_id}.${h.tool}</code></td><td>${chip(...(h.status === "APPROVED" && h.valid_until && !h.window_open ? ["outline", "승인 기간 종료"] : APPROVAL_STATUS[h.status] || ["", h.status]))}<span class="sub">${approvalWindowText(h)}</span></td>
              <td class="small nowrap">${when(h.reviewed_at || h.created_at)}</td><td class="small">${h.reviewed_by || "—"}
                ${h.window_open ? html`<button class="btn sm danger" data-act="approval-close" data-id="${h.id}">승인 종료</button>`
                  : h.explanation && h.can_revoke && ["APPROVED", "UNCONFIRMED", "EXECUTED", "NOT_EXECUTED"].includes(h.status) ? html`<button class="btn sm danger" data-act="approval-revoke" data-id="${h.id}">승인 번복</button>` : ""}</td></tr>`)}</tbody></table>` : empty("처리 이력 없음"), { flush: true, sub: "최근 50건",
      end: html`<button class="btn sm" data-act="approval-refresh">새로고침</button>` });
}

const APPROVAL_WINDOW_FIELD = () => field.select("window_minutes", "사용 기간", { 30: "30분", 10: "10분", 0: "1회" }, "30");
const approvalWindowText = (h) => h.window_open ? `${h.window_minutes ? `${when(h.valid_until)}까지` : "1회 남음"} · ${h.uses || 0}회 사용` : (h.valid_until ? `${h.uses || 0}회 사용` : "");

const IMPACT_DOMAIN = { employment: "고용·급여", credit: "신용", legal: "법적 효력", benefits: "급부", contract: "계약", service_access: "서비스 접근" };
function impactExplanation(e) {
  const types = { object: "객체", array: "목록", string: "문자", number: "숫자", boolean: "참거짓", null: "빈 값" };
  return kv([["요청 요약", e.summary], ["중대 영향", "해당"], ["영향 영역", e.impact_domains.map((d) => IMPACT_DOMAIN[d] || "—").join(" · ")],
    ["서버", e.server_id], ["도구", e.tool],
    ["인자 유형·건수", Object.entries(e.arguments).map(([k, v]) => `${types[k] || "—"} ${v}`).join(" · ")],
    ["데이터 등급", DATA_CLASS[e.data_class] || "—"], ["행위", ACTION[e.action] || "—"],
    ["정책", e.policy_id], ["선행 정책", e.basis_policy_id], ["선행 판정", DECISION[e.basis_decision]?.[1] || "—"],
    ["기존 실행 효과 복구", "미지원"]]);
}
async function showApproval(id) {
  const seq = routeSeq, detail = ++detailSeq;
  const a = approvalRows.find((row) => row.id === id);
  if (!a) return;
  const controls = a.pending ? html`<button class="btn danger" data-act="reject" data-id="${a.id}">거부</button>
    ${a.own && !viewer.solo_approval ? chip("outline", "본인 요청") : html`<button class="btn primary" data-act="approve" data-id="${a.id}">${a.own ? "단독 승인" : "승인"}</button>`}` : "";
  if (a.explanation) {
    const bundle = await gw(`approvals/${id}/evidence`);
    const kinds = { "call-request": "요청", "call-explanation-view": "설명 열람", "call-approve": "승인", "call-reject": "거부", "call-revoke": "번복" };
    if (seq !== routeSeq || detail !== detailSeq) return;
    rememberDetail(id, "approval");
    openDrawer("중대 영향 결정 증빙", html`<div class="row-actions">${controls}<button class="btn" data-act="approval-export" data-id="${id}">결정 증빙 내보내기</button></div>`, [
      { key: "explanation", label: "설명 증빙", body: impactExplanation(bundle.explanation) },
      { key: "history", label: "개입 이력", body: html`<table class="data"><thead><tr><th>결정</th><th>처리자</th><th>시각</th><th>근거</th></tr></thead><tbody>
        ${bundle.events.map((e) => html`<tr><td>${kinds[e.kind] || "검토"}</td><td>${e.actor_display_name || "—"}</td><td class="nowrap">${when(e.created_at)}</td><td>${e.reason || "—"}</td></tr>`)}</tbody></table>` },
    ]);
    return;
  }
  if (seq !== routeSeq || detail !== detailSeq) return;
  rememberDetail(id, "approval");
  openDrawer(`${a.server_id}.${a.tool}`, html`<div class="row-actions">${controls}</div>`, [
    { key: "request", label: "요청", body: kv([["요청자", `${a.display_name || a.requested_by}${a.department ? ` · ${a.department}` : ""}`],
      ["엔드포인트", a.client?.workstation], ["하네스", a.client?.harness?.name ? harnessLabel(a.client.harness.name) : a.client?.agent],
      ["요청 시각", when(a.created_at, { seconds: true })], ["만료 시각", when(a.expires_at)]]) },
    { key: "args", label: "인자", body: json(a.arguments) },
    { key: "policy", label: "정책", body: html`${a.reason ? html`<p class="note">${a.reason}</p>` : ""}${kv([
      ["정책", html`<code>${a.policy_id || "—"}</code>`], ["행위", ACTION[a.action] || a.action], ["데이터 등급", DATA_CLASS[a.data_class] || a.data_class],
      ["분류 근거", a.summary]])}` },
  ]);
}

let registry = null;
const SERVER_TABS = ["servers", "termination", "supply"];
const basisChip = (tone, label, key) => SIGNAL_BASIS[key] ? html`<span class="chip ${tone}" title="${signalTitle(key)}">${label}</span>` : chip(tone, label);
const serverChips = (s) => html`${s.lifecycle && s.lifecycle !== "OPERATING" ? "" : basisChip(s.status === "READY" ? "allow" : s.status === "DISABLED" ? "outline" : "alert", SERVER_STATUS[s.status] || s.status, s.status)}
  ${s.lifecycle && s.lifecycle !== "OPERATING" ? basisChip(s.lifecycle === "RETIRED" ? "block" : "alert", LIFECYCLE[s.lifecycle] || s.lifecycle, s.lifecycle) : ""}
  ${s.registration?.risk_review?.state === "grace" ? chip("alert", "재평가 필요") : ""}
  ${s.litellm_sync && s.litellm_sync.label !== "동기화 완료" ? chip("alert", s.litellm_sync.label) : ""}`;
const serverToolCounts = (s, tools, registration) => {
  const own = tools.filter((t) => t.server_id === s.id);
  const blocked = registration?.blocked_tools || [];
  return { allowed: own.filter((t) => t.enabled && !blocked.includes(t.name)).length, total: own.length };
};
const toolRatio = ({ allowed, total }) => (total ? html`<span class="ratio"><b>${allowed}/${total}</b><span class="ratio-bar"><i class="on" data-w="${allowed}"></i><i class="off" data-w="${total - allowed}"></i></span></span>` : NONE);
const serverAudience = (registration) => (!registration?.intake_id ? NONE : registration.allowed_departments?.length ? registration.allowed_departments.join(", ") : (registration.allowed_principals || []).includes("*") ? "전체" : `${(registration.allowed_principals || []).length}명`);
function unregisteredState(r) {
  if (r.status !== "APPROVED") return chip(...intakeStatusChip(r));
  if (r.expires_at && Date.parse(r.expires_at) <= Date.now()) return chip("outline", "기한 만료");
  if (r.connection_error) return chip("alert", "PC 연결 확인");
  if (r.connecting) return chip("outline", "PC 연결 대기");
  return chip("outline", r.source_only ? "소스 승인" : "등록 대기");
}
function pendingInventory(rows) {
  if (!rows) return html`<p class="note warn" role="alert">미등록 서버 조회 실패</p>`;
  if (!rows.length) return "";
  return panel("등록 전", html`<table class="data"><thead><tr><th>서버</th><th>상태</th><th>사용 대상</th><th>차단 도구</th><th>신청</th><th></th></tr></thead>
    <tbody id="pending-servers">${rows.map((r) => html`<tr class="clickable" tabindex="0" data-act="goto" data-href="#/intake/${r.id}">
      <td><b>${r.display_name}</b><span class="sub">${r.intake_kind === "repository" ? "로컬 MCP" : "원격 MCP"}</span></td>
      <td>${unregisteredState(r)}</td><td>${r.status === "APPROVED" ? r.departments?.join(", ") || (r.everyone ? "전체 직원" : r.recipient_count ? `${r.recipient_count}명` : "신청자만")
        : r.requested_org ? r.requested_org.name + " 한정 신청" : NONE}</td>
      <td>${r.blocked_tools?.join(", ") || NONE}</td><td>${when(r.created_at)}</td><td class="num"><a href="#/intake/${r.id}">도입 심사</a></td>
    </tr>`)}</tbody></table><p class="empty" role="status" data-list-empty="pending-servers" hidden>조건에 맞는 결과 없음</p>`,
    { flush: true, sub: String(rows.length), tools: listToolbar("pending-servers", "미등록 서버 검색") });
}
let serverMatrix = { capabilities: [], runtime_envelopes: [] };
ROUTES.servers = async (id, tab, query) => {
  const snapshot = planes();
  const termAttention = tab === "termination" && ["required", "overdue"].includes(query.get("attention")) ? query.get("attention") : "";
  const casePage = tab === "termination" ? Math.max(1, Math.floor(Number(query.get("page")) || 1)) : 1;
  const caseParams = new URLSearchParams();
  if (termAttention) caseParams.set("attention", termAttention);
  if (casePage > 1) caseParams.set("page", casePage);
  const [reg, o, pl, matrix, rels, termination, cards, waiting] = await Promise.all([gw("registry"), gw("overview"), snapshot, gw("policy/matrix"),
    gw("termination/relationships").catch(() => ({ relationships: [] })), gw(`termination/cases${caseParams.size ? `?${caseParams}` : ""}`).catch(() => null),
    tab && tab !== "servers" ? null : gw("policy/scorecards").catch(() => null),
    api("/api/mcp-catalog/unregistered").catch(() => null)]);
  const scoreOf = Object.fromEntries((cards?.servers || []).map((c) => [c.server_id, c]));
  registry = reg;
  serverMatrix = matrix;
  termRelationships = rels.relationships;
  const counts = Object.fromEntries(o.servers.map((s) => [s.id, s]));
  const plane = Object.fromEntries((pl?.items || []).filter((i) => i.key.startsWith("gateway:")).map((i) => [i.key.slice(8), i]));
  const servers = reg.servers.map((s) => ({ ...s, registration: reg.registrations?.[s.id], plane: plane[s.id],
    ...(counts[s.id] ? { calls: counts[s.id].calls, blocked: counts[s.id].blocked, tools: counts[s.id].tools } : {}) }));
  const isDue = (s) => { const left = daysLeft(reg.registrations?.[s.id]?.valid_until); return s.lifecycle !== "RETIRED" && !reg.registrations?.[s.id]?.provisional && left != null && left <= 14; };
  const serverFilters = { attention: serverNeedsAttention, due: isDue, disabled: (s) => s.status === "DISABLED" };
  const f = query.get("f") === "pending" || Object.hasOwn(serverFilters, query.get("f")) ? query.get("f") : query.get("attention") === "required" && tab !== "termination" ? "attention" : "";
  const live = servers.filter((s) => !s.lifecycle || s.lifecycle === "OPERATING");
  const serverRows = serverOrder(f && serverFilters[f] ? live.filter(serverFilters[f]) : live, reg.registrations);
  const registeredIds = new Set(Object.values(reg.registrations || {}).map((item) => item.intake_id));
  const pending = waiting?.servers.filter((item) => !registeredIds.has(item.id));
  const serverCount = (key) => live.filter(serverFilters[key]).length;
  const serverChipsRow = filterChips([["all", "전체", live.length + (pending?.length || 0), "#/servers?t=servers"], ["pending", "등록 전", pending?.length || 0, "#/servers?t=servers&f=pending"], ["attention", "점검 필요", serverCount("attention"), "#/servers?t=servers&f=attention"],
    ["due", "기한 임박", serverCount("due"), "#/servers?t=servers&f=due"], ["disabled", "긴급 중지", serverCount("disabled"), "#/servers?t=servers&f=disabled"]], f || "all");
  return {
    html: page({
      head: head("MCP 서버", { actions: html`<a class="btn" href="#/intake">도입 심사</a>` }),
      kpis: "",
      active: SERVER_TABS.includes(tab) ? tab : "servers",
      tabs: [
        { key: "servers", label: "서버 목록", n: live.length + (pending?.length || 0), body: html`<div class="stack">${serverChipsRow}${f === "pending" ? "" : panel("운영 중", serverRows.length ? html`<table class="data"><thead><tr><th>서버</th><th>상태</th><th>정책 점수</th><th>허용 도구</th><th>사용 대상</th><th class="num">호출 24시간</th><th class="num">차단</th><th>기한</th><th></th></tr></thead><tbody id="server-list">
            ${serverRows.map((s) => { const rate = blockRate(s); return html`<tr class="clickable" tabindex="0" data-act="goto" data-href="#/servers/${encodeURIComponent(s.id)}">
              <td><b>${s.display_name}</b></td><td>${serverChips(s)}</td><td>${scoreCell(scoreOf[s.id])}</td>
              <td>${toolRatio(serverToolCounts(s, reg.tools, s.registration))}</td>
              <td class="small">${serverAudience(s.registration)}</td>
              <td class="num">${s.calls || 0}</td>
              <td class="num">${rate == null ? "—" : html`${s.blocked || 0}<span class="sub">${rate}%</span>`}</td>
              <td>${validityChip(s.registration)}</td><td class="num muted" aria-hidden="true">›</td></tr>`; })}</tbody></table><p class="empty" role="status" data-list-empty="server-list" hidden>조건에 맞는 결과 없음</p>`
            : f ? empty("", { filtered: true }) : pending?.length ? empty("운영 중인 서버 없음") : servers.length ? empty("운영 중인 서버 없음", { href: "#/servers?t=termination", action: "종료·폐기 보기" })
              : empty("등록된 MCP 서버 없음", { href: "#/intake", action: "도입 신청" }),
            { flush: true, end: f ? html`<a class="btn sm" href="#/servers?t=servers">전체 보기</a>` : "",
              tools: html`${listToolbar("server-list", "서버 검색")}<div class="server-list-actions"><button class="btn" type="button" data-act="catalog-refresh">정의 변경 확인</button>
                <select data-registry-export aria-label="도입 승인 등록부 내보내기"><option value="">내보내기</option><option value="csv">CSV</option><option value="json">JSON</option></select></div>` })}${!f || f === "pending" ? pendingInventory(pending) || (f ? empty("등록 전 서버 없음") : "") : ""}</div>` },
        { key: "termination", label: "종료·폐기", n: termination?.summary?.total_cases, hot: Boolean(termination?.summary?.action_required),
          body: terminationList(termination, rels.relationships, termAttention, casePage) },
        { key: "supply", label: "취약점 영향", body: await supplyChainImpact(tab === "supply" ? query : new URLSearchParams(), Object.fromEntries(rels.relationships.map((r) => [r.server_id, r.users]))) },
      ],
    }),
    charts: {},
    after: () => { if (id) showServer(id); },
  };
};

const REVISION_CHANGE = { "changed-approved": ["alert", "정의 변경 · 승인 도구"], changed: ["outline", "정의 변경 · 미승인 도구"],
  added: ["approval", "새 도구"], removed: ["block", "사라진 도구"] };
const REVISION_FIELD = { description: "설명", schema: "입력", output_schema: "출력" };
const REVISION_CHOICES = {
  "changed-approved": { adopt: "새 정의로 승인", keep: "차단 유지" },
  changed: { pin: "미승인으로 기록", approve: "승인", keep: "보류" },
  added: { pin: "미승인으로 기록", approve: "승인", keep: "보류" },
  removed: { drop: "승인 목록에서 제거", keep: "보류" },
};
// A changed approved tool whose class does not rise and whose text carries no instruction-like phrase is adopted by default.
const revisionDefault = (c) => c.change === "removed" ? "drop" : c.change !== "changed-approved" ? "pin"
  : !c.poisoning?.length && "rwx".indexOf(c.action) <= "rwx".indexOf(c.action_now || c.action) ? "adopt" : "keep";
const revisionRow = (c, sourceReview) => html`<div class="revision-row">
  <div><code>${breakName(c.tool)}</code> ${chip(...REVISION_CHANGE[c.change])}${(c.fields || []).map((f) => chip("outline", REVISION_FIELD[f]))}
    ${c.action ? html`<span class="sub">행위 ${c.action_now && c.action_now !== c.action ? `${ACTION[c.action_now]} → ` : ""}${ACTION[c.action]}</span>` : ""}
    ${c.poisoning?.length ? html`<span class="sub">${chip("block", "지시성 문구")} ${c.poisoning.join(", ")}</span>` : ""}
    ${c.change !== "removed" ? html`<details><summary>설명 비교</summary>${c.old?.description != null ? html`<p class="sub">이전: ${short(c.old.description, 300)}</p>` : ""}<p class="sub">지금: ${short(c.new?.description, 300)}</p></details>` : ""}</div>
  ${field.select(`d:${c.tool}`, "결정", REVISION_CHOICES[c.change], sourceReview ? "keep" : revisionDefault(c))}
  ${c.action && c.action !== "r" && c.change !== "removed" ? field.select(`a:${c.tool}`, "행위", Object.fromEntries([..."rwx"].slice(0, "rwx".indexOf(c.action) + 1).reverse().map((a) => [a, ACTION[a]])), c.action) : html`<span></span>`}
</div>`;

const REVISION_STATUS = { current: ["allow", "운영"], scanning: ["outline", "재검사 중"], candidate: ["approval", "검토 대기"], failed: ["block", "재검사 실패"],
  rejected: ["block", "거부"], previous: ["outline", "이전 판"], expired: ["outline", "보존 기간 지남"] };
const REVISION_ORIGIN = { baseline: "처음 승인", watch: "상류 감시", request: "직원 요청", manual: "관리자 확인" };
const WATCH_MODE = { tags: "태그·릴리스", head: "기본 브랜치 최신 커밋" };
const REVISION_SCAN = { passed: ["allow", "통과"], failed: ["block", "실패"], running: ["outline", "진행 중"] };
const sha7 = (value) => String(value || "").slice(0, 7);
const revisionLabel = (r) => html`<code>${sha7(r.commit_sha)}</code>${r.ref ? html` <span class="sub">${r.ref}</span>` : ""}`;
const revisionOrigin = (r) => html`${REVISION_ORIGIN[r.origin] || "—"}${r.origin === "request" && r.requested_by ? html`<span class="sub">${r.requested_by}</span>` : ""}`;
const revisionText = (r) => `${sha7(r.commit_sha)}${r.ref ? ` (${r.ref})` : ""}`;
const compareLink = (r) => (/^https:\/\//.test(r.compare_url || "") ? html`<a href="${r.compare_url}" target="_blank" rel="noopener noreferrer">GitHub에서 비교 ↗</a>` : "");
const revisionFindings = (label, list) => (list?.length ? html`<h3>${label}</h3><table class="data compact"><thead><tr><th>발견</th><th>심각도</th></tr></thead><tbody>
  ${list.map((f) => html`<tr><td>${f.title || f.key}<span class="sub mono">${f.key}</span></td><td>${VULN_SEVERITY[String(f.severity || "").toLowerCase()] ? chip(...VULN_SEVERITY[String(f.severity).toLowerCase()]) : NONE}</td></tr>`)}</tbody></table>` : "");
const toolNames = (label, tone, names) => (names?.length ? html`<div class="revision-tools">${chip(tone, label)} ${names.map((n) => html`<code>${breakName(n)}</code> `)}</div>` : "");
const revisionViews = new Map();
const revisionReviewBody = (view, r) => {
  const live = view.revisions.find((x) => x.status === "current");
  const scan = r.scan || {};
  const tools = r.tools;
  const rep = r.reputation;
  const decide = r.status === "candidate" ? html`<div class="row-actions inbox-decide">
    <button class="btn" type="button" data-act="revision-reject" data-id="${view.server_id}" data-rev="${r.rev}" data-name="${view.display_name}">거부</button>
    <button class="btn primary" type="button" data-act="revision-adopt" data-id="${view.server_id}" data-rev="${r.rev}" data-name="${view.display_name}">채택</button></div>` : "";
  return html`<div class="stack">${kv([["서버", view.display_name], ["변경", html`${live ? html`<code>${sha7(live.commit_sha)}</code>` : NONE} → ${revisionLabel(r)}`],
      ["출처", revisionOrigin(r)], ["감지", `${when(r.created_at)} · ${ago(r.created_at)}`], ["비교", compareLink(r)]])}
    <h3>재검사 결과</h3>
    <div>${scan.status && REVISION_SCAN[scan.status] ? chip(...REVISION_SCAN[scan.status]) : NONE} ${scan.summary || ""}</div>
    ${scan.critical?.length ? html`<h3>치명적 발견</h3><ul class="small">${scan.critical.map((f) => html`<li>${f.title || f.key}<span class="sub mono">${f.key}</span></li>`)}</ul>` : ""}
    ${revisionFindings("새로 생긴 발견", scan.diff?.added)}${revisionFindings("없어진 발견", scan.diff?.removed)}
    ${scan.diff && !scan.diff.added?.length && !scan.diff.removed?.length ? html`<p class="sub">차이 없음</p>` : ""}
    <h3>평판</h3>
    ${rep ? html`<div>${REPUTATION_GRADE[rep.level] ? chip(...REPUTATION_GRADE[rep.level]) : NONE} ${rep.summary || ""}</div>` : empty("평판을 확인할 수 없음")}
    <h3>도구 정의</h3>
    ${tools ? (tools.added?.length || tools.removed?.length || tools.changed?.length
      ? html`${toolNames("추가", "approval", tools.added)}${toolNames("삭제", "block", tools.removed)}${toolNames("변경", "alert", tools.changed)}`
      : html`<p class="sub">차이 없음</p>`) : empty(r.status === "candidate" ? "채택 시 관찰 PC에서 비교" : "도구 정의를 비교할 수 없음")}
    ${r.decision_reason ? kv([["결정", `${r.decided_by || "—"} · ${when(r.decided_at)}`], ["사유", r.decision_reason]]) : ""}
    ${decide}</div>`;
};
async function revisionView(id) {
  const view = await api(`/api/registry/servers/${encodeURIComponent(id)}/revisions`);
  for (const r of view.revisions) revisionViews.set(`${id}:${r.rev}`, { view, r });
  return view;
}
async function revisionReview(id, rev) {
  const view = await revisionView(id);
  const r = view.revisions.find((x) => x.rev === rev);
  if (!r) throw new Error("판을 찾을 수 없습니다");
  return { title: `판 갱신 검토 · ${view.display_name}`, body: revisionReviewBody(view, r) };
}
const revisionOf = async (el) => {
  const id = el.dataset.id, rev = Number(el.dataset.rev);
  if (!revisionViews.has(`${id}:${rev}`)) await revisionView(id);
  const found = revisionViews.get(`${id}:${rev}`);
  if (!found) throw new Error("판을 찾을 수 없습니다");
  return found.r;
};
const revisionTab = (id, view) => {
  if (!view) return empty("", { failed: true });
  const open = view.revisions.filter((r) => r.status === "candidate");
  const live = view.revisions.find((r) => r.status === "current");
  const now = Date.now();
  return html`<div class="stack">
    ${kv([["저장소", /^https:\/\//.test(view.repo_url || "") ? html`<a href="${view.repo_url}" target="_blank" rel="noopener noreferrer">${view.repo_url.replace(/^https:\/\//, "")} ↗</a>` : view.repo_url],
      ["운영 판", live ? revisionLabel(live) : NONE], ["감시 방식", WATCH_MODE[view.watch?.mode] || "—"],
      ["마지막 확인", view.watch?.last_checked_at ? html`${when(view.watch.last_checked_at)} · ${ago(view.watch.last_checked_at)}${view.watch.last_result ? html`<span class="sub">${view.watch.last_result}</span>` : ""}` : "아직 확인 전"]])}
    <div class="row-actions"><button class="btn sm" type="button" data-act="revision-check" data-id="${id}">지금 확인</button>
      <button class="btn sm" type="button" data-act="revision-watch" data-id="${id}" data-mode="${view.watch?.mode || "tags"}">감시 방식 변경</button></div>
    ${open.map((r) => panel(`판 갱신 검토 · ${sha7(r.commit_sha)}`, revisionReviewBody(view, r)))}
    ${view.revisions.length ? html`<table class="data compact"><thead><tr><th>판</th><th>상태</th><th>출처</th><th>감지</th><th>결정</th><th></th></tr></thead><tbody>
      ${view.revisions.map((r) => html`<tr><td>${revisionLabel(r)}<span class="sub">${compareLink(r)}</span></td>
        <td>${chip(...(REVISION_STATUS[r.status] || ["outline", "—"]))}${r.status === "previous" && r.keep_until ? html`<span class="sub">${when(r.keep_until)}까지 보존</span>` : ""}
          ${r.status === "failed" && r.scan?.summary ? html`<span class="sub">${r.scan.summary}</span>` : ""}</td>
        <td>${revisionOrigin(r)}</td><td class="nowrap">${when(r.created_at)}</td>
        <td>${r.decided_by ? html`${r.decided_by}<span class="sub">${when(r.decided_at)}</span>${r.decision_reason ? html`<span class="sub">${r.decision_reason}</span>` : ""}` : NONE}</td>
        <td class="num">${r.status === "previous" && r.keep_until && new Date(r.keep_until).getTime() > now
          ? html`<button class="btn sm" type="button" data-act="revision-rollback" data-id="${id}" data-rev="${r.rev}" data-name="${view.display_name}">되돌리기</button>` : ""}</td></tr>`)}</tbody></table>`
      : empty("판 이력 없음")}</div>`;
};

async function showServer(id) {
  const s = registry?.servers.find((row) => row.id === id);
  if (!s) return;
  const seq = routeSeq, detail = ++detailSeq;
  const [calls, intakes, applied, , revisions] = await Promise.all([
    gw(`activity?${new URLSearchParams({ event_kind: "tools/call", source: "business", server: id, limit: 10 })}`).catch(() => null),
    api("/api/mcp-requests").catch(() => ({ requests: [] })), gw(`policy/scorecards/${encodeURIComponent(id)}`).catch(() => null),
    loadFeatureLedger(), s.deployment === "local" && s.lifecycle === "OPERATING" ? revisionView(id).catch(() => false) : null]);
  const intake = (intakes.requests || []).find((r) => r.registered_server_id === id);
  const history = intake ? await api(`/api/mcp-requests/${intake.id}/report`).catch(() => null) : null;
  if (seq !== routeSeq || detail !== detailSeq) return;
  const tools = registry.tools.filter((t) => t.server_id === id);
  const rels = registry.usage_relationships.filter((u) => u.server_id === id);
  const rel = termRelationships.find((r) => r.server_id === id);
  const terms = s.exit_terms || {};
  const creds = s.server_held_credentials || [];
  const registration = registry.registrations?.[id];
  const startable = rel && rel.lifecycle === "OPERATING" && rel.status === "ACTIVE";
  const counts = serverToolCounts(s, registry.tools, registration);
  const terminating = s.lifecycle !== "OPERATING" || Boolean(rel?.latest_case);
  const exitBody = html`<div class="stack"><div class="pill-list">${Object.entries(EXIT_TERMS).map(([k, label]) => bool(terms[k], label))}</div>
      ${creds.length ? kv([["보유 자격", html`${creds.map((c) => html`<code>${c.id}</code> `)}`]]) : ""}
      ${rel ? kv([["운영", operatorLabel(rel)], ["이용자", rel.users ?? 0], ["호출", rel.calls ?? 0],
        ...Object.entries(REVOKE_KEY).map(([k, text]) => [text, rel.readiness?.would_revoke?.[k] ?? 0]),
        ["예상 결과", rel.readiness?.best_attainable_grade ? gradeChip(rel.readiness.best_attainable_grade) : "—"]]) : empty("이용 관계 없음")}
      ${(rel?.readiness?.blockers || []).length ? html`<ul class="small">${rel.readiness.blockers.map((b) => html`<li>${b}</li>`)}</ul>` : ""}</div>`;
  const access = [...(serverMatrix.capabilities || []).filter((g) => (g.servers || []).includes(id)), ...(serverMatrix.runtime_envelopes || []).filter((g) => g.server_id === id)];
  const changes = (history?.events || []).filter((e) => !["user-consent", "runtime-egress"].includes(e.kind));
  const reviewable = registration?.intake_id && (s.deployment !== "local" || registration.source_reviewable) && s.lifecycle === "OPERATING";
  const primary = html`${s.status === "DRIFT" && !registration ? html`<button class="btn sm primary" data-act="approve-contract" data-id="${s.id}">승인본 갱신</button>` : ""}
    ${reviewable && s.status === "DRIFT" ? html`<button class="btn sm primary" type="button" data-act="revision-review" data-id="${s.id}" data-name="${s.display_name}">변경 검토</button>` : ""}
    ${s.status === "DRIFT" && (s.status_reason || "").startsWith("승인 기준과 다름") ? html`<button class="btn sm primary" data-act="approve-baseline" data-id="${s.id}">변경 승인</button>` : ""}
    ${registration && tools.some((t) => registration.tools?.[t.name] && !registration.tool_reviews?.[t.name]) ? html`<button class="btn sm primary" type="button" data-act="tool-scope" data-id="${s.id}">범위 심사</button>` : ""}
    ${registration?.intake_id && s.lifecycle === "OPERATING" && !registration.provisional ? html`<button class="btn sm${(daysLeft(registration.valid_until) ?? 99) <= 14 ? " primary" : ""}" type="button" data-act="server-extend" data-id="${s.id}" data-name="${s.display_name}" data-until="${registration.valid_until}">기한 연장</button>` : ""}
    ${s.lifecycle === "OPERATING" ? (s.status === "DISABLED" ? html`<button class="btn sm" type="button" data-act="server-resume" data-id="${s.id}" data-name="${s.display_name}">재개</button>`
      : html`<button class="btn sm danger" type="button" data-act="server-suspend" data-id="${s.id}" data-name="${s.display_name}">긴급 중지</button>`) : ""}`;
  const more = html`${s.lifecycle !== "RETIRED" ? html`<button type="button" data-act="server-check" data-id="${s.id}">연결 확인</button>` : ""}
    ${reviewable && s.status !== "DRIFT" ? html`<button type="button" data-act="revision-review" data-id="${s.id}" data-name="${s.display_name}">정의 변경 검토</button>` : ""}
    ${startable ? html`<button type="button" class="danger" data-act="open-termination" data-id="${rel.id}" data-name="${rel.display_name}" data-grade="${rel.readiness?.best_attainable_grade || ""}">종료 시작</button>`
      : rel?.latest_case ? html`<button type="button" data-act="goto" data-href="#/termination/${rel.latest_case}">종료 처리 보기</button>` : ""}`;
  openDrawer(s.display_name, html`${detailHead({ title: "", status: html`${serverChips({ ...s, registration })}${chip("outline", s.deployment === "provider" ? "제공자 운영" : "사내 운영")} ${validityChip(registration)}`, primary, more })}
    ${kv([["제공자", s.supplier], ["주소", s.endpoint ? html`<code>${s.endpoint}</code>` : html`<code>/mcp/${s.id}/</code>`],
      ["종류", intake ? (intake.intake_kind === "remote-endpoint" ? "원격 MCP" : "소스 코드") : ""], ["데이터 등급", registration ? DATA_CLASS[registration.data_class] : ""],
      ["승인 기한", registration ? when(registration.valid_until) : ""], ["허용 도구", counts.total ? `${counts.allowed}/${counts.total}` : ""],
      ["사용 대상", registration?.intake_id ? audienceText(registration.allowed_principals, registration.allowed_departments) : ""], ["통제 검증", s.plane ? statusPair(s.plane) : ""]])}
    ${s.status_reason ? html`<p class="note ${s.status !== "READY" ? "warn" : ""}">${s.status_reason}</p>` : ""}
    ${registration?.intake_id && s.lifecycle === "OPERATING" && s.status !== "DISABLED" ? html`<div data-rollout></div>` : ""}
    <details class="intake-options"><summary>자세히</summary>${kv([["ID", html`<code>${s.id}</code>`], ["게이트웨이 경로", html`<code>/mcp/${s.id}/</code>`],
      ["패키지", html`<code>${s.source_ref || `${s.package}@${s.version}`}</code>`],
      String(s.endpoint || "").startsWith("local:") ? ["실행 위치", "직원 PC(로컬 실행)"] : ["원격 주소", html`<code>${s.endpoint}</code>`],
      ["공급자", s.supplier], ["라이선스", s.license], ["하위 시스템", downstreamText(s.downstream)],
      ...(intake?.internal_repo_url ? [["사내 저장소", html`<a href="${sameSite(intake.internal_repo_url)}" target="_blank" rel="noopener noreferrer">열기 ↗</a>`]] : []),
      ...(registration?.supplier_assurance ? assuranceRows(registration.supplier_assurance) : []),
      ...(registration?.risk_assessment ? [["위험 등급", registration.risk_current?.tier && registration.risk_current.tier !== registration.risk_assessment.tier
          ? html`${chip(...RISK_TIER[registration.risk_current.tier])}<span class="sub">${`승인한 도구 기준 · 도입 심사 때는 「${RISK_TIER[registration.risk_assessment.tier]?.[1] || registration.risk_assessment.tier}」(제안된 도구 전체 기준)`}</span>`
          : chip(...RISK_TIER[registration.risk_assessment.tier])],
        ["처리 개인정보", RISK_CHOICES.personal_data[registration.risk_assessment.input.personal_data]],
        ["외부 전송", approvedProfile(s, registration).external ? "있음" : "없음"],
        ["실행 권한", RISK_CHOICES.permission[approvedProfile(s, registration).permission]],
        ["예상 사용자 수", `${registration.risk_assessment.input.users}명`],
        ["자율성", RISK_CHOICES.autonomy[registration.risk_assessment.input.autonomy]],
        ["승인자", (registration.risk_assessment.approvers || []).join(", ")],
        ["승인 방식", registration.risk_assessment.solo_mode === true ? "단독 운영" : registration.risk_assessment.solo_mode === false ? "일반 운영" : "—"]]
        : registration?.risk_review ? [["위험 등급", html`${chip(...RISK_TIER[registration.risk_review.tier])}<span class="sub">영향평가 입력 없음</span>`],
          ["재평가 기한", registration.risk_review.until.slice(0, 10)]] : []),
      ["사용 기한", registration ? `${when(registration.valid_until)} · ${DATA_CLASS[registration.data_class] || ""}` : ""],
      ["등록", registration ? `${registration.registered_by} · ${when(registration.registered_at)}` : ""],
      ["마지막 확인", s.last_seen_at ? `${when(s.last_seen_at)} · ${ago(s.last_seen_at)}` : ""]])}${terminating ? "" : html`<h3>종료 조건</h3>${exitBody}`}</details>`, [
    { key: "tools", label: "도구", n: tools.length, body: html`<div class="stack"><table class="data"><thead><tr><th>도구</th><th>행위</th><th>상태</th><th>마지막 사용</th><th>기한</th><th>이용 상태</th><th></th></tr></thead><tbody>
      ${tools.map((t) => { const [lastUse, deadline, sunsetStatus] = toolSunsetRow(id, t.name); const blocked = (registration?.blocked_tools || []).includes(t.name);
        const pending = !t.enabled && registration?.pending_source_tools?.includes(t.name);
        return html`<tr><td><code>${breakName(t.name)}</code>${registration?.tool_reviews?.[t.name]?.confirm ? html`<span class="sub">호출마다 본인 확인</span>` : ""}${registration?.tool_reviews?.[t.name]?.window_document_limit || registration?.tool_reviews?.[t.name]?.window_minutes ? html`<span class="sub">시간창 한도 ${registration.tool_reviews[t.name].window_document_limit ?? "기본"}건 / ${registration.tool_reviews[t.name].window_minutes ?? "기본"}분</span>` : ""}</td><td>${chip({ r: "allow", w: "alert", x: "block" }[t.action] || "", ACTION[t.action] || t.action)}</td>
        <td>${blocked ? chip("block", "차단") : pending ? chip("approval", "승인 필요") : !t.enabled ? (registration?.tools?.[t.name] ? chip("block", "범위 미심사") : chip("outline", "미승인")) : t.contract_ok ? chip("allow", "일치") : chip("alert", "불일치")}</td>
        <td>${lastUse}</td><td>${deadline}</td><td>${blocked ? chip("block", "사용 불가") : pending ? chip("outline", "보류") : sunsetStatus}</td><td class="num">${registration?.intake_id && registration.tools?.[t.name] ? html`<div class="row-actions"><button class="btn sm ${blocked ? "" : "danger"}" type="button" data-act="tool-block" data-id="${s.id}" data-tool="${t.name}" data-blocked="${blocked ? "" : "1"}">${blocked ? "차단 해제" : "차단"}</button>${registration.tool_reviews?.[t.name] ? html`<button class="btn sm" type="button" data-act="tool-confirm" data-id="${s.id}" data-tool="${t.name}" data-confirm="${registration.tool_reviews[t.name].confirm ? "" : "1"}">${registration.tool_reviews[t.name].confirm ? "본인 확인 끄기" : "본인 확인 켜기"}</button>` : ""}${registration.tool_reviews?.[t.name] && t.action === "r" ? html`<button class="btn sm" type="button" data-act="tool-window" data-id="${s.id}" data-tool="${t.name}" data-limit="${registration.tool_reviews[t.name].window_document_limit ?? ""}" data-minutes="${registration.tool_reviews[t.name].window_minutes ?? ""}" title="한 사람이 정해진 시간 안에 이 도구로 받을 수 있는 문서 수">시간창 한도</button>` : ""}</div>` : registration?.intake_id && !blocked && s.lifecycle === "OPERATING" ? html`<div class="row-actions"><button class="btn sm" type="button" data-act="tool-approve" data-intake="${registration.intake_id}" data-id="${s.id}" data-tool="${t.name}" data-action="${t.action}">승인</button></div>` : ""}</td></tr>`; })}</tbody></table>
      ${registration ? scopeTable(registration.tools, registration.tool_reviews, registration.data_class, registration.intake_id ? s.id : null, registration.address_tools || [], false, !String(s.endpoint || "").startsWith("local:")) : ""}</div>` },
    ...(applied ? [{ key: "policies", label: "정책 점검표", body: scorecardPanel(applied) }] : featureLedger ? [{ key: "policies", label: "적용 정책", body: applicablePanel({ remote: s.deployment !== "local",
      actions: Object.values(registration?.tools || {}).length ? Object.values(registration.tools) : tools.map((t) => t.action) }) }] : []),
    ...(revisions !== null ? [{ key: "revisions", label: "판", n: revisions ? revisions.revisions.filter((r) => r.status === "candidate").length || undefined : undefined,
      hot: Boolean(revisions && revisions.revisions.some((r) => r.status === "candidate")), body: revisionTab(id, revisions || null) }] : []),
    { key: "audience", label: "사용 대상", body: html`<div class="stack">${kv([["대상", registration?.intake_id ? audienceText(registration.allowed_principals, registration.allowed_departments) : "—"]])}
      ${registration?.intake_id && s.lifecycle === "OPERATING" ? html`<div class="row-actions"><button class="btn sm" type="button" data-act="server-audience" data-id="${s.id}">사용 대상 변경</button></div>` : ""}
      ${rels.length ? html`<h3>이용 관계</h3>${kv(rels.map((u) => [u.purpose, html`${u.organization} · ${(REL_STATUS[u.status] || [, u.status])[1]}
        <span class="sub">허용 자원 ${(u.allowed_resources || []).map(resourceName).join(", ") || "—"}</span>`]))}` : ""}
      ${access.length ? html`<h3>접근 권한</h3><table class="data"><thead><tr><th>권한</th><th>출처</th><th>사용자</th><th>허용 행위</th><th>허용 도구</th><th>만료</th></tr></thead><tbody>
        ${access.map((g) => g.id ? html`<tr><td><code>${g.id}</code></td><td>개별 접근 권한</td><td>${audienceText(g.principals)}</td>
          <td>${(g.server_actions?.[id] || g.actions || []).map((a) => ACTION[a] || a).join(", ") || "—"}</td><td>${(g.tools || []).join(", ") || "—"}</td><td class="nowrap">${when(g.valid_until)}</td></tr>`
          : html`<tr><td><code>${g.server_id}</code></td><td>도입 승인</td><td>${audienceText(g.principals)}</td>
          <td>${[...new Set(Object.values(g.tools || {}).filter((a) => typeof a === "string"))].map((a) => ACTION[a] || a).join(", ") || "—"}</td>
          <td>${Object.entries(g.tools || {}).map(([tool, action]) => html`<span class="sub"><code>${tool}</code>${ACTION[action] ? ` / ${ACTION[action]}` : ""}</span>`)}</td><td class="nowrap">${when(g.valid_until)}</td></tr>`)}</tbody></table>` : ""}</div>` },
    { key: "records", label: "기록", body: html`<div class="stack">
      ${panel("최근 호출", calls?.rows?.length ? html`<table class="data compact"><thead><tr><th>시각</th><th>사용자</th><th>도구</th><th>결과</th></tr></thead><tbody>
        ${calls.rows.map((r) => html`<tr class="clickable tone-${(DECISION[r.decision] || ["none"])[0]}" tabindex="0" data-act="decision" data-id="${r.id}"><td class="nowrap">${when(r.at, { seconds: true })}</td><td class="cut">${r.who}</td>
          <td><code>${breakName(r.tool)}</code></td><td>${chip(...(DECISION[r.decision] || ["", r.decision]))}${r.decision === "Allow" ? "" : html`<span class="sub">${decisionReason(r)}</span>`}${basisMini(ruleBasis(r.policy_id))}</td></tr>`)}</tbody></table>` : empty("호출 기록 없음", { failed: !calls }),
        { flush: true, end: html`<a class="btn sm" href="#/activity?${new URLSearchParams({ event_kind: "tools/call", source: "business", server: id })}">호출 전체 보기</a>` })}
      ${panel("변경 이력", changes.length ? html`<table class="data compact"><thead><tr><th>시각</th><th>구분</th><th>처리자</th><th>결과</th></tr></thead><tbody>
        ${changes.map((e) => html`<tr><td class="small nowrap">${when(e.created_at)}</td><td>${REVIEW_KIND[e.kind] || e.kind}${basisMini(eventBasis(e.kind))}</td><td>${e.actor}</td><td>${outcomeChip(e.outcome)}</td></tr>`)}</tbody></table>` : empty("변경 이력 없음", { failed: Boolean(intake) && !history }), { flush: true })}</div>` },
    ...(terminating ? [{ key: "exit", label: "종료", body: html`<div class="stack">${rel?.latest_case ? html`<div class="row-actions"><a class="btn sm" href="#/termination/${rel.latest_case}">종료 처리 상세</a></div>` : ""}${exitBody}</div>` }] : []),
  ]);
  serverRollout(id, detailSeq);
}
async function serverRollout(id, detail) {
  const data = await gw(`endpoint/rollout/${encodeURIComponent(id)}`).catch(() => null);
  const box = $("#drawer-body [data-rollout]");
  if (!data || !box || detail !== detailSeq || !$("#drawer").classList.contains("open")) return;
  const list = data.devices, applied = list.filter((d) => d.applied).length;
  box.innerHTML = String(html`<div class="note ${applied < list.length ? "warn" : ""}"><b>직원 PC 반영 · ${list.length ? `${applied}/${list.length}대` : "대상 PC 없음"}</b>
    ${list.length ? html`<ul class="small">${list.map((d) => html`<li>${d.hostname}${d.owner_name ? ` · ${d.owner_name}` : ""} · ${d.applied ? "반영됨" : "반영 대기"}${d.heartbeat_at ? ` · 최근 보고 ${ago(d.heartbeat_at)}` : ""}</li>`)}</ul>` : ""}
    <div class="small">점검 보고 주기 ${Math.round(data.heartbeat_seconds / 60) || 1}분</div></div>`);
  if (applied < list.length) setTimeout(() => serverRollout(id, detail), 10000);
}
const resourceName = (a) => (typeof a === "string" ? a : a?.name || JSON.stringify(a));
function downstreamText(d) {
  if (!d) return "";
  if (typeof d !== "object") return String(d);
  return Object.entries(d).map(([k, v]) => `${k} ${Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ");
}

const CONNECTOR_KIND = { connector: "claude.ai 커넥터", plugin: "플러그인", server: "직접 추가", app: "ChatGPT 앱", feature: "기본 기능" };
const CONNECTOR_STATE = { pending: ["approval", "미승인"], expired: ["block", "검토 기한 만료"], denied: ["block", "차단"],
  approved: ["outline", "승인 · 기록만"], default: ["allow", "기본 승인"] };
const FEATURE_LABEL = { web_search: "웹 검색", apps: "ChatGPT 앱 전체", plugins: "플러그인", browser_use: "브라우저 조작",
  computer_use: "컴퓨터 조작", image_generation: "이미지 생성", memories: "메모리" };
const connectorName = (g) => (g.kinds.includes("feature") ? FEATURE_LABEL[g.names[0]] || g.names[0] : g.names.join(" · "));
const connectorTarget = (g) => (g.key.split(":")[1] === "stdio" ? "stdio" : g.key.split(":").slice(2).join(":"));
const HARNESS_STATUS = [[/Connected/, "연결됨"], [/Needs authentication/, "인증 필요"], [/Failed/, "연결 실패"],
  [/Not configured/, "설정 안 됨"], [/^(enabled|on)$/, "켜짐"], [/^disabled$/, "꺼짐"], [/^absent$/, "미관측"]];
const harnessStatus = (s) => (HARNESS_STATUS.find(([re]) => re.test(s || "")) || [null, s || "켜짐"])[1];
function connectorState(g) {
  const [tone, label] = CONNECTOR_STATE[g.state] || ["", g.state];
  const days = g.due ? Math.ceil((new Date(g.due).getTime() - Date.now()) / 86400000) : null;
  return chip(tone, g.state === "pending" && days !== null ? `${label} D-${Math.max(days, 0)}` : label);
}
const connectorButtons = (g) => g.decision
  ? html`<button class="btn sm" data-act="connector-decide" data-key="${g.key}" data-decision="reset">${g.decision === "denied" ? "차단 해제" : "승인 취소"}</button>`
  : html`<button class="btn sm danger" data-act="connector-deny" data-key="${g.key}" data-name="${connectorName(g)}">차단</button>
    ${g.state === "default" ? "" : html`<button class="btn sm primary" data-act="connector-decide" data-key="${g.key}" data-decision="approved">승인</button>`}`;
const connectorControlChip = (all, key) => { const c = connectorControl(all, key); return c ? chip(c[0], c[1]) : NONE; };
const OUTSIDE = chip("outline", "게이트웨이 외부");
const harnessName = (h) => (h === "claude" ? "Claude Code" : "Codex");
const builtinRow = (b) => html`<tr><td><b>${b.label}</b></td><td>${chip("plain", harnessName(b.harness))}</td><td>${OUTSIDE}</td>
  <td class="num">${b.active_pcs ?? NONE}</td><td>${connectorState(b)}${b.state === "denied" && b.note ? html`<span class="sub">${b.note}</span>` : ""}</td>
  <td class="num nowrap">${b.state === "denied"
    ? html`<button class="btn sm" data-act="connector-decide" data-key="${b.key}" data-decision="reset">차단 해제</button>`
    : html`<button class="btn sm danger" data-act="connector-deny" data-key="${b.key}" data-name="${b.label}">차단</button>`}</td></tr>`;
const groupRow = (g, items, switchOff = false) => { const vendor = items.find((i) => i.item_key === g.key)?.vendor_control; return html`<tr class="clickable" tabindex="0" data-act="connector" data-key="${g.key}">
  <td><b>${connectorName(g)}</b><span class="sub mono">${connectorTarget(g)}</span></td>
  <td>${chip("plain", harnessName(g.harness))}</td>
  <td class="small">${g.kinds.map((k) => CONNECTOR_KIND[k] || k).join(" · ")}</td>
  <td class="num">${g.active_pcs}<span class="sub">${g.people}명</span></td>
  <td>${connectorState(g)}${switchOff && g.state !== "denied" ? chip("block", "전체 차단") : ""}${g.violation ? chip("block", "미승인 사용") : ""}</td>
  <td>${["denied", "pending", "expired"].includes(g.state) || switchOff ? connectorControlChip(connectorItems, g.key) : NONE}</td>
  <td class="small">${vendor ? chip("restrict", VENDOR_CONSOLE[vendor.console_state] || vendor.console_state) : NONE}</td>
  <td class="num nowrap">${connectorButtons(g)}</td></tr>`; };
const GROUP_HEAD = html`<thead><tr><th>이름</th><th>하네스</th><th>종류</th><th class="num">보고 엔드포인트</th><th>승인 상태</th><th>통제 적용 상태</th><th>벤더 콘솔</th><th></th></tr></thead>`;
const BUILTIN_HEAD = (first) => html`<thead><tr><th>${first}</th><th>하네스</th><th>경로</th><th class="num">보고 엔드포인트</th><th>상태</th><th></th></tr></thead>`;
function builtinTabs(conn, items) {
  const builtins = conn.builtins || [], catalog = new Set(builtins.map((b) => b.key));
  const reported = conn.items.filter((g) => !catalog.has(g.key));
  const features = builtins.filter((b) => b.kind === "feature");
  const switches = builtins.filter((b) => b.kind === "connector");
  const off = new Set(switches.filter((b) => b.state === "denied").map((b) => b.harness));
  const extraFeatures = reported.filter((g) => g.builtin && g.kinds.includes("feature"));
  const connectors = reported.filter((g) => g.builtin && !g.kinds.includes("feature"));
  const review = reported.filter((g) => !g.builtin);
  const reports = conn.reports || {};
  const reportSub = reports.last ? `엔드포인트 ${reports.pcs}대 · 마지막 보고 ${ago(reports.last)}` : "";
  const none = (what) => reports.last ? empty(`보고한 엔드포인트에 ${what} 없음`)
    : empty("커넥터 목록 보고 없음");
  return html`<div class="stack">
    <div class="row-actions connector-tab-actions"><button class="btn" type="button" data-act="connector-policy">커넥터 설정 내보내기</button></div>
    ${panel("기본 기능", html`<table class="data">${BUILTIN_HEAD("기능")}<tbody>${features.map(builtinRow)}</tbody></table>
      ${extraFeatures.length ? html`<table class="data">${GROUP_HEAD}<tbody>${extraFeatures.map((g) => groupRow(g, items))}</tbody></table>` : ""}`, { flush: true })}
    ${panel("커넥터 전체 사용 설정", switches.length ? html`<table class="data">${BUILTIN_HEAD("커넥터")}<tbody>${switches.map(builtinRow)}</tbody></table>` : empty("항목 없음"), { flush: true })}
    ${panel("개별 커넥터", connectors.length ? html`<table class="data">${GROUP_HEAD}<tbody>${connectors.map((g) => groupRow(g, items, off.has(g.harness)))}</tbody></table>` : none("개별 커넥터"), { flush: true, sub: reportSub })}
    ${panel("추가 연결 승인 관리", review.length ? html`<table class="data">${GROUP_HEAD}<tbody>${review.map((g) => groupRow(g, items))}</tbody></table>`
      : none("추가 연결"), { flush: true, sub: [conn.review_days ? `검토 기한 ${conn.review_days}일` : "", reportSub].filter(Boolean).join(" · ") })}</div>`;
}
let connectorGroups = [], connectorItems = [];

const STATE_DECISION = { gateway_enforced: "Allow", endpoint_enforced: "Allow", vendor_enforced: "",
  observed_only: "Alert", unknown_not_enrolled: "", bypass_possible: "Block" };
const COV_LISTS = { full_entries: "entries", entries: "entries", listeners: "listeners", os_events: "os-events" };
const covPaging = Object.fromEntries(Object.keys(COV_LISTS).map((key) => [key, { cursors: [null], index: 0, next: null }]));
const resetCoveragePaging = () => Object.values(covPaging).forEach((state) => Object.assign(state, { cursors: [null], index: 0, next: null }));
async function covPage(inv, list, classification = "shadow,retired-residue") {
  const source = list === "full_entries" ? "entries" : list;
  const state = covPaging[list], first = { ...inv.pages[source], rows: inv[source] };
  const saved = current.query.getAll(`${list}_cursor`);
  if (saved.length) {
    state.cursors = saved.map((v) => v || null);
    state.index = Math.min(saved.length - 1, Math.max(0, Number(current.query.get(`${list}_page`)) || 0));
  } else Object.assign(state, { cursors: [null], index: 0, next: null });
  const page = !state.index ? first : await gw(`endpoint/inventory/${COV_LISTS[list]}?${new URLSearchParams({
    limit: first.limit, cursor: state.cursors[state.index], ...(list === "os_events" || !classification ? {} : { classification }), ...Object.fromEntries(listFilter(list)) })}`);
  state.next = page.next_cursor;
  return page;
}
const covPager = (list, page) => {
  const p = pager(covPaging[list], page);
  return p.count > 1 || p.hasPrev ? html`<div class="pager"><button class="pager-button" type="button" data-act="cov-page" data-list="${list}" data-dir="-1" aria-label="이전 페이지" title="이전 페이지" ${p.hasPrev ? "" : raw("disabled")}>‹</button>
    <span>${p.number} / ${p.count}</span>
    <button class="pager-button" type="button" data-act="cov-page" data-list="${list}" data-dir="1" aria-label="다음 페이지" title="다음 페이지" ${p.hasNext ? "" : raw("disabled")}>›</button></div>` : "";
};
const covCount = (page, shown) => { const c = countView(page, shown); return { sub: c.label, end: c.truncated ? chip("alert", `일부 표시 ${c.shown}건`) : "" }; };
const evidenceChip = (state) => { const v = provenanceView({ state }); return v.state === "unreported" ? NONE : chip(v.tone, v.label); };
const recordRow = (kind, id, cells) => html`<tr class="clickable" tabindex="0" data-act="endpoint-record" data-kind="${kind}" data-id="${id}">${cells}</tr>`;
const unapprovedItem = (i) => i.class === "shadow_or_unknown" || ["pending", "unapproved", "expired"].includes(i.approval?.state);
const UNVERIFIED_STATES = ["bypass_possible", "observed_only", "unknown_not_enrolled"];
const serviceName = (name) => String(name || "").replace(/^claude\.ai\s+/i, "");
function targetLabel(i) {
  const target = String(i.target || "");
  if (/^https?:\/\//.test(target)) { try { return new URL(target).hostname; } catch { return ""; } }
  return /^(local:|sha256:|stdio)/.test(target) ? "로컬 프로세스" : "";
}
const DISCOVERY_TERMS = [["stdio-process", "표준 입출력"], ["local-process", "로컬 프로세스"], ["local-socket", "로컬 소켓"]];
const discoveredLabel = (text) => DISCOVERY_TERMS.reduce((out, [word, label]) => out.replace(word, label), String(text || ""));
const itemRank = (i) => (unapprovedItem(i) ? 0 : UNVERIFIED_STATES.includes(i.state) && i.class !== "vendor_native_connector" ? 1 : 2);
const enforcerChip = (i) => (i.class === "vendor_native_connector" && i.state === "observed_only" && ["default", "approved"].includes(i.approval?.state)
  ? chip("outline", "벤더 경유") : i.state === "bypass_possible" ? chip(reliesTone(i, unapprovedItem), stateLabel(i.state)) : controlChip(i.state));
function verifiedText(i) {
  const v = statusView(i);
  return html`<span class="ev ${v.stale ? "stale" : ""}">${v.evLabel === EVIDENCE.none.label ? "미확인" : v.evLabel}</span>`;
}
async function serverControlTabs(query, snapshot = planes()) {
  const [p, conn] = await Promise.all([snapshot, api("/api/connectors")]);
  connectorGroups = conn.items;
  connectorItems = p.items;
  const items = dedupeItems(p.items);
  integrationItems = items;
  const state = query.get("state") || "", cls = query.get("class") || "", q = (query.get("q") || "").toLowerCase();
  const approvalFilter = query.get("approval") === "unapproved";
  const rows = items.filter((i) => (!state || i.state === state) && (!cls || i.class === cls) && (!approvalFilter || unapprovedItem(i))
    && (!q || `${i.name} ${i.target || ""} ${(i.owners || []).join(" ")}`.toLowerCase().includes(q)))
    .map((i, at) => ({ i, at })).sort((a, b) => itemRank(a.i) - itemRank(b.i) || a.at - b.at).map((x) => x.i);
  const review = conn.summary.pending + conn.summary.expired;
  const coverageSelect = (key, label, choices, cur) => html`<label class="list-search">${label}<select data-coverage-filter="${key}" aria-label="${label}">
    <option value="">전체</option>${Object.entries(choices).map(([k,v]) => html`<option value="${k}" ${k === cur ? raw("selected") : ""}>${Array.isArray(v) ? v[1] : v}</option>`)}</select></label>`;
  return [
    { key: "items", label: "연결 현황", n: items.length, body: html`<div class="stack">
      ${panel("연결별 통제 상태", html`<table class="data"><thead><tr><th>항목</th><th>연결 유형</th><th>승인</th><th>집행 주체</th><th>확인 상태</th><th class="num">우회 가능 경로</th><th>발견</th></tr></thead><tbody>
        ${rows.map((i) => html`<tr class="clickable" tabindex="0" data-act="integration" data-key="${i.key}">
          <td><b>${serviceName(i.name)}</b><span class="sub" title="${i.target || ""}">${[targetLabel(i), i.pcs > 1 ? `엔드포인트 ${i.pcs}대` : ""].filter(Boolean).join(" · ")}</span></td>
          <td class="small">${INTEGRATION_CLASS[i.class] || i.class}${i.harness ? html`<span class="sub">${harnessName(i.harness)}</span>` : ""}</td>
          <td class="small">${unapprovedItem(i) ? chip(connectionPast(i) ? "outline" : "block", approvalLabel(i.approval?.state)) : ["terminating", "retired", "terminated", "suspended", "disabled"].includes(i.approval?.state) ? chip("alert", approvalLabel(i.approval.state)) : approvalLabel(i.approval?.state)}${unapprovedItem(i) && connectionPast(i) ? html`<span class="sub">이력 · 현재 보고 없음</span>` : ""}${i.approval?.expires_at ? html`<span class="sub">${["approved", "default"].includes(i.approval.state) ? "" : "이전 승인 "}${when(i.approval.expires_at)}까지</span>` : ""}</td>
          <td>${enforcerChip(i)}${basisMini(integrationBasis(i))}</td>
          <td class="small">${verifiedText(i)}</td>
          <td class="num">${(i.bypass || []).length || NONE}</td>
          <td class="small">${discoveredLabel(i.discovered_from)}${i.discovered_at ? html`<span class="sub">${when(i.discovered_at)}</span>` : ""}</td></tr>`)}
        </tbody></table>${rows.length ? "" : empty("항목 없음", { filtered: !!(state || cls || q || approvalFilter) })}`, { flush: true,
        tools: html`<input type="search" data-coverage-search maxlength="80" value="${query.get("q") || ""}" placeholder="이름·대상·사용자" aria-label="항목 검색" />
          ${coverageSelect("state", "상태", CONTROL_STATE, state)}
          ${coverageSelect("class", "연동 유형", INTEGRATION_CLASS, cls)}<span class="small muted">연결 항목 ${rows.length}/${items.length}개</span>` })}</div>` },
    { key: "vendor", label: "기본 기능·커넥터", n: review || undefined, hot: review > 0, body: builtinTabs(conn, items) },
  ];
}

let shadowList = [], shadowInventory = null;
const shadowCount = (rows) => rows.filter((e) => e.classification === "shadow").length;
async function shadowTab(query, inv, pcs) {
  const entriesPage = await covPage(inv, "entries");
  shadowInventory = inv;
  const groups = shadowGroups(entriesPage.rows.filter((e) => e.classification !== "registered"));
  shadowList = groups;
  const endpoint = query.get("endpoint") || "";
  return { key: "shadow", label: "미등록 MCP", n: groups.length || undefined, hot: groups.length > 0, body: panel("미등록 MCP", html`${groups.length ? html`<table class="data"><thead><tr><th>MCP</th><th>연결</th><th class="num">PC</th><th>최근 발견</th><th>분류</th><th></th></tr></thead><tbody>
    ${groups.map((g, i) => html`<tr class="clickable" tabindex="0" data-act="shadow-group" data-index="${i}">
      <td><b>${g.label}</b></td><td class="small clip">${TRANSPORT[g.transport] || "—"} <span class="mono address">${short(g.ref, 40)}</span></td>
      <td class="num">${g.endpoints.size}</td><td class="small nowrap">${ago(g.latest)}</td>
      <td>${chip(...(ENDPOINT_CLASS[g.cls] || ["outline", "확인 불가"]))}</td><td class="num muted" aria-hidden="true">›</td></tr>`)}
    </tbody></table>` : empty("미등록 MCP 없음", { filtered: !!endpoint })}${covPager("entries", entriesPage)}`,
    { flush: true, ...(groups.length ? covCount(entriesPage, entriesPage.rows.length) : {}), tools: endpoint ? html`<a class="btn sm" href="#/connections?t=shadow">전체 PC</a>` : "" }) };
}

function showShadowGroup(index) {
  const g = shadowList[index], inv = shadowInventory;
  if (!g || !inv) return;
  const ids = g.endpoints, agents = inv.agents.filter((a) => ids.has(a.endpoint_id));
  const listeners = listenerCoverage((inv.listeners || []).filter((l) => ids.has(l.endpoint_id))).rows, events = (inv.os_events || []).filter((e) => ids.has(e.endpoint_id));
  const query = new URLSearchParams({ t: "new", name: g.label, purpose: "", source: g.transport === "stdio" ? "" : g.ref });
  openDrawer(g.label, html`<div class="row-actions">${chip(...(ENDPOINT_CLASS[g.cls] || ["outline", "확인 불가"]))}
    <a class="btn sm primary" href="#/intake?${query}">도입 신청 만들기</a></div>`, [
    { key: "pcs", label: "PC", n: agents.length, body: html`<table class="data"><thead><tr><th>사용자</th><th>호스트 이름</th><th>마지막 보고</th><th></th></tr></thead><tbody>
      ${agents.map((a) => html`<tr><td>${a.owner_name || "—"}</td><td>${a.hostname || "—"}</td><td class="small">${ago(a.last_seen_at)}</td>
        <td class="num nowrap">${a.managed_state === "quarantined" ? chip("block", "격리") : html`<button class="btn sm danger" type="button" data-act="device-quarantine" data-id="${a.endpoint_id}" data-name="${a.hostname || a.endpoint_id}">PC 격리</button>`}</td></tr>`)}
      </tbody></table>` },
    { key: "files", label: "설정 파일", n: g.entries.length, body: html`<table class="data"><thead><tr><th>엔드포인트</th><th>설정 파일</th><th>출처</th><th>증거</th></tr></thead><tbody>
      ${g.entries.map((e) => recordRow("config", e.id, html`<td>${entityRef(e.endpoint_id)}</td><td class="small mono address">${e.config_path}</td><td class="small">${originLabel(e.origin)}</td><td>${evidenceChip(e.provenance_state)}</td>`))}</tbody></table>` },
    { key: "listeners", label: "수신기", n: listeners.length, body: listeners.length ? html`<table class="data"><thead><tr><th>시각</th><th>엔드포인트</th><th>주소·프로세스</th><th>증거</th></tr></thead><tbody>
      ${listeners.map((l) => recordRow("listener", l.id, html`<td class="small nowrap">${when(l.observedAt)}</td><td>${entityRef(l.endpointId)}</td><td class="small mono address">${l.address}${l.port ? `:${l.port}` : ""}</td><td>${evidenceChip(l.provenance)}</td>`))}</tbody></table>` : empty("수신기 관측 없음") },
    { key: "denials", label: "감시 기록", n: events.length, body: events.length ? html`<table class="data"><thead><tr><th>시각</th><th>엔드포인트</th><th>종류</th><th>대상</th></tr></thead><tbody>
      ${events.map((e) => recordRow("os-event", e.id, html`<td class="nowrap">${when(e.observed_at)}</td><td>${entityRef(e.endpoint_id)}</td>
        <td>${chip(osEventTone(e), osEventKind(e))}</td><td class="mono small address">${osEventTarget(e)}</td>`))}</tbody></table>` : empty("수신된 감시 기록 없음") },
  ]);
}

const CREDENTIAL_STATE = { none: ["block", "만료 없음"], far: ["alert", "기준 일수 초과"], expired: ["block", "만료됨"], ok: ["allow", "정상"] };
const CREDENTIAL_STORAGE = { "plaintext-file": "평문 파일", encrypted: "암호화" };
const credentialExpiry = (r) => (r.expires_at ? when(r.expires_at, { year: true }) : "없음");
function credentialsBody(data) {
  if (!data) return empty("", { failed: true });
  const op = data.operator, em = data.employee, warn = data.no_expiry + data.over_limit;
  const server = (r) => html`<b>${r.server || "미등록 서버"}</b><span class="sub mono small" title="${r.endpoint}">${r.endpoint}</span>`;
  const stateChip = (r) => chip(...(CREDENTIAL_STATE[r.state] || ["outline", r.state]));
  return html`<div class="stack">
    ${warn ? html`<div class="note warn">${data.no_expiry ? html`<p>만료 없는 운영자 자격 ${data.no_expiry}건</p>` : ""}${data.over_limit ? html`<p>만료가 ${data.max_days}일 넘게 남은 운영자 자격 ${data.over_limit}건</p>` : ""}</div>` : ""}
    ${panel("운영자 자격", op.length ? html`<table class="data"><thead><tr><th>서버</th><th>대상 범위</th><th>공유</th><th>보관 형태</th><th>만료</th><th>상태</th><th>마지막 사용</th></tr></thead><tbody>
      ${op.map((r) => html`<tr><td>${server(r)}</td><td>${r.shared ? "전 직원" : `지정 ${r.people}명`}</td><td>${r.shared ? chip("alert", "여러 직원이 사용") : chip("outline", "지정한 직원만")}</td>
        <td>${CREDENTIAL_STORAGE[r.storage] || r.storage}</td><td class="small">${credentialExpiry(r)}</td><td>${stateChip(r)}</td><td class="small">${r.last_used_at ? when(r.last_used_at, { year: true }) : "사용 기록 없음"}</td></tr>`)}</tbody></table>
      <p class="small muted">기준 일수 ${data.max_days}일(배포 설정)</p>` : empty("등록된 운영자 자격 없음"), { flush: true, sub: `${op.length}건` })}
    ${panel("직원 연결 자격", em.length ? html`<table class="data"><thead><tr><th>서버</th><th>직원</th><th>계정</th><th>공유</th><th>보관 형태</th><th>만료</th><th>상태</th><th>마지막 사용</th></tr></thead><tbody>
      ${em.map((r) => html`<tr><td>${server(r)}</td><td>${r.owner || "—"}</td><td>${r.account}</td><td>${chip("outline", "본인만")}</td>
        <td>${CREDENTIAL_STORAGE[r.storage] || r.storage}</td><td class="small">${credentialExpiry(r)}</td><td>${stateChip(r)}</td><td class="small">${r.last_used_at ? when(r.last_used_at, { year: true }) : "사용 기록 없음"}</td></tr>`)}</tbody></table>` : empty("연결된 직원 자격 없음"), { flush: true, sub: `${em.length}건` })}
  </div>`;
}

ROUTES.connections = async (_, tab, query = new URLSearchParams()) => {
  const snapshot = planes();
  const filter = deviceQuery(query, ["endpoint"]);
  const [inv, controls, credentials] = await Promise.all([gw(`endpoint/inventory?classification=shadow,retired-residue${filter.size ? `&${filter}` : ""}`), serverControlTabs(query, snapshot),
    gw("ops/credentials").catch(() => null)]);
  const shadow = await shadowTab(query, inv);
  const count = (s) => integrationItems.filter((i) => i.state === s).length;
  const { current: unapproved, past: unapprovedPast } = splitConnections(integrationItems, unapprovedItem);
  const pastPanel = unapprovedPast.length ? panel("미승인 연결 이력", html`<table class="data"><tbody>${unapprovedPast.slice(0, 5).map((i) => html`<tr class="clickable" tabindex="0" data-act="integration" data-key="${i.key}">
    <td><b>${serviceName(i.name)}</b><span class="sub" title="${i.target || ""}">${targetLabel(i)}</span></td><td class="small">${INTEGRATION_CLASS[i.class] || i.class}</td>
    <td class="small">${[...(i.owners || [])].join(", ") || "—"}</td><td class="small">${approvalLabel(i.approval?.state)}</td>
    <td class="small">마지막 보고 ${ago(i.evidence_at)}</td><td class="num"><button class="btn sm" type="button" data-act="integration" data-key="${i.key}">연동 검토</button></td></tr>`)}</tbody></table>`,
    { flush: true, sub: `${unapprovedPast.length}개` }) : "";
  return {
    html: page({
      head: head("연결 통제"),
      kpis: html`${filterChips([["unapproved", "미승인 연결", unapproved.length, "#/connections?t=items&approval=unapproved"],
        ["unverified", "통제 미검증", UNVERIFIED_STATES.reduce((sum, key) => sum + count(key), 0), "#/connections?t=items&state=bypass_possible"]])}
        ${settingLine("보관 자격", credentials ? `운영자 ${credentials.operator.length}건 · 직원 ${credentials.employee.length}건${credentials.no_expiry + credentials.over_limit ? ` · 점검 필요 ${credentials.no_expiry + credentials.over_limit}건` : ""}` : "조회 실패", "credentials")}
        ${unapproved.length ? panel("미승인 연결", html`<table class="data"><tbody>${unapproved.slice(0, 5).map((i) => html`<tr class="clickable" tabindex="0" data-act="integration" data-key="${i.key}">
          <td><b>${serviceName(i.name)}</b><span class="sub" title="${i.target || ""}">${targetLabel(i)}</span></td><td class="small">${INTEGRATION_CLASS[i.class] || i.class}</td>
          <td class="small">${[...(i.owners || [])].join(", ") || "—"}${i.pcs > 1 ? html`<span class="sub">엔드포인트 ${i.pcs}대</span>` : ""}</td>
          <td class="small">${approvalLabel(i.approval?.state)}</td><td class="small">${discoveredLabel(i.discovered_from)}${i.discovered_at ? html`<span class="sub">${when(i.discovered_at)}</span>` : ""}</td>
          <td class="num"><button class="btn sm" type="button" data-act="integration" data-key="${i.key}">연동 검토</button></td></tr>`)}</tbody></table>`,
          { flush: true, sub: `${unapproved.length}개`, end: unapproved.length > 5 ? html`<a class="btn sm" href="#/connections?t=items&approval=unapproved">전체 보기</a>` : "" }) : ""}
        ${pastPanel}`,
      active: ["items", "shadow", "vendor"].includes(tab) ? tab : "shadow",
      tabs: [shadow, controls[1], controls[0]],
    }),
    charts: {},
  };
};

const VENDOR_CONSOLE = { blocked: "차단", limited: "제한 허용", allowed: "허용", unknown: "확인 불가" };
const CHECK_LABEL = { apparmor_enforcing: "실행 통제", nftables_active: "네트워크 통제", firewall_enforcing: "네트워크 통제", pf_enforcing: "네트워크 통제", protected_configs: "설정 보호", kernel_watch: "MCP 감시", ordinary_account: "일반 계정", user_command_helpers: "사용자 명령 헬퍼 없음" };
function checksChip(checks, row) {
  const entries = Object.entries(checks || {});
  if (!entries.length) return NONE;
  const failed = entries.filter(([, v]) => !v).map(([k]) => protectionLabel(row, k));
  return failed.length ? chip("block", `미충족 ${failed.join(", ")}`) : chip("allow", `정상 ${entries.length}/${entries.length}`);
}
const MCP_TRANSPORT = { stdio: "stdio", "streamable-http": "Streamable HTTP", sse: "SSE", "llm-api": "모델 API 원격 MCP" };
function osEventTone(e) {
  if (e.kind === "watch-health") return e.details?.state === "recovered" && e.details.sensor_state !== "degraded" ? "allow" : "alert";
  if (e.kind !== "mcp-intercepted") return "block";
  return e.details?.action === "block_failed" ? "block" : "outline";
}
function osEventResult(action) {
  if (action === "blocked") return "운영체제가 종료 요청을 수락했습니다. 이 기록만으로 호출 차단 여부를 확인할 수 없습니다.";
  if (action === "block_failed") return "프로세스 종료 요청에 실패했습니다.";
  return "활동을 관측했습니다. 이 기록만으로 게이트웨이 경유 여부를 판단할 수 없습니다.";
}
function osEventKind(e) {
  if (e.kind === "watch-health") {
    if (e.details?.state !== "recovered") return "감시 이상";
    return e.details.sensor_state === "degraded" ? "감시 일부 복구" : "감시 복구";
  }
  if (e.kind === "mcp-intercepted") {
    if (e.details?.action === "block_failed") return "MCP 차단 요청 실패";
    if (e.details?.action === "blocked") return "MCP 종료 요청 수락";
    return "MCP 활동 관측";
  }
  if (e.kind === "kill-attempt") return (e.details || {}).method === "restart" ? "감시 재시작" : "감시 종료 시도";
  return { "network-denied": "네트워크 차단", "execution-denied": "실행 차단" }[e.kind] || "차단 기록";
}
function protectionLabel(row, key) {
  if (key !== "kernel_watch") return CHECK_LABEL[key] || key;
  const platform = String(row.device?.platform || row.platform || "").toLowerCase();
  if (row.detail?.local_sid || platform.startsWith("windows")) return "Windows 감시";
  return platform.startsWith("linux") ? "Linux 커널 감시" : CHECK_LABEL.kernel_watch;
}
function protectionSummary(row) {
  const checks = row.enforcement_checks || row.device?.checks || {};
  return Object.keys(checks).filter((k) => checks[k] === true && CHECK_LABEL[k])
    .map((k) => protectionLabel(row, k)).join(" · ") || "—";
}
function watchCause(d) {
  return ({ ringbuf_drop: "Linux 이벤트 손실", watcher_stall: "감시 응답 지연", etw_lost: "Windows 이벤트 손실",
    scan_fallback: "주기 검사로 전환" })[d.cause] || "감시 상태";
}
function watchEnforcement(d) {
  if (d.enforcement === "unaffected") return "집행 영향 없음";
  if (d.enforcement === "degraded") return "집행 기능 저하";
  return "영향 미확인";
}
function watchDetails(d, stale = false) {
  const count = (v) => Number.isSafeInteger(v) && v >= 0 ? v : "—";
  const time = (v) => v && Number.isFinite(Date.parse(v)) ? when(v, { seconds: true }) : "—";
  return [["센서", d.sensor === "kernel_watch" ? "Linux" : d.sensor === "windows_watch" ? "Windows" : "—"],
    ["원인", watchCause(d)],
    ...(d.open_causes ? [["다른 미복구 원인", String(d.open_causes).split(",").map((cause) => watchCause({cause})).join(" · ")]] : []),
    [stale ? "마지막 집행 상태" : d.sensor_state === "degraded" && d.state === "recovered" ? "복구 원인 집행 상태" : "집행 상태", watchEnforcement(d)],
    ["구간 손실", count(d.dropped)],
    ["기동 후 누적 손실", count(d.dropped_total)], ["시작", time(d.since)], ["최근 관측", time(d.until)],
    ["마지막 정상", time(d.last_ok_at)]];
}
function osEventTarget(e) {
  if (e.kind === "watch-health") return [watchCause(e.details || {}), watchEnforcement(e.details || {})].join(" · ");
  const d = e.details || {};
  if (e.kind === "mcp-intercepted") return `${d.target || d.server_name || "—"}${d.tool ? ` ${d.tool}` : ""}`;
  if (e.kind === "kill-attempt") return d.process || "—";
  if (e.kind === "network-denied") return `${d.destination_ip || "—"}${d.destination_port ? `:${d.destination_port}` : ""}${d.protocol ? ` ${d.protocol}` : ""}`;
  return d.executable || d.operation || "—";
}
const SIGNUP_STATUS = { pending: ["approval", "대기"], approved: ["allow", "승인"], rejected: ["block", "거부"] };
const MANAGED_EVENT = {
  "registration-conflict": ["alert", "장치 등록 충돌"],
  "kit-issued": ["outline", "설치 파일 발급"], enrolled: ["approval", "설치 보고"], activated: ["allow", "활성화"],
  quarantined: ["block", "격리"], revoked: ["outline", "등록 해제"], "unmanaged-login-denied": ["block", "미관리 로그인 거부"],
  "token-denied": ["block", "토큰 거부"], "mcp-auth-denied": ["block", "MCP 인증 거부"],
};
const managedEventDetail = (d) => d?.owner_mismatch ? "소유자 불일치" : (d && (d.reason || d.note || (d.actor ? `처리 ${d.actor}` : "") || (d.expires_at ? `${when(d.expires_at)}까지` : ""))) || "—";

let peopleAccounts = [];
let integrationItems = [];
const chartRow = (...boxes) => html`<div class="grid c${boxes.length} chart-row">${boxes.map(([title, id, label]) => panel(title, chartBox(id, label, "sm")))}</div>`;
const sinceDay = () => new URLSearchParams({ event_kind: "tools/call", source: "business", since: new Date(Date.now() - 86400000).toISOString(), until: new Date().toISOString() });
const PC_STAGE = { none: ["outline", "—"], signed: ["outline", "미연결"], installed: ["approval", "설치 보고"], active: ["allow", "연결됨"] };
const USER_STATE = { active: ["allow", "사용"], disabled: ["block", "계정 중지"], locked: ["alert", "잠김"], deleted: ["outline", "삭제됨"] };
const USER_FILTERS = [["", "전체"], ["active", "사용"], ["disabled", "계정 중지"], ["locked", "잠김"], ["deleted", "삭제됨"]];
let peopleList = [];
let peopleAgents = [];
let peopleSuspensions = [];
ROUTES.people = async (_, tab, query = new URLSearchParams()) => {
  const soft = (promise, fallback) => promise.catch(() => fallback);
  const [{ accounts }, { accounts: deletedAccounts }, signupData, identity, { suspensions }, inv, analysis, , orgStops] = await Promise.all([
    api("/api/accounts"), soft(api("/api/accounts/deleted"), { accounts: [] }), soft(api("/api/signup-requests?status=pending"), { requests: [] }),
    soft(api("/api/identity"), { provider: "local", bindings: [] }), gw("suspensions"),
    soft(gw("endpoint/inventory"), { agents: [] }), soft(gw(`activity/analysis?${sinceDay()}`), null), loadOrgUnits(),
    soft(gw("org-suspensions"), null)]);
  peopleAccounts = accounts;
  peopleAgents = inv.agents || [];
  peopleSuspensions = suspensions;
  const cards = userCards(accounts, deletedAccounts, signupData.requests, suspensions);
  const stateFilter = USER_FILTERS.some(([value]) => value === query.get("status")) ? query.get("status") : "";
  const all = userRows(accounts, deletedAccounts, peopleAgents, peopleStats(analysis?.people));
  peopleList = all;
  const orgFilter = query.get("org") === "none" ? "none" : orgUnitList.find((u) => u.id === query.get("org"))?.id || "";
  const rows = all.filter((a) => (!stateFilter || a.state === stateFilter)
    && (!orgFilter || (orgFilter === "none" ? !a.org_unit_id && a.role !== "admin" : a.org_unit_id === orgFilter)));
  const filterHref = (value) => `#/people?${new URLSearchParams({ t: "accounts", ...(value ? { status: value } : {}), ...(orgFilter ? { org: orgFilter } : {}) })}`;
  const orgHref = (value) => `#/people?${new URLSearchParams({ t: "accounts", ...(stateFilter ? { status: stateFilter } : {}), ...(value ? { org: value } : {}) })}`;
  const unassigned = all.filter((a) => a.state !== "deleted" && a.role !== "admin" && !a.org_unit_id).length;
  const orgBar = orgUnitList.length ? html`<label class="inline-filter">조직<select data-nav-select aria-label="조직">
    ${[["", "전체"], ...orgUnitList.map((u) => [u.id, `${u.name} (${u.members})`]), ...(unassigned ? [["none", `미지정 (${unassigned})`]] : [])].map(([value, label]) =>
      html`<option value="${orgHref(value)}" ${value === orgFilter ? raw("selected") : ""}>${label}</option>`)}</select></label>` : "";
  const stateCount = (state) => all.filter((a) => a.state === state).length;
  const chips = filterChips([
    ["", "전체", all.length - cards.deleted, filterHref("")],
    ["active", "사용 중", cards.active, filterHref("active")],
    cards.disabled || stateFilter === "disabled" ? ["disabled", "계정 중지", cards.disabled, filterHref("disabled")] : null,
    stateCount("locked") ? ["locked", "잠김", stateCount("locked"), filterHref("locked")] : null,
    cards.deleted ? ["deleted", "삭제됨", cards.deleted, filterHref("deleted")] : null,
    cards.stopped ? ["suspensions", "MCP 이용 제한", cards.stopped, "#/people?t=suspensions"] : null,
    cards.pending ? ["signups", "가입 대기", cards.pending, "#/overview?t=todo&f=people"] : null], stateFilter);
  const ssoLine = identity.provider === "oidc" ? settingLine("SSO", `${identity.configured ? "사용" : "설정 필요"} · 연결된 계정 ${identity.bindings.length}건`, "sso") : "";
  return {
    html: page({
      head: head("사용자", { actions: html`<button class="btn primary" type="button" data-act="account-invite">사용자 초대</button>` }),
      active: ["accounts", "suspensions"].includes(tab) ? tab : "accounts",
      tabs: [
        { key: "accounts", label: "사용자", body: html`<div class="stack">${chips}${orgBar}${ssoLine}${panel("사용자", html`<table class="data"><thead><tr><th>이름</th><th>조직</th><th>역할</th><th>상태</th><th>엔드포인트</th><th class="num">호출 · 차단 24시간</th><th></th></tr></thead><tbody id="account-list">
          ${rows.map((a) => html`<tr class="${a.state === "deleted" ? "" : "clickable"}" tabindex="0" data-act="${a.state === "deleted" ? "" : "person"}" data-id="${a.user_id}"><td><b>${a.display_name}</b> <span class="muted small">${a.email && ![a.display_name, a.user_id].includes(a.email) ? a.email : ""}</span></td><td>${a.department || (a.role === "admin" ? "—" : html`<span class="muted">미지정</span>`)}</td><td>${ROLE[a.role] || a.role}</td>
            <td>${chip(...(USER_STATE[a.state] || ["", a.state]))}</td>
            <td>${a.stage === "none" ? NONE : html`${chip(...PC_STAGE[a.stage])}${a.pcs > 1 ? html`<span class="sub">${a.pcs}대</span>` : ""}`}</td>
            <td class="num">${a.state === "deleted" ? "—" : html`${a.calls} · <span class="${a.blocked ? "bad-text" : ""}">${a.blocked}</span>`}</td>
            <td class="num">${a.state === "deleted" ? html`<button class="btn sm primary" type="button" data-act="account-restore" data-id="${a.user_id}" data-name="${a.display_name}">복구</button>`
              : a.user_id === viewer.user_id ? html`<span class="small muted">본인</span>` : html`<span class="muted" aria-hidden="true">›</span>`}</td></tr>`)}
          </tbody></table>${rows.length ? "" : empty("사용자 없음", { filtered: !!stateFilter || !!orgFilter })}<p class="empty" role="status" data-list-empty="account-list" hidden>조건에 맞는 결과 없음</p>`,
          { flush: true, tools: listToolbar("account-list", "이름·이메일·조직 검색") })}</div>` },
        { key: "suspensions", label: "MCP 이용 제한",
          body: html`<div class="stack">${panel("MCP 이용 제한", html`<table class="data"><thead><tr><th>사용자</th><th>서버</th><th>사유</th><th>중지</th><th>해제 예정</th><th>상태</th><th>재개</th><th></th></tr></thead><tbody>
            ${suspensions.map((x) => html`<tr><td>${x.display_name || "—"}</td><td>${x.server_name || x.server_id}</td><td class="small">${short(x.reason, 60)}</td>
              <td class="small nowrap">${when(x.suspended_at)} · ${x.suspended_by || "—"}</td>
              <td class="small">${x.expires_at ? when(x.expires_at) : "—"}</td>
              <td>${x.resumed_at ? chip("allow", "재개") : chip("block", "중지")}</td>
              <td class="small">${x.resumed_at ? html`${when(x.resumed_at)} · ${x.resumed_by || "—"}` : "—"}</td>
              <td class="num">${x.resumed_at ? "" : html`<button class="btn sm primary" data-act="suspend-resume" data-id="${x.id}" data-name="${x.display_name || ""}" data-server="${x.server_name || x.server_id}">재개</button>`}</td></tr>`)}
            </tbody></table>${suspensions.length ? "" : empty("중지한 이용 없음")}`, { flush: true })}
            ${panel("조직 이용 제한", !orgStops ? empty("", { failed: true }) : html`<table class="data"><thead><tr><th>조직</th><th>서버</th><th>사유</th><th>중지</th><th></th></tr></thead><tbody>
            ${orgStops.suspensions.map((x) => html`<tr><td>${x.org_name}</td><td>${x.server_name || x.server_id}</td><td class="small">${short(x.reason, 60)}</td>
              <td class="small nowrap">${when(x.suspended_at)} · ${x.suspended_by || "—"}</td>
              <td class="num"><button class="btn sm primary" data-act="org-resume" data-org="${x.org_unit_id}" data-server="${x.server_id}" data-name="${x.org_name}">재개</button></td></tr>`)}
            </tbody></table>${orgStops.suspensions.length ? "" : empty("중지한 이용 없음")}`, { flush: true })}</div>` },
      ],
    }),
    charts: {},
  };
};

ROUTES.orgs = async (_, tab) => {
  const soft = (promise, fallback) => promise.catch(() => fallback);
  const [{ accounts }, inv, , orgStops, access] = await Promise.all([api("/api/accounts"), soft(gw("endpoint/inventory"), { agents: [] }),
    loadOrgUnits(), soft(gw("org-suspensions"), null), soft(api("/api/org-access"), null)]);
  accessData = access;
  accessDraft = new Map();
  peopleAccounts = accounts;
  peopleAgents = inv.agents || [];
  peopleList = userRows(accounts, [], peopleAgents, {});
  const unassigned = peopleList.filter((a) => a.role !== "admin" && !a.org_unit_id).length;
  const listHref = (value) => `#/people?${new URLSearchParams({ t: "accounts", org: value })}`;
  return {
    html: page({
      head: head("조직", { actions: html`<button class="btn primary" type="button" data-act="org-create">조직 추가</button>` }),
      active: tab,
      tabs: [{ key: "orgs", label: "조직", body: html`<div class="stack">${panel("조직", orgUnitsFailed ? empty("", { failed: true }) : html`<table class="data"><thead><tr><th>조직</th><th class="num">구성원</th><th class="num">조직 지정 MCP</th><th class="num">이용 제한</th><th class="num">엔드포인트</th><th></th></tr></thead><tbody id="org-list">
          ${orgUnitList.map((u) => html`<tr class="clickable" tabindex="0" data-act="org-unit" data-id="${u.id}"><td><b>${u.name}</b>${u.inactive_members ? html`<span class="sub">중지·잠김 ${u.inactive_members}</span>` : ""}</td>
            <td class="num">${u.members}</td><td class="num">${u.org_servers}</td><td class="num ${u.suspended_servers ? "bad-text" : ""}">${u.suspended_servers}</td><td class="num">${u.devices}</td>
            <td class="num muted" aria-hidden="true">›</td></tr>`)}
          ${unassigned ? html`<tr class="clickable" tabindex="0" data-act="goto" data-href="${listHref("none")}"><td class="muted">미지정</td><td class="num">${unassigned}</td><td></td><td></td><td></td><td class="num muted" aria-hidden="true">›</td></tr>` : ""}
        </tbody></table>${orgUnitList.length ? "" : empty("조직 없음")}`, { flush: true, tools: orgUnitList.length ? listToolbar("org-list", "조직 검색") : "" })}
        ${panel("조직 이용 제한", !orgStops ? empty("", { failed: true }) : orgStops.suspensions.length ? html`<table class="data"><thead><tr><th>조직</th><th>서버</th><th>사유</th><th>중지</th><th></th></tr></thead><tbody>
          ${orgStops.suspensions.map((x) => html`<tr><td>${x.org_name}</td><td>${x.server_name || x.server_id}</td><td class="small">${short(x.reason, 60)}</td>
            <td class="small nowrap">${when(x.suspended_at)} · ${x.suspended_by || "—"}</td>
            <td class="num"><button class="btn sm primary" data-act="org-resume" data-org="${x.org_unit_id}" data-server="${x.server_id}" data-name="${x.org_name}">재개</button></td></tr>`)}
          </tbody></table>` : empty("중지한 이용 없음"), { flush: true })}</div>` },
        { key: "access", label: "MCP 사용 범위", body: panel("MCP 사용 범위", access ? html`<div id="org-access-wrap">${accessBody()}</div>` : empty("", { failed: true }),
          { flush: true, tools: access?.servers.length ? listToolbar("org-access", "MCP 검색") : "" }) }],
    }),
    charts: {},
  };
};

// MCP 사용 범위: every unit against every approved server. Cell changes stay in accessDraft until saved; saving sends
// one audience change per server (registry/servers/{id}/audience), the same request the server's own dialog sends.
let accessData = null;
let accessDraft = new Map();
const accessRow = (s) => accessDraft.get(s.server_id) || { basis: s.basis, org_ids: s.org_ids };
const accessSame = (s, row) => row.basis === s.basis && row.org_ids.length === s.org_ids.length && row.org_ids.every((id) => s.org_ids.includes(id));
const accessStopped = (orgId, serverId) => (accessData?.suspensions || []).some((x) => x.org_unit_id === orgId && x.server_id === serverId);
const ACCESS_BASIS = { all: "전체 직원", org: "조직 지정", people: "개인 지정" };
const accessLabel = (s, row) => row.basis === "org" ? `조직 지정 · ${row.org_ids.map((id) => accessData.units.find((u) => u.id === id)?.name || "—").join(", ") || "없음"}`
  : row.basis === "people" ? `개인 지정 ${s.people}명` : ACCESS_BASIS.all;
function accessCell(s, u) {
  const row = accessRow(s), stopped = accessStopped(u.id, s.server_id);
  if (row.basis === "all") {
    return html`<td class="access-cell"><span class="access-mark ${stopped ? "stopped" : "all"}" title="${stopped ? "이용 중지" : "전체 직원"}">${stopped ? "중지" : "전체"}</span></td>`;
  }
  const on = row.org_ids.includes(u.id), changed = on !== (s.basis === "org" && s.org_ids.includes(u.id));
  return html`<td class="access-cell"><button type="button" class="access-toggle${on ? " on" : ""}${changed ? " changed" : ""}${on && stopped ? " stopped" : ""}"
    aria-pressed="${on}" data-act="access-toggle" data-server="${s.server_id}" data-org="${u.id}" title="${s.display_name} · ${u.name}">${on ? (stopped ? "중지" : "허용") : ""}</button></td>`;
}
function accessBody() {
  const { units, servers } = accessData;
  if (!servers.length) return empty("승인된 MCP 없음");
  if (!units.length) return empty("조직 없음");
  const changes = [...accessDraft.keys()].length;
  return html`<div class="access-scroll"><table class="data access-grid"><thead><tr><th scope="col">MCP</th><th scope="col">범위</th>
    ${units.map((u) => html`<th scope="col" class="access-org"><button type="button" class="link" data-act="org-unit" data-id="${u.id}">${u.name}</button><span class="sub">${u.members}명 · MCP ${servers.filter((s) => {
      const row = accessRow(s);
      return (row.basis === "all" || row.org_ids.includes(u.id)) && !accessStopped(u.id, s.server_id);
    }).length}</span></th>`)}</tr></thead>
    <tbody id="org-access">${servers.map((s) => {
      const row = accessRow(s);
      return html`<tr data-search="${s.display_name} ${s.server_id}"${accessDraft.has(s.server_id) ? raw(' class="changed"') : ""}>
        <th scope="row"><a href="#/servers/${encodeURIComponent(s.server_id)}"><b>${s.display_name}</b></a></th>
        <td><button type="button" class="access-range ${row.basis}${row.basis !== s.basis ? " changed" : ""}" data-act="access-range" data-server="${s.server_id}">${row.basis === "people" ? `개인 지정 ${s.people}명` : ACCESS_BASIS[row.basis]}</button></td>
        ${units.map((u) => accessCell(s, u))}</tr>`;
    })}</tbody></table></div>
    <div class="access-bar" ${changes ? "" : raw("hidden")}><span>변경 <b>${changes}</b>건</span>
      <button class="btn sm" type="button" data-act="access-cancel">취소</button>
      <button class="btn sm primary" type="button" data-act="access-save">저장</button></div>`;
}
function redrawAccess() {
  const wrap = document.getElementById("org-access-wrap");
  if (!wrap) return;
  wrap.innerHTML = String(accessBody());
  const search = document.querySelector('[data-list-search="org-access"]');
  if (search?.value) search.dispatchEvent(new Event("input", { bubbles: true }));
}
function stageAccess(s, row) {
  if (accessSame(s, row)) accessDraft.delete(s.server_id);
  else accessDraft.set(s.server_id, row);
  redrawAccess();
}
// One audience request per server; units come from the server's own list plus the change, so the order of saves
// across servers does not matter.
async function saveAudience(serverId, row) {
  const body = row.basis === "all" ? { audience: "all", users: [], org_ids: [] } : { audience: "departments", users: [], org_ids: row.org_ids };
  return gw(`registry/servers/${encodeURIComponent(serverId)}/audience`, { method: "POST", body }).then(() => null, (error) => error);
}

const SETTINGS_SECTIONS = [["mode", "집행 모드"], ["preapproval", "선허용"], ["alerts", "경보 수신처"],
  ["credentials", "자격"], ["retention", "보존·감사"], ["status", "시스템 상태"], ["sso", "SSO"]];
const ENFORCEMENT_LABEL = { enforce: ["allow", "집행"], monitor: ["alert", "관찰"] };
function retentionPanel(retention) {
  return panel("보존 기간", retention ? kv([["보존 기간", `${retention.days}일`], ["관할", (retention.jurisdictions || []).join(", ") || "—"],
    ["하한", `${retention.floor_days}일`], ["변경", retention.updated_at ? when(retention.updated_at) : "—"]]) : empty("", { failed: true }),
    { end: retention ? html`<button class="btn" type="button" data-act="audit-retention" data-days="${retention.days}" data-floor="${retention.floor_days}"
      data-jurisdictions="${JSON.stringify(retention.jurisdictions || [])}">변경</button>` : "" });
}
function ssoBody(identity) {
  return html`<div class="stack">
    ${panel("SSO", kv([["로그인 방식", identity.label || "SSO"], ["상태", identity.configured ? "사용" : "설정 필요"], ["발급자", identity.issuer || "—"]]),
      { end: identity.configured ? html`<button class="btn sm primary" data-act="identity-bind">SSO 계정 연결</button>` : "" })}
    ${panel("연결된 SSO 계정", identity.bindings.length ? html`<table class="data"><thead><tr><th>사용자</th><th>SSO 계정</th><th>연결</th><th></th></tr></thead><tbody>${identity.bindings.map((b) => html`<tr><td>${b.principal}</td><td class="mono">${b.subject}</td><td>${b.linked_by} · ${when(b.linked_at)}</td><td class="num"><button class="btn sm danger" data-act="identity-unbind" data-id="${b.id}">연결 해제</button></td></tr>`)}</tbody></table>` : empty("연결된 계정 없음"), { flush: true })}</div>`;
}
async function settingsSection(key, identity) {
  if (key === "mode") {
    const data = await gw("enforcement").catch(() => null);
    if (!data) return { body: empty("", { failed: true }) };
    const monitor = data.enforcement === "monitor";
    return { body: panel("집행 모드", kv([["현재 모드", chip(...ENFORCEMENT_LABEL[data.enforcement] || ["outline", data.enforcement])]]),
      { end: html`<button class="btn" type="button" data-act="enforcement" data-mode="${monitor ? "enforce" : "monitor"}">${monitor ? "집행 모드로 전환" : "관찰 모드로 전환"}</button>` }) };
  }
  if (key === "preapproval") {
    return { body: preapprovalBody(await gw("provisional/settings").catch(() => null)) };
  }
  if (key === "alerts") return { body: recipientsPanel(await gw("ops/alert-recipients").catch(() => null)) };
  if (key === "credentials") return { body: credentialsBody(await gw("ops/credentials").catch(() => null)) };
  if (key === "retention") return { body: retentionPanel(await gw("audit/retention").catch(() => null)) };
  if (key === "sso") return { body: ssoBody(identity) };
  const [o, lat, net] = await Promise.all([gw("overview").catch(() => ({ servers: [] })), gw("latency").catch(() => null), gw("endpoint/network-quality").catch(() => null)]);
  const serverName = Object.fromEntries((o.servers || []).map((server) => [server.id, server.display_name || server.id]));
  return { body: performancePanels(lat, net, serverName), after: () => startSystemMetrics() };
}
ROUTES.settings = async (_, tab, query = new URLSearchParams()) => {
  const identity = await api("/api/identity").catch(() => ({ provider: "local", bindings: [] }));
  const sections = SETTINGS_SECTIONS.filter(([key]) => key !== "sso" || identity.provider === "oidc");
  const key = sections.some(([k]) => k === query.get("s")) ? query.get("s") : "mode";
  const section = await settingsSection(key, identity);
  return {
    html: html`${head("설정")}<div class="settings-layout"><nav class="settings-nav" aria-label="설정 구역">${sections.map(([k, label]) => html`<a href="#/settings?s=${k}" ${k === key ? raw('aria-current="page"') : ""}>${label}</a>`)}</nav>
      <div class="settings-body">${section.body}</div></div>`,
    after: section.after,
  };
};

async function showPerson(id) {
  const seq = routeSeq, detail = ++detailSeq;
  const a = peopleList.find((row) => row.user_id === id && row.state !== "deleted");
  if (!a) return;
  const own = a.user_id === viewer.user_id;
  const [recent, consents] = await Promise.all([
    gw(`activity?${new URLSearchParams({ principal: a.token, event_kind: "tools/call", limit: "10" })}`).catch(() => null),
    api(`/api/accounts/${encodeURIComponent(id)}/consents`).catch(() => null)]);
  if (seq !== routeSeq || detail !== detailSeq) return;
  rememberDetail(id, "person");
  const pcs = peopleAgents.filter((p) => p.owner_token === a.token && p.status !== "revoked");
  const limits = peopleSuspensions.filter((x) => x.user_token === a.token);
  const editable = a.role !== "admin" || viewer.user_id === "root";
  const stop = a.status === "active" ? html`<button class="btn sm danger" type="button" data-act="account-status" data-id="${a.user_id}" data-name="${a.display_name}" data-status="disabled">계정 중지</button>`
    : html`<button class="btn sm primary" type="button" data-act="account-status" data-id="${a.user_id}" data-name="${a.display_name}" data-status="active">계정 재개</button>`;
  const orgChange = own || a.user_id === "root" ? "" : html`<button class="btn sm" type="button" data-act="account-org" data-id="${a.user_id}" data-name="${a.display_name}" data-org="${a.org_unit_id || ""}">조직 변경</button>`;
  const more = own ? "" : html`<button type="button" data-act="suspend-open" data-token="${a.token}" data-name="${a.display_name}">MCP 이용 중지</button>
    <button type="button" data-act="suspend-all" data-token="${a.token}" data-name="${a.display_name}">전체 MCP 이용 중지</button>
    <button type="button" data-act="resume-all" data-token="${a.token}" data-name="${a.display_name}">전체 MCP 이용 재개</button>
    ${editable ? html`<button type="button" data-act="account-password" data-id="${a.user_id}" data-name="${a.display_name}" data-role="${a.role}">비밀번호 재설정</button>
      <button type="button" data-act="account-rename" data-id="${a.user_id}" data-name="${a.display_name}">아이디 변경</button>` : ""}
    ${a.role === "employee" ? html`<button type="button" data-act="account-kit" data-id="${a.user_id}" data-name="${a.display_name}" data-mode="${a.ai_gateway_only ? "managed" : "gateway"}">${a.ai_gateway_only ? "관리형 PC(키트) 필수로" : "키트 없이 게이트웨이만 사용"}</button>` : ""}
    ${a.user_id !== "root" ? html`<button type="button" class="danger" data-act="account-delete" data-id="${a.user_id}" data-name="${a.display_name}">삭제</button>` : ""}`;
  const calls = recent?.rows || [];
  openDrawer("사용자", html`${detailHead({ title: a.display_name, status: chip(...(USER_STATE[a.state] || ["", a.state])), primary: own ? "" : html`${orgChange}${stop}`, more })}
    ${kv([["아이디", a.user_id], ["이메일", a.email && a.email !== a.user_id ? a.email : ""], ["조직", a.department || "미지정"], ["역할", ROLE[a.role] || a.role],
      ...(a.role === "employee" ? [["PC 키트", a.ai_gateway_only ? chip("alert", "키트 없이 게이트웨이만") : chip("allow", "관리형 PC 필수")]] : []),
      ["호출 · 차단 24시간", `${a.calls} · ${a.blocked}`]])}`, [
    { key: "endpoints", label: "엔드포인트", n: pcs.length, body: pcs.length ? html`<table class="data"><thead><tr><th>호스트 이름</th><th>등록 상태</th><th>최근 보고</th><th></th></tr></thead><tbody>
      ${pcs.map((p) => html`<tr class="clickable" tabindex="0" data-act="endpoint-device" data-id="${p.endpoint_id}"><td>${p.hostname || "—"} <span class="muted small">${osName(p.platform)}</span></td>
        <td>${endpointState(p)}</td><td class="small nowrap">${reportCell(p)}</td><td class="num muted" aria-hidden="true">›</td></tr>`)}</tbody></table>` : empty("등록된 엔드포인트 없음") },
    { key: "calls", label: "최근 호출", n: recent ? calls.length : undefined, body: !recent ? empty("", { failed: true }) : html`${calls.length ? html`<table class="data"><thead><tr><th>시각</th><th>서버 · 도구</th><th>결과</th></tr></thead><tbody>
      ${calls.map((r) => html`<tr class="clickable tone-${(DECISION[r.decision] || ["none"])[0]}" tabindex="0" data-act="decision" data-id="${r.id}"><td class="nowrap">${when(r.at, { seconds: true })}</td>
        <td><b>${r.server_name || r.server}</b><span class="sub mono">${breakName(r.tool)}</span></td><td>${decisionChip(r.decision)}</td></tr>`)}</tbody></table>` : empty("호출 없음")}
      <div class="row-actions"><a class="btn sm" href="#/activity?${new URLSearchParams({ person: a.display_name })}">호출 전체 보기</a></div>` },
    { key: "limits", label: "이용 제한", n: limits.filter((x) => !x.resumed_at).length || undefined, body: limits.length ? html`<table class="data"><thead><tr><th>서버</th><th>사유</th><th>중지</th><th>상태</th><th></th></tr></thead><tbody>
      ${limits.map((x) => html`<tr><td>${x.server_name || x.server_id}</td><td class="small">${short(x.reason, 60)}</td><td class="small nowrap">${when(x.suspended_at)}</td>
        <td>${x.resumed_at ? chip("allow", "재개") : chip("block", "중지")}</td>
        <td class="num">${x.resumed_at ? "" : html`<button class="btn sm primary" data-act="suspend-resume" data-id="${x.id}" data-name="${a.display_name}" data-server="${x.server_name || x.server_id}">재개</button>`}</td></tr>`)}</tbody></table>` : empty("중지한 이용 없음") },
    { key: "consents", label: "동의", n: consents ? consents.consents.length : undefined, body: !consents ? empty("", { failed: true }) : consents.consents.length ? html`<table class="data"><thead><tr><th>서버 · 도구</th><th>데이터 등급</th><th>상태</th><th>결정</th></tr></thead><tbody>
      ${consents.consents.map((c) => html`<tr><td><b>${c.server_id}</b><span class="sub mono">${c.tool_name}</span></td><td>${DATA_CLASS[c.grade] || c.grade}</td>
        <td>${chip(...(CONSENT_STATUS[c.status] || ["outline", c.status]))}</td><td class="small nowrap">${c.decided_at ? when(c.decided_at) : "—"}</td></tr>`)}</tbody></table>` : empty("동의 기록 없음") },
  ]);
}

const orgMoveText = (r) => {
  const moved = (r.moved || []).length, revoked = (r.propagation?.revoked || []).reduce((n, x) => n + x.servers.length, 0);
  if (r.propagation?.error) return `${moved}명 이동 · 권한 반영 대기`;
  return moved ? `${moved}명 이동${revoked ? ` · 회수 ${revoked}건` : ""}` : "변경 없음";
};
const ORG_BASIS = { all: ["allow", "전체 직원"], org: ["approval", "조직 지정"], "other-org": ["outline", "다른 조직"], people: ["outline", "개인 지정"] };
async function showOrg(id, tab = "members") {
  const seq = routeSeq, detail = ++detailSeq;
  const u = orgUnitList.find((row) => row.id === id);
  if (!u) return;
  const servers = await api(`/api/org-units/${id}/servers`).catch(() => null);
  if (seq !== routeSeq || detail !== detailSeq) return;
  rememberDetail(id, "org-unit");
  if (tab !== "members" && current.query.get("dt") !== tab) {
    current.query.set("dt", tab);
    history.replaceState(history.state, "", routeHash());
  }
  const members = peopleList.filter((a) => a.org_unit_id === id && a.state !== "deleted");
  const usable = (servers?.servers || []).filter((x) => x.basis === "all" || x.basis === "org");
  const stops = usable.filter((x) => x.suspension);
  const more = html`<button type="button" data-act="org-rename" data-id="${id}" data-name="${u.name}">이름 변경</button>
    <button type="button" class="danger" data-act="org-retire" data-id="${id}" data-name="${u.name}">삭제</button>`;
  openDrawer("조직", html`<div data-org-detail="${id}">${detailHead({ title: u.name, primary: html`<button class="btn sm primary" type="button" data-act="org-add-members" data-id="${id}" data-name="${u.name}">구성원 추가</button>`, more })}
    ${kv([["구성원", `${u.members}명`], ["조직 지정 MCP", `${u.org_servers}`], ["이용 제한", `${u.suspended_servers}`], ["엔드포인트", `${u.devices}`]])}</div>`, [
    { key: "members", label: "구성원", n: members.length, body: html`<div data-org-detail="${id}">${members.length ? html`<table class="data"><thead><tr><th></th><th>이름</th><th>역할</th><th>상태</th><th>엔드포인트</th></tr></thead><tbody>
      ${members.map((a) => html`<tr><td><input type="checkbox" name="member" value="${a.user_id}" aria-label="${a.display_name}" /></td>
        <td><a href="#/people?${new URLSearchParams({ t: "accounts", detail_kind: "person", detail_id: a.user_id })}"><b>${a.display_name}</b></a><span class="sub">${a.user_id}</span></td>
        <td>${ROLE[a.role] || a.role}</td><td>${chip(...(USER_STATE[a.state] || ["", a.state]))}</td>
        <td>${a.stage === "none" ? NONE : chip(...PC_STAGE[a.stage])}</td></tr>`)}</tbody></table>
      <div class="row-actions"><button class="btn sm" type="button" data-act="org-move-members">선택 구성원 이동</button></div>` : empty("구성원 없음")}</div>` },
    { key: "servers", label: "사용 가능 MCP", n: servers ? usable.length : undefined, body: !servers ? empty("", { failed: true }) : html`<div data-org-detail="${id}">${usable.length ? html`<table class="data"><thead><tr><th></th><th>서버</th><th>근거</th><th>상태</th><th></th></tr></thead><tbody>
      ${usable.map((x) => html`<tr><td>${x.suspension ? "" : html`<input type="checkbox" name="server" value="${x.server_id}" aria-label="${x.display_name}" />`}</td>
        <td><a href="#/servers/${encodeURIComponent(x.server_id)}"><b>${x.display_name}</b></a></td><td>${chip(...ORG_BASIS[x.basis])}</td>
        <td>${x.suspension ? html`${chip("block", "이용 중지")}<span class="sub">${short(x.suspension.reason, 40)}</span>` : chip("allow", "사용 가능")}</td>
        <td class="num">${x.suspension ? html`<button class="btn sm primary" type="button" data-act="org-resume" data-org="${id}" data-server="${x.server_id}" data-name="${u.name}">재개</button>` : ""}</td></tr>`)}</tbody></table>
      <div class="row-actions"><button class="btn sm primary" type="button" data-act="org-grant" data-name="${u.name}">MCP 허용</button>
        <button class="btn sm" type="button" data-act="org-revoke" data-name="${u.name}">선택 서버 허용 해제</button>
        <button class="btn sm danger" type="button" data-act="org-suspend" data-name="${u.name}">선택 서버 이용 중지</button>
        ${stops.length > 1 ? html`<button class="btn sm" type="button" data-act="org-resume" data-org="${id}" data-servers="${stops.map((x) => x.server_id).join(",")}" data-name="${u.name}">전체 재개</button>` : ""}</div>`
      : html`${empty("사용 가능한 MCP 없음")}<div class="row-actions"><button class="btn sm primary" type="button" data-act="org-grant" data-name="${u.name}">MCP 허용</button></div>`}</div>` },
  ]);
}

const MANAGED_STATE = { active: "활성", pending: "활성화 대기", quarantined: "격리" };
const MANAGED_TONE = { active: "allow", pending: "approval", quarantined: "block" };
const deviceQuery = (query = current.query, keys = ["endpoint", "q", "state"]) => new URLSearchParams([...query].filter(([k, v]) => keys.includes(k) && v));
const listFilter = (list) => deviceQuery(current.query, list === "full_entries" ? undefined : ["endpoint"]);
let endpointList = [];
const endpointState = (r) => r.managed_state && MANAGED_STATE[r.managed_state] ? chip(MANAGED_TONE[r.managed_state], MANAGED_STATE[r.managed_state]) : chip("outline", "관리되지 않음");
const osName = (platform) => PLATFORM[String(platform || "").split(/[\s-]/)[0].toLowerCase()] || String(platform || "");
const REPORT_CHIP = { never: ["outline", "연결된 적 없음"], delayed: ["alert", "연결 끊김"], stale: ["block", "24시간 이상 미보고"] };
const reportCell = (r) => {
  const state = reportState(r), seen = seenAt(r);
  const at = when(seen, { year: true, seconds: true });
  return state === "fresh" ? html`<span title="${at}">${ago(seen)}</span>`
    : html`${chip(...REPORT_CHIP[state])}<span class="sub" title="${at}">${ago(seen)}</span>`;
};
function endpointChecks(r) {
  const checks = r.enforcement_checks || r.device?.checks || {};
  if (!Object.keys(checks).length) return NONE;
  if (Object.values(checks).some((ok) => !ok)) return checksChip(checks, r);
  return reportState(r) === "fresh" ? html`${checksChip(checks, r)}<span class="sub">${protectionSummary(r)}</span>`
    : html`${chip("outline", "마지막 확인 정상")}<span class="sub">${ago(r.device?.evidence_at || r.heartbeat_at || r.last_seen_at)}</span>`;
}
function registrationNotice(inv) {
  if (inv.registration_restricted !== true) return "";
  return html`<div class="setting-line" data-registration-restriction>
    ${chip("alert", "신규 PC 등록 제한 중")}<span>전체 조직 · Windows/Linux</span>
    <button class="btn sm" type="button" data-act="allow-current-account">현재 계정으로 신규 등록 허용</button>
  </div>`;
}
const endpointActivatable = (r) => ["pending", "quarantined"].includes(r.managed_state) && r.policy_hash;
const endpointBucket = (r) => (r.managed_state === "quarantined" ? "quarantined" : r.managed_state === "pending" ? "pending" : reportState(r) !== "fresh" ? "silent" : "normal");
ROUTES.endpoints = async (_, tab, query = new URLSearchParams()) => {
  const filter = deviceQuery(query);
  const [{ accounts }, inv, o, p] = await Promise.all([
    api("/api/accounts"), gw(`endpoint/inventory${filter.size ? `?${filter}` : ""}`), gw("overview"), planes(), loadOrgUnits()]);
  const orgFilter = orgUnitList.find((u) => u.id === query.get("org"))?.id || "";
  const orgOf = Object.fromEntries(accounts.map((a) => [a.token, a.org_unit_id]));
  peopleAccounts = accounts;
  const option = (value, label, cur) => html`<option value="${value}" ${value === cur ? raw("selected") : ""}>${label}</option>`;
  const all = endpointRows(inv.agents, p.devices, o.workstations, accounts);
  const silentOnly = query.get("silent") === "1", normalOnly = query.get("normal") === "1";
  const rows = filterEndpoints(all, { silent: silentOnly }).filter((r) => (!normalOnly || endpointBucket(r) === "normal")
    && (!orgFilter || orgOf[r.owner_token] === orgFilter));
  endpointList = all;
  const cards = endpointCards(all);
  const bucket = Object.fromEntries(["normal", "silent", "quarantined", "pending"].map((key) => [key, all.filter((r) => r.status !== "revoked" && endpointBucket(r) === key).length]));
  const hostById = Object.fromEntries(all.map((r) => [r.endpoint_id, r.hostname]));
  const quiet = all.filter((r) => reportState(r) !== "fresh").sort((a, b) => (Date.parse(seenAt(a)) || 0) - (Date.parse(seenAt(b)) || 0)).slice(0, 5);
  return {
    html: page({
      head: head("엔드포인트", { actions: html`<button class="btn" type="button" data-act="device-issue">엔드포인트 등록</button>` }),
      kpis: html`${registrationNotice(inv)}${stateBar("등록 엔드포인트", [
        { label: "정상", value: bucket.normal, tone: "allow", href: "#/endpoints?t=devices&normal=1" },
        { label: "보고 이상", value: bucket.silent, tone: "alert", href: "#/endpoints?t=devices&silent=1" },
        { label: "격리", value: bucket.quarantined, tone: "block", href: "#/endpoints?t=devices&state=quarantined" },
        { label: "활성화 대기", value: bucket.pending, tone: "info", href: "#/endpoints?t=devices&state=pending" }])}
        ${quiet.length ? panel("보고 확인 필요", html`<table class="data compact"><tbody>${quiet.map((r) => html`<tr class="clickable" tabindex="0" data-act="endpoint-device" data-id="${r.endpoint_id}">
          <td><b>${r.owner || "—"}</b></td><td>${r.hostname || "—"}</td><td class="small nowrap">${reportCell(r)}</td>
          <td class="num"><button class="btn sm" type="button" data-act="endpoint-device" data-id="${r.endpoint_id}">PC 상세</button></td></tr>`)}</tbody></table>`, { flush: true, sub: `${cards.silent}대` }) : ""}`,
      active: "devices",
      tabs: [
        { key: "devices", label: "엔드포인트", n: all.length, body: panel("엔드포인트", html`<table class="data"><thead><tr><th>사용자</th><th>호스트 이름</th><th>등록 상태</th><th>최근 보고</th><th>통제 점검</th><th>AI 클라이언트</th><th class="num">발견 MCP</th><th class="num">호출 24시간</th></tr></thead><tbody>
            ${rows.map((r) => html`<tr class="clickable" tabindex="0" data-act="endpoint-device" data-id="${r.endpoint_id}">
              <td><b>${r.owner || "—"}</b></td><td>${r.hostname || "—"} <span class="muted small" title="${r.platform || ""}">${osName(r.platform)}</span></td>
              <td>${endpointState(r)}
                ${r.detail?.registration_conflict && r.managed_state === "pending" ? chip("alert", "장치 등록 충돌") : ""}
                ${monitorBadges(r).map((item) => chip(...item))}</td>
              <td class="small nowrap">${reportCell(r)}</td>
              <td>${endpointChecks(r)}</td>
              <td>${r.harness ? chip("plain", harnessLabel(r.harness)) : NONE}</td>
              <td class="num">${r.shadow ? html`<a href="#/connections?${new URLSearchParams({ t: "shadow", endpoint: r.endpoint_id })}">${chip("block", r.shadow)}</a>` : r.detail?.observation?.inventory?.state === "success" ? "0" : NONE}</td>
              <td class="num">${r.calls}</td></tr>`)}
            </tbody></table>${rows.length ? "" : empty("엔드포인트 없음", { filtered: filter.size > 0 || silentOnly || normalOnly || !!orgFilter })}`, { flush: true,
            tools: html`<form class="filters" data-form="devices"><input type="search" name="q" maxlength="120" value="${query.get("q") || ""}" placeholder="사용자·호스트 검색" aria-label="사용자·호스트·엔드포인트 검색" />
              <select name="state" aria-label="관리 상태">${option("", "전체", query.get("state"))}${Object.entries({ ...MANAGED_STATE, unmanaged: "관리되지 않음" }).map(([k, v]) => option(k, v, query.get("state")))}</select>
              ${orgUnitList.length ? html`<select name="org" aria-label="조직">${option("", "전체 조직", orgFilter)}${orgUnitList.map((u) => option(u.id, u.name, orgFilter))}</select>` : ""}
              <label class="check"><input type="checkbox" name="silent" value="1" ${silentOnly ? raw("checked") : ""} /> 연결 끊김만</label>
              <button type="submit" class="btn primary">조회</button><a class="btn" href="#/endpoints?t=devices">초기화</a></form>` }) },
      ],
    }),
    charts: {},
  };
};

function quarantineNotice(r, events) {
  if (r.managed_state !== "quarantined") return "";
  const last = events.find((e) => e.kind === "quarantined")?.detail || {};
  const files = last.mismatched_files || last.files || [];
  return html`<div class="note bad"><b>이 PC는 격리되어 MCP 호출이 모두 차단됩니다.</b>
    ${files.length ? html`<span class="sub">관리 설정 파일이 MINT가 배포한 내용과 다릅니다: ${files.join(", ")}. 같은 PC에서 다른 관리 도구가 이 파일을 고치고 있지 않은지 확인하고, 키트를 다시 설치한 뒤 「활성화」를 누르세요.</span>`
      : html`<span class="sub">아래 점검 결과에서 미충족 항목을 확인하고, 원인을 해결한 뒤 「활성화」를 누르세요.</span>`}</div>`;
}

async function showEndpoint(id) {
  const seq = routeSeq, detail = ++detailSeq;
  const [inv, net] = await Promise.all([gw(`endpoint/inventory?${new URLSearchParams({ endpoint: id })}`), gw("endpoint/network-quality").catch(() => null)]);
  if (seq !== routeSeq || detail !== detailSeq) return;
  const cached = endpointList.find((row) => row.endpoint_id === id);
  const fresh = inv.agents.find((a) => a.endpoint_id === id);
  if (!fresh && !cached) return;
  const r = { ...cached, ...fresh }, seen = seenAt(r);
  const device = r.device || null, checks = r.enforcement_checks || device?.checks || {}, link = (net?.devices || []).find((d) => d.endpoint_id === id);
  const events = (inv.managed_events || []).filter((e) => e.endpoint_id === id);
  rememberDetail(id, "endpoint-device");
  const revoked = r.status === "revoked";
  const activate = endpointActivatable(r) ? html`<button class="btn sm primary" type="button" data-act="device-activate" data-id="${id}" data-hash="${r.policy_hash}">활성화</button>` : "";
  const quarantine = !revoked && r.managed_state !== "quarantined" ? html`<button class="btn sm danger" type="button" data-act="device-quarantine" data-id="${id}" data-name="${r.hostname || id}">격리</button>` : "";
  openDrawer("엔드포인트", html`${detailHead({ title: r.hostname || id,
      status: html`${endpointState(r)} ${device ? statusPair(device) : chip("outline", "관찰만")}${revoked ? chip("outline", "등록 해제됨") : ""}`,
      primary: activate || quarantine,
      more: revoked ? "" : html`${activate ? quarantine : ""}<button type="button" class="danger" data-act="device-revoke" data-id="${id}">등록 해제</button>` })}
    ${kv([["사용자", r.owner || "—"], ["PC 계정", device?.account || r.local_username || "—"],
      ["마지막 보고", seen ? `${when(seen, { year: true, seconds: true })} · ${ago(seen)}` : "—"],
      ["플랫폼", r.platform || "—"],
      [reportState(r) === "fresh" ? "보호 점검" : "마지막 보호 점검", protectionSummary(r)]])}`, [
    { key: "checks", label: "통제 점검", body: html`<div class="stack">${quarantineNotice(r, events)}
      ${r.detail?.registration_conflict && r.managed_state === "pending" ? html`<div role="status">${chip("alert", "장치 등록 충돌 · 기존 등록 유지")}</div>` : ""}
      ${monitorBadges(r, Date.now(), false).map((item) => chip(...item))}
      ${currentHealth(r).map((entry) => {
        const event = { ...entry, kind: "watch-health" }, stale = watchStale(entry);
        return html`<div class="stack">${chip(osEventTone(event), stale ? "감시 이상 · 갱신 지연" : osEventKind(event))}
          ${kv(watchDetails(entry.details, stale))}</div>`;
      })}
      ${kv([
        ["엔드포인트 ID", html`<code>${id}</code> <button class="btn sm" type="button" data-act="copy-id" data-value="${id}">복사</button>`],
        ["관리 계정", device?.account_state ? controlChip(device.account_state) : "—"], ["엔드포인트 감시 기록 24시간", device ? denialCount(device) || "—" : "—"]])}
      ${Object.keys(checks).length ? html`<table class="data"><thead><tr><th>점검 항목</th><th>결과</th></tr></thead><tbody>
        ${Object.entries(checks).map(([k, v]) => html`<tr><td>${protectionLabel(r, k)}</td><td>${v ? chip("allow", "정상") : chip("block", "미충족")}</td></tr>`)}</tbody></table>` : empty("점검 결과 없음")}
      ${(device?.bypass || []).length ? html`<div class="pill-list">${device.bypass.map((b) => chip("block", b))}</div>` : ""}</div>` },
    { key: "configs", label: "MCP 설정", n: inv.entries.length, body: inv.entries.length ? html`<table class="data"><thead><tr><th>서버</th><th>설정 파일</th><th>분류</th><th>증거</th></tr></thead><tbody>
      ${inv.entries.map((e) => recordRow("config", e.id, html`<td><b>${e.server_label}</b></td><td class="small mono address">${e.config_path}</td>
        <td>${chip(...(ENDPOINT_CLASS[e.classification] || ["outline", "확인 불가"]))}</td><td>${evidenceChip(e.provenance_state)}</td>`))}</tbody></table>` : empty("MCP 설정 없음") },
    { key: "history", label: "이력", n: events.length, body: events.length ? html`<table class="data"><thead><tr><th>시각</th><th>내용</th><th>사유</th></tr></thead><tbody>
      ${events.map((e) => html`<tr><td class="nowrap">${when(e.observed_at)}</td><td>${chip(...(MANAGED_EVENT[e.kind] || ["", e.kind]))}</td><td class="small">${managedEventDetail(e.detail)}</td></tr>`)}</tbody></table>` : empty("연결 이력 없음") },
    { key: "link", label: "통신 품질", body: link ? kv([["중앙값", link.state === "fresh" ? msText(link.rtt_p50_ms) : "—"], ["P95", link.state === "fresh" ? msText(link.rtt_p95_ms) : "—"],
      ["흔들림", link.state === "fresh" ? msText(link.jitter_ms) : "—"], ["실패율", link.state === "fresh" ? pctText(link.failure_pct) : "—"], ["측정", link.probes ?? "—"], ["측정 시각", when(link.measured_at)]])
      : empty(net === null ? "조회 실패" : "측정 없음") },
  ]);
}

function intakeStatus(form, message, field = null) {
  const status = form.querySelector("[data-intake-status]");
  status.setAttribute("role", field ? "alert" : "status");
  status.textContent = field ? "" : message;
  if (field) {
    const input = form.elements.namedItem(field);
    input?.setAttribute?.("aria-invalid", "true");
    const error = form.querySelector(`[data-field-error="${field}"]`);
    if (error) error.textContent = message;
    else status.textContent = message;
  }
}
const GITHUB_REPO = /^https?:\/\/(?:www\.)?github\.com(?:\/|$)/i;

let intakeTimer = null;
let intakeRendered = "";
function stopIntake() { clearInterval(intakeTimer); intakeTimer = null; }
let intakeRefreshing = false;
function patchIntakePanel(view, next, key) {
  const oldPanel = view.querySelector(`#p-panel-${key}`);
  const newPanel = next.querySelector(`#p-panel-${key}`);
  if (!oldPanel || !newPanel) return;
  const oldStack = oldPanel.querySelector(":scope > .stack");
  const newStack = newPanel.querySelector(":scope > .stack");
  if (!oldStack || !newStack) { oldPanel.replaceWith(newPanel); return; }
  const oldSections = [...oldStack.children];
  const newSections = [...newStack.children];
  const title = (section) => t(section.querySelector(":scope > header > h2")?.textContent ?? "");
  for (const [index, section] of newSections.entries()) {
    const previous = oldSections.find((item) => title(item) === title(section));
    if (previous) {
      if (!previous.querySelector(".chart") || !section.querySelector(".chart")) previous.replaceWith(section);
    } else {
      const following = newSections.slice(index + 1).map((item) => oldSections.find((old) => title(old) === title(item)))
        .find((item) => item?.isConnected);
      oldStack.insertBefore(section, following || null);
    }
  }
  for (const section of oldSections) if (!newSections.some((item) => title(item) === title(section))) section.remove();
}
async function refreshIntake() {
  if (intakeRefreshing) return;
  intakeRefreshing = true;
  const seq = routeSeq;
  try {
    const { query } = parseHash();
    const out = await ROUTES.intake("", query.get("t") || "", query);
    if (seq !== routeSeq || parseHash().page !== "intake" || String(query) !== String(parseHash().query)) return;
    const markup = String(out.html);
    if (markup === intakeRendered) return;
    const next = document.createElement("div");
    next.innerHTML = markup;
    const view = $("#view");
    const focused = document.activeElement;
    const row = focused.closest("#p-panel-review tr[data-href], #p-panel-list tr[data-href]");
    const panel = row?.closest("[role=tabpanel]");
    const filters = next.querySelector(".intake-filters");
    if (filters) {
      const link = focused.closest(".intake-filters a");
      view.querySelector(".intake-filters")?.replaceWith(filters);
      if (link) (filters.querySelector(`a[href="${CSS.escape(link.getAttribute("href"))}"]`) || filters.querySelector("a"))?.focus({ preventScroll: true });
    }
    for (const key of ["review", "list", "approved"]) {
      patchIntakePanel(view, next, key);
      const oldCount = view.querySelector(`#p-tab-${key} .n`);
      const newCount = next.querySelector(`#p-tab-${key} .n`);
      if (oldCount && newCount) oldCount.replaceWith(newCount);
    }
    if (row) {
      const updated = view.querySelector(`#${panel.id} tr[data-href="${CSS.escape(row.dataset.href)}"]`);
      const target = focused === row ? updated : updated?.querySelector("a");
      (target || view.querySelector(`#${panel.getAttribute("aria-labelledby")}`))?.focus({ preventScroll: true });
    }
    intakeRendered = markup;
  } finally { intakeRefreshing = false; }
}
function catalogResults(data) {
  const requests = data.requests || [], registry = data.registry || [];
  return html`${requests.length ? html`<table class="data"><thead><tr><th>MCP</th><th>신청자</th><th>상태</th>${viewer.admin ? html`<th>사내 저장소</th>` : ""}</tr></thead><tbody>
    ${requests.map((r) => html`<tr><td><b>${r.display_name}</b><span class="sub mono address">${r.endpoint_url || [r.repository_url, r.repository_path].filter(Boolean).join("/") || ""}</span></td>
      <td>${r.submitted_by_name}</td><td>${chip(...intakeStatusChip(r))}</td>
      ${viewer.admin ? html`<td>${r.internal_repo_url ? html`<a href="${sameSite(r.internal_repo_url)}" target="_blank" rel="noopener noreferrer">열기 ↗</a>` : NONE}</td>` : ""}</tr>`)}</tbody></table>` : empty("신청 없음", { filtered: !!data.query })}
    ${registry.length ? html`<p class="small muted">등록된 MCP: ${registry.map((r) => r.display_name).join(", ")}</p>` : ""}`;
}
const CONSENT_STATUS = { PENDING: ["alert", "확인 필요"], GRANTED: ["allow", "동의"], DENIED: ["block", "거부"],
  REVOKED: ["outline", "철회"], EXPIRED: ["outline", "만료"] };
let consentRows = [];
async function consentTabs(query = new URLSearchParams()) {
  const data = await api("/api/consents");
  consentRows = data.consents;
  const consents = consentRows.filter((c) => (!query.get("server") || c.server_id === query.get("server")) && (!query.get("tool") || c.tool_name === query.get("tool")));
  const pending = consents.filter((c) => c.status === "PENDING");
  const decided = consents.filter((c) => c.status !== "PENDING");
  const servers = new Map();
  for (const c of pending) {
    if (!servers.has(c.server_id)) servers.set(c.server_id, []);
    servers.get(c.server_id).push(c);
  }
  badges.consent = servers.size;
  const button = (c, decision, label, tone = "") => html`<button class="btn sm ${tone}" data-act="consent" data-id="${c.id}" data-decision="${decision}">${label}</button>`;
  const serverButton = (id, rows, decision, label, tone) => html`<button class="btn sm ${tone}" data-act="consent-server" data-id="${id}" data-consents="${rows.map((c) => c.id).join(",")}" data-decision="${decision}">${label}</button>`;
  const table = (rows) => html`<table class="data"><thead><tr><th>도구</th><th>데이터 등급</th><th>목적</th><th>상태</th><th>시각</th><th></th></tr></thead><tbody>
    ${rows.map((c) => html`<tr><td><code>${c.server_id}.${c.tool_name}</code></td><td>${DATA_CLASS[c.grade] || NONE}</td>
      <td>${c.purpose || NONE}<span class="sub">제공자 ${c.server_terms?.provider || NONE} · ${c.server_terms?.kind === "local" ? "실행 출처" : "연결 주소"} ${c.server_terms?.address || NONE}</span><span class="sub">외부 목적지 ${destinationText(c.terms?.destinations)}${c.terms?.inputs ? ` · 입력 ${c.terms.inputs.join(", ") || "없음"}` : ""}</span></td>
      <td>${chip(...(CONSENT_STATUS[c.status] || ["", "—"]))}</td>
      <td class="small nowrap">${when(c.decided_at || c.requested_at)}${c.status === "GRANTED" && c.expires_at ? html`<span class="sub">${when(c.expires_at)}까지</span>` : ""}</td>
      <td class="num nowrap">${c.status === "PENDING" ? html`${button(c, "deny", "거부")}${button(c, "grant", "동의")}`
        : c.status === "GRANTED" ? button(c, "revoke", "철회") : ["DENIED", "REVOKED"].includes(c.status) ? button(c, "grant", "동의") : ""}</td></tr>`)}
    </tbody></table>`;
  return [
    { key: "pending", label: "확인 필요", n: servers.size, hot: servers.size > 0,
      body: servers.size ? html`<div class="stack">${[...servers].map(([id, rows]) => panel(id, html`
        <div class="row-actions">${chip("alert", `요청 ${rows.length}건`)}${serverButton(id, rows, "deny", "모두 거부")}${serverButton(id, rows, "grant", "모두 허용")}</div>
        ${table(rows)}`))}</div>` : empty("확인할 요청 없음", { filtered: query.has("server") || query.has("tool") }) },
    { key: "history", label: "이력", n: decided.length, body: panel("동의 기록", decided.length ? table(decided) : empty("기록 없음", { filtered: query.has("server") || query.has("tool") }), { flush: true }) },
  ];
}


let approvedMcpSearch = "";
const STOP_LABEL = { org: "소속 조직 이용 중지", user: "이용 중지" };
function approvedMcpTable(servers, query = "", consentOf = null, stopped = []) {
  if (!servers.length && !stopped.length) return empty("사용 가능한 MCP 없음");
  const searchText = (s) => [s.display_name, s.server_id, s.purpose, ...(s.tools || []).flatMap((tool) => [tool.name, tool.purpose])].filter(Boolean).join(" ");
  const term = query.trim().toLocaleLowerCase();
  return html`<table class="data"><thead><tr><th>MCP</th><th>사용 목적</th><th>제공 도구</th><th>사용 기한</th>${consentOf ? html`<th>내 동의</th>` : ""}<th></th></tr></thead>
    <tbody id="available-mcp">${servers.map((s) => html`<tr data-search="${searchText(s)}" ${searchText(s).toLocaleLowerCase().includes(term) ? "" : raw("hidden")}>
      <td><b>${s.display_name || s.server_id || "—"}</b>${s.execution === "reapproval" ? html`<span class="sub">${chip("alert", "엔드포인트 실행으로 재승인 필요")}</span>` : ""}</td><td title="${s.purpose || ""}">${purposePhrase(s.purpose)}</td><td class="num">${(s.tools || []).length}개</td><td class="nowrap">${expiryCell(s.valid_until)}</td>${consentOf ? html`<td>${consentOf(s)}</td>` : ""}
      <td><button class="btn sm" data-act="available-mcp" data-id="${s.server_id}">이용 방법</button></td></tr>`)}
      ${stopped.map((s) => html`<tr class="muted" data-search="${s.display_name}"><td><b>${s.display_name}</b></td>
        <td colspan="${consentOf ? 4 : 3}">${chip("block", STOP_LABEL[s.stop] || STOP_LABEL.user)}</td><td></td></tr>`)}</tbody></table>
      <p class="empty" role="status" data-list-empty="available-mcp" ${servers.some((s) => searchText(s).toLocaleLowerCase().includes(term)) || stopped.length ? raw("hidden") : ""}>조건에 맞는 결과 없음</p>`;
}

function expiryCell(value) {
  const left = remaining(value);
  return left ? html`${left.date}<span class="sub ${left.soon ? "bad-text" : ""}">${left.days}일 남음</span>` : NONE;
}
function approvedMcpAddress(server) {
  if (!server.connection_url || server.execution === "reapproval") return "";
  try {
    const url = new URL(server.connection_url, location.origin);
    return url.origin === location.origin && url.pathname.startsWith("/mcp/") && !url.search && !url.hash && !url.username && !url.password ? url.href : "";
  } catch { return ""; }
}

function showAvailableMcp(server) {
  const address = approvedMcpAddress(server), tools = server.tools || [];
  const execution = { remote: "원격", pc: "엔드포인트", reapproval: "엔드포인트 실행으로 재승인 필요", source: "소스 다운로드" };
  openDrawer(server.display_name || server.server_id, html`<div class="row-actions">${address ? html`<button class="btn primary" data-act="available-mcp-copy" data-id="${server.server_id}">MCP 주소 복사</button>` : ""}
    ${viewer.kit ? html`<button class="btn" data-act="pc-kit">PC 연결 설정</button>` : ""}</div>`, [
    { key: "usage", label: "이용 방법", body: html`${kv([["사용 목적", server.purpose || "—"], ["연결 경로", server.execution === "source" ? "CLIMINT · mint sources" : "게이트웨이"],
      ["MCP 주소", address ? html`<code>${address}</code>` : "—"], ["실행 방식", execution[server.execution] || "—"], ["사용 기한", when(server.valid_until)]])}` },
    { key: "tools", label: "제공 도구", n: tools.length, body: tools.length ? html`<table class="data"><thead><tr><th>도구</th><th>허용 행위</th><th>사용 목적</th><th>범위 심사</th></tr></thead><tbody>
      ${tools.map((tool) => html`<tr><td><code>${tool.name}</code></td><td>${ACTION[tool.action] || "—"}</td><td>${tool.purpose || "—"}</td><td>${tool.scope_reviewed ? "심사 완료" : "범위 미심사"}</td></tr>`)}</tbody></table>` : empty("제공 도구 없음") },
    { key: "source", label: "출처", body: html`${kv([["출처", server.source_url || "—"], ["고정 커밋", server.commit_sha ? html`<code>${server.commit_sha}</code>` : "—"]])}
      ${server.source_available ? html`<div class="row-actions"><button class="btn" data-act="mcp-source-download" data-id="${server.server_id}" data-commit="${server.commit_sha}">소스 받기</button></div>` : ""}` },
  ]);
}

function intakeNewBody(query, catalog, units = viewer.admin ? orgUnitList : viewer.org_unit ? [viewer.org_unit] : []) {
  const pre = { name: query.get("name") || "", purpose: query.get("purpose") || "", source: query.get("source") || "", asked: query.get("asked") || "" };
  return html`<div class="stack intake-entry">
    ${panel("새 신청", html`<form class="stack form" data-form="intake">
      <p class="intake-guide">신청하면 MINT가 자동으로 검사하고 관리자에게 심사를 요청합니다.</p>
      <label for="intake-address">MCP 주소 또는 GitHub 저장소 주소</label>
      <input id="intake-address" name="source_url" aria-invalid="false" aria-describedby="intake-source_url-error" type="url" required maxlength="500" autocapitalize="none" spellcheck="false" placeholder="https://…/mcp" value="${pre.source}" />
      <span id="intake-source_url-error" data-field-error="source_url" role="alert"></span>
      <label for="intake-purpose">사용 목적 <span class="muted small">10~1,000자</span></label>
      <textarea id="intake-purpose" name="purpose" aria-invalid="false" aria-describedby="intake-purpose-error" required minlength="10" maxlength="1000" placeholder="${t("예: 공개 라이브러리 문서를 찾아 코드 작성에 참고")}">${pre.purpose}</textarea>
      <span id="intake-purpose-error" data-field-error="purpose" role="alert"></span>
      ${units.length ? html`<label for="intake-unit">신청 범위</label>
      <select name="requested_org_id" id="intake-unit"><option value="">조직 제한 없음</option>
        ${units.map((u) => html`<option value="${u.id}">${u.name} 한정</option>`)}</select>` : ""}
      ${pre.name.trim().length >= 2 && pre.name.length <= 80 ? html`<input type="hidden" name="display_name" value="${pre.name}" />` : ""}
      ${pre.asked ? html`<input type="hidden" name="endpoint_request_id" value="${pre.asked}" />` : ""}
      <div class="row-actions"><button class="btn primary" type="submit">신청</button><div data-intake-status role="status"></div></div></form>`)}
          <details class="panel"><summary>기존 신청 검색</summary><div class="filters"><input class="grow" type="search" data-catalog-search
            aria-label="MCP 이름 또는 저장소 검색" placeholder="MCP 이름 또는 저장소" /></div>
            <div id="catalog-results" aria-live="polite">${catalogResults(catalog || { requests: [], registry: [] })}</div></details></div>`;
}

ROUTES.intake = async (arg, tab, query = new URLSearchParams()) => {
  if (arg && viewer.admin) return intakeDetail(arg, tab);
  const tabOrder = viewer.admin ? ["review", "list", "new"] : ["approved", "new", "list"];
  const [{ requests }, { servers, stopped = [] }, catalog, asked, reg, provisionalSettings] = await Promise.all([api("/api/mcp-requests"), viewer.admin ? Promise.resolve({ servers: [] }) : api("/api/approved-mcp"),
    tab === "new" ? api("/api/mcp-catalog/search") : Promise.resolve(null),
    viewer.admin ? gw("endpoint/requests") : Promise.resolve({ requests: [] }),
    viewer.admin ? gw("registry").catch(() => null) : Promise.resolve(null),
    viewer.admin ? gw("provisional/settings").catch(() => null) : Promise.resolve(null), loadOrgUnits()]);
  const waiting = requests.filter((r) => ["HOLD", "VALIDATED", "REMOTE_REVIEWED"].includes(r.status));
  const rank = (r) => ({ very_high: 0, high: 1, medium: 2, low: 3 })[r.risk?.tier] ?? 4;
  waiting.sort((a, b) => rank(a) - rank(b) || Date.parse(a.created_at) - Date.parse(b.created_at));
  const graceIds = new Set(Object.values(reg?.registrations || {}).filter((x) => x?.risk_review?.state === "grace").map((x) => String(x.intake_id)));
  const isHigh = (r) => ["high", "very_high"].includes(r.risk?.tier);
  const filters = {
    high: (r) => waiting.includes(r) && isHigh(r), reassess: (r) => r.endpoint_reapproval_required || graceIds.has(String(r.id)),
    checking: (r) => CHECKING.includes(r.status), rejected: (r) => r.status === "REJECTED",
  };
  const f = Object.hasOwn(filters, query.get("f")) ? query.get("f") : "";
  const shown = f ? requests.filter(filters[f]) : requests;
  const shownWaiting = f === "high" ? waiting.filter(filters.high) : waiting;
  const countOf = (key) => requests.filter(filters[key]).length;
  const activeChip = f || (tab === "list" ? "all" : "review");
  const provisionalLine = viewer.admin ? (provisionalSettings ? settingLine("선허용", provisionalSettings.enabled ? "사용" : "끔", "preapproval")
    : settingLine("선허용", "조회 실패", "preapproval")) : "";
  const shownChip = (key) => countOf(key) || key === f;
  const intakeChips = viewer.admin ? filterChips([["review", "심사 대기", waiting.length, "#/intake?t=review"], shownChip("high") ? ["high", "위험 높음", countOf("high"), "#/intake?t=review&f=high"] : null,
    shownChip("reassess") ? ["reassess", "재평가 필요", countOf("reassess"), "#/intake?t=list&f=reassess"] : null, shownChip("checking") ? ["checking", "검사 중", countOf("checking"), "#/intake?t=list&f=checking"] : null,
    shownChip("rejected") ? ["rejected", "거부됨", countOf("rejected"), "#/intake?t=list&f=rejected"] : null,
    asked.requests.length ? ["endpoint", "엔드포인트 요청", asked.requests.length, "#/overview?t=todo&f=endpoint"] : null], activeChip) : "";
  const intakeHead = viewer.admin ? html`<div class="intake-filters">${intakeChips}${provisionalLine}</div>` : "";
  return {
    html: page({
      head: head(viewer.admin ? "도입 심사" : "도입 신청"),
      kpis: intakeHead,
      active: tabOrder.includes(tab) ? tab : tabOrder[0],
      tabs: [
        ...(viewer.admin ? [{ key: "review", label: "심사 대기", hot: waiting.length > 0, body: panel("심사 대기", shownWaiting.length ? html`<table class="data intake-review"><thead><tr><th>서버</th><th>신청자</th><th>사용 목적</th><th>검사 결과</th><th class="num">대기</th><th></th></tr></thead><tbody>
          ${shownWaiting.map((r) => html`<tr class="clickable" tabindex="0" data-act="goto" data-href="#/intake/${r.id}"><td><b>${r.display_name}</b>${r.tool_review ? html`<span class="sub ${r.tool_review.violations || ["high", "very_high"].includes(r.tool_review.top) ? "bad-text" : ""}">${toolReviewLine(r.tool_review)}</span>` : ""}${isHigh(r) ? chip(...RISK_TIER[r.risk.tier]) : ""}${r.risk?.status === "ok" && r.risk.required > 1 ? html`<span class="sub">승인 ${r.risk.approvals}/${r.risk.required}</span>` : ""}</td>
            <td>${r.submitter_name || r.submitted_by || "—"}${r.requested_org ? chip("outline", r.requested_org.name + " 한정") : ""}<span class="sub">${r.intake_kind === "remote-endpoint" ? "원격" : "소스"}</span></td>
            <td class="small">${short(r.purpose || "—", 72)}</td><td>${intakeLightsView(r)}</td>
            <td class="num nowrap" title="${when(r.created_at)}">${waitText(Date.now() - Date.parse(r.created_at))}</td>
            <td class="num"><a class="btn sm" href="#/intake/${r.id}">심사</a></td></tr>`)}</tbody></table>` : html`<div class="idle-state"><p class="empty" role="status">${f ? "조건에 맞는 신청 없음" : "처리할 신청이 없습니다."}</p><a class="btn sm" href="#/overview?t=todo&f=review">사후 검토 열기</a>${requests.length ? html`<a class="btn sm" href="#/intake?t=list">전체 신청 ${requests.length}건 보기</a>` : ""}</div>`, { flush: true }) }] : []),
        { key: "list", label: viewer.admin ? "전체 신청" : "내 신청", n: requests.length, body: html`<div class="stack">
          ${panel("신청", html`<table class="data"><thead><tr><th>서버</th><th>상태</th><th>종료 조건</th><th>위험 등급</th><th>신청</th>${viewer.admin ? html`<th></th>` : ""}</tr></thead><tbody>
          ${shown.map((r) => html`<tr ${viewer.admin ? raw(`class="clickable" tabindex="0" data-act="goto" data-href="#/intake/${r.id}"`) : ""}><td><b>${r.display_name}</b>
              <span class="sub">${r.intake_kind === "remote-endpoint" ? "원격 MCP" : "소스 코드"} · ${TRANSPORT[r.requested_transport] || "—"}${r.registered_server_id ? ` · /mcp/${r.registered_server_id}/` : ""}</span>
              ${r.endpoint_reapproval_required ? chip("alert", "엔드포인트 실행으로 재승인 필요") : ""}</td>
            <td>${chip(...intakeStatusChip(r))}${basisMini(INTAKE_BASIS[r.status])}
              ${r.provisional?.open && r.provisional.deferred?.length ? html`<span class="sub">정식 승인 뒤 열리는 도구 ${r.provisional.deferred.length}개</span>` : ""}
              ${viewer.admin && r.status === "HOLD" && r.review_note ? html`<span class="sub">${short(r.review_note, 90)}</span>` : ""}</td>
            <td class="small">${exitConclusionChip(r)}</td>
            <td class="small">${riskCell(r)}</td>
            <td class="small nowrap">${when(r.created_at)}</td>
            ${viewer.admin ? html`<td class="num">${r.own ? chip("outline", "본인 신청") : html`<a class="btn sm" href="#/intake/${r.id}">상세</a>`}</td>` : ""}</tr>`)}</tbody></table>${shown.length ? "" : empty(requests.length ? "조건에 맞는 신청 없음" : "신청 없음")}`, { flush: true })}</div>` },
        ...(viewer.admin ? [] : [{ key: "approved", label: "사용 가능한 MCP", body: panel("사용 가능한 MCP", approvedMcpTable(servers, approvedMcpSearch, null, stopped), { flush: true,
          end: html`<a class="panel-shortcut" href="#/intake?t=new"><span>새 신청</span><span aria-hidden="true">↗</span></a>`,
          tools: servers.length ? listToolbar("available-mcp", "이름 또는 기능 검색", approvedMcpSearch) : "" }) }]),
        { key: "new", label: "새 신청", body: intakeNewBody(query, catalog) },
      ].sort((a, b) => tabOrder.indexOf(a.key) - tabOrder.indexOf(b.key)),
    }),
    charts: {},
    after: () => {
      if (tab === "new") $('[data-form="intake"] [name="source_url"]')?.focus();
      intakeTimer = setInterval(() => {
        if (!document.hidden && parseHash().page === "intake" && parseHash().query.get("t") !== "new"
          && !$("#drawer").classList.contains("open") && !$("#dialog").open && !document.activeElement?.closest?.('[data-list-search="available-mcp"]'))
          refreshIntake().catch((error) => toast(error.message, true));
      }, 5000);
    },
  };
};
const preapprovalOption = (value, label, cur) => html`<option value="${value}" ${String(value) === String(cur) ? raw("selected") : ""}>${label}</option>`;
function preapprovalBody(settings) {
  return !settings ? empty("", { failed: true }) : html`<div class="stack">
    ${panel("선허용", html`
      <label class="inline-setting">사용<select data-act-change="provisional-toggle" aria-label="선허용 사용">${preapprovalOption("off", "끔", settings.enabled ? "on" : "off")}${preapprovalOption("on", "켬", settings.enabled ? "on" : "off")}</select></label>`)}
    ${panel("선허용 기준", kv([["원격 MCP", "공급자 평판 높음 · 도구 설명 검사 이상 없음 · 데이터 등급 공개·내부 · 위험 등급 보통 이하"],
      ["소스·패키지 MCP", "High 이상 발견 없음 · 악성 패키지 없음 · 패키지 평판 높음"],
      ["열리는 범위", "원격: 신청한 읽기 도구(신청자 본인) · 소스·패키지: 신청자 소스 승인"], ["기한", "3일(정식 승인 전까지)"]]))}</div>`;
}
const TRANSPORT = { "streamable-http": "웹 연결", sse: "이벤트 스트림", stdio: "프로세스 연결" };

const VULN_SEVERITY = { critical: ["block", "치명"], high: ["alert", "높음"], medium: ["approval", "보통"], low: ["outline", "낮음"] };
const VULN_MISSING = { severity: "심각도", exploited: "악용 여부", exposed: "외부 노출", affected_versions: "영향 판본" };
const yesNo = (value, yes, no) => value === true ? yes : value === false ? no : chip("outline", "미확인");
function vulnScanPanel(scan) {
  if (!scan) return panel("정기 취약점 점검", empty("", { failed: true }));
  const run = scan.run, servers = scan.servers || [];
  const open = servers.filter((s) => s.status !== "checked").length;
  const rows = servers.flatMap((s) => (s.findings || []).map((f) => ({ ...f, server: s })));
  const sub = run ? `마지막 확인 ${when(run.finished_at)} · 대상 ${servers.length}개 · 미확인 ${open}개` : "아직 점검하지 않았습니다";
  return panel("정기 취약점 점검", html`<div class="stack">
    <table class="data"><thead><tr><th>서버</th><th>점검</th><th>외부 노출</th><th class="num">패키지</th><th class="num">취약점</th><th>확인 시각</th><th>미확인 사유</th></tr></thead><tbody>
    ${servers.map((s) => html`<tr class="clickable" tabindex="0" data-act="goto" data-href="#/servers/${encodeURIComponent(s.server_id)}"><td><b>${s.display_name || s.server_id}</b></td>
      <td>${s.status === "checked" ? chip("allow", "점검 완료") : chip("alert", "미확인")}</td><td>${yesNo(s.exposed, chip("alert", "노출"), chip("outline", "비노출"))}</td>
      <td class="num">${s.components ?? "—"}</td><td class="num">${s.run_id ? (s.findings || []).length : "—"}</td><td class="nowrap">${s.checked_at ? when(s.checked_at) : "—"}</td>
      <td class="cut">${s.status === "checked" ? "—" : s.reason || "—"}</td></tr>`)}</tbody></table>
    ${servers.length ? "" : empty("운영 중인 서버 없음")}
    ${rows.length ? html`<table class="data"><thead><tr><th>서버</th><th>패키지</th><th>취약점</th><th>심각도</th><th>악용 여부</th><th>외부 노출</th><th>영향 판본</th><th>확인 시각</th></tr></thead><tbody>
    ${rows.map((f) => html`<tr><td>${f.server.display_name || f.server.server_id}</td><td><code>${f.package}</code><span class="sub mono">${f.version}</span></td><td><code>${f.vuln_id}</code></td>
      <td>${f.severity ? chip(...VULN_SEVERITY[f.severity]) : chip("outline", "미확인")}</td><td>${yesNo(f.exploited, chip("block", "악용 중"), chip("outline", "확인된 악용 없음"))}</td>
      <td>${yesNo(f.exposed, chip("alert", "노출"), chip("outline", "비노출"))}</td><td class="small">${f.affected_versions || chip("outline", "미확인")}</td>
      <td class="nowrap">${when(f.checked_at)}${f.missing?.length ? html`<span class="sub">미확인 ${f.missing.map((m) => VULN_MISSING[m] || m).join(", ")}</span>` : ""}</td></tr>`)}</tbody></table>` : ""}</div>`,
  { flush: true, sub, end: html`<button class="btn sm" type="button" data-act="vuln-scan-run">지금 점검</button>` });
}

async function supplyChainImpact(query, users = {}) {
  const scan = await gw("ops/vuln-scan").catch(() => null);
  const packageName = query.get("package") || "", versionRange = query.get("range") || "";
  const result = packageName && versionRange
    ? await api("/api/supply-chain/impact", { method: "POST", body: { package: packageName, version_range: versionRange } })
    : null;
  const rows = result ? impactRows(result.servers, users) : [];
  const JUDGE = { "영향 있음": "block", "판단 불가": "alert", "자료 없음": "outline", "영향 없음": "allow" };
  return html`<div class="stack">
    ${vulnScanPanel(scan)}
    ${panel("영향 조회", html`<form class="filters" data-form="sbom-impact">
      <label>패키지<input name="package" required maxlength="200" value="${packageName}" /></label>
      <label>판본 범위<input name="range" required maxlength="120" value="${versionRange}" placeholder=">=1.2.0 <2.0.0" /></label>
      <button class="btn primary" type="submit">조회</button></form>`)}
    ${result ? html`${kpiStrip([["영향 있음", result.counts.affected, result.counts.affected ? "block" : ""], ["영향 없음", result.counts.unaffected],
      ["판단 불가", result.counts.unknown, result.counts.unknown ? "alert" : ""], ["자료 없음", result.counts.no_data]])}
      ${panel("영향 서버", rows.length ? html`<table class="data"><thead><tr><th>서버</th><th>판정</th><th>판본</th><th class="num">사용자</th><th></th></tr></thead><tbody>
        ${rows.map((r) => html`<tr class="clickable" tabindex="0" data-act="goto" data-href="#/servers/${encodeURIComponent(r.server_id)}"><td><b>${r.server_name}</b></td><td>${chip(JUDGE[r.judgement] || "", r.judgement)}</td>
          <td class="small mono">${r.versions.join(", ") || "—"}</td><td class="num">${r.users ?? "—"}</td>
          <td class="num">${r.judgement === "영향 있음" ? html`<button class="btn sm danger" type="button" data-act="server-suspend" data-id="${r.server_id}" data-name="${r.server_name}">긴급 중지</button>` : ""}</td></tr>`)}</tbody></table>` : empty("등록된 서버 없음"),
        { flush: true, end: html`<button class="btn sm danger" data-act="sbom-impact-stop" data-package="${packageName}" data-range="${versionRange}" ${result.counts.affected ? "" : raw("disabled")}>영향 서버 긴급 중지</button>` })}` : ""}
  </div>`;
}

const termsVerified = (t) => Boolean(t?.verified_by && t?.evidence_url && Object.keys(EXIT_TERMS).every((k) => t[k] === true));
const RISK_TIER = { low: ["allow", "낮음"], medium: ["outline", "보통"], high: ["alert", "높음"], very_high: ["block", "매우 높음"] };
const RISK_CHOICES = {
  data_class: DATA_CLASS,
  personal_data: { none: "없음", general: "일반 개인정보", unique_id: "고유식별정보", sensitive: "민감정보" },
  external_transfer: { no: "없음", yes: "있음" },
  permission: { r: "읽기", w: "쓰기", x: "실행" },
  autonomy: { approve_each: "건별 확인", supervised: "감독 하 실행", autonomous: "자율 실행" },
};
const unrated = (r) => html`${chip("alert", "미산정")}<span class="sub">${["VALIDATION_QUEUED", "VALIDATING"].includes(r.status) ? "검사 뒤 산정"
  : r.intake_kind === "repository" ? "실행 확인 뒤 산정" : "승인 검토 때 산정"}</span>`;
function riskCell(r) {
  const k = r.risk;
  if (!k) return NONE;
  let waiting = ["HOLD", "VALIDATED", "REMOTE_REVIEWED"].includes(r.status) && viewer.admin;
  if (k.status !== "ok") return ["APPROVED", "REJECTED", "FAILED"].includes(r.status) ? chip("alert", "미산정") : unrated(r);
  waiting &&= k.required > 1;
  return html`${chip(...RISK_TIER[k.tier])}${k.defaulted ? html`<span class="sub">기본값 산정</span>` : ""}${waiting ? html`<span class="sub">승인 ${k.approvals}/${k.required}</span>` : ""}`;
}
function riskView(risk, proposed = null) {
  if (!risk) return empty("기록 없음");
  const tierCell = risk.status === "ok" ? chip(...RISK_TIER[risk.tier])
    : proposed?.tier && RISK_TIER[proposed.tier] ? html`${chip(...RISK_TIER[proposed.tier])}<span class="sub">신청에 없는 영향평가 항목은 기본값으로 산정</span>`
    : chip("alert", "입력 대기");
  return html`<div class="stack">
    ${kv([["위험 등급", tierCell],
      ["산정 점수", risk.status === "ok" ? String(risk.score) : "—"], ["적용 규칙", (risk.floors || []).join(", ") || "—"],
      ["입력 상태", (risk.messages || []).join(" / ")]])}
    ${panel("영향평가 입력 자료", html`<table class="data"><thead><tr><th>항목</th><th>값</th><th>서식 항목</th></tr></thead><tbody>
      ${(risk.package || []).map((p) => html`<tr><td>${p.item}</td><td>${p.value}</td><td class="small">${p.form}</td></tr>`)}</tbody></table>`, { flush: true })}</div>`;
}
const supportStatus = (date) => !date ? "" : date < new Date().toISOString().slice(0, 10) ? "지원 종료 경과" :
  date <= new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10) ? "지원 종료 임박" : "지원 중";

const ASSURANCE_LABELS = { legal_entity: "법인명", supplier_contact: "연락처", security_contact: "보안 연락처",
  vulnerability_policy_url: "취약점 정책 주소", subprocessors: "하위 처리자", contract_basis_ref: "계약 근거",
  exit_strategy: "종료 전략", support_end: "지원 종료" };

const UNCONFIRMED = "확인 안 됨";
const given = (a, key) => { const v = a?.[key]; return typeof v === "boolean" || (typeof v === "string" && v.trim() && v !== "미확인") ? v : null; };
function assuranceRows(a) {
  const text = (key) => given(a, key) ?? UNCONFIRMED, yes = (key) => given(a, key) === null ? UNCONFIRMED : a[key] ? "제출" : "미제출";
  const end = given(a, "support_end"), tone = supportStatus(end) === "지원 종료 경과" ? "block" : supportStatus(end) === "지원 종료 임박" ? "alert" : "allow";
  return [["공급자 법인명", text("legal_entity")], ["공급자 연락처", text("supplier_contact")], ["보안 연락처", text("security_contact")],
    ["지원 종료일", end ? html`${end} ${chip(tone, supportStatus(end))}` : UNCONFIRMED],
    ["취약점 공개 정책", given(a, "vulnerability_policy_url") ? html`<a href="${a.vulnerability_policy_url}" target="_blank" rel="noopener noreferrer">${a.vulnerability_policy_url}</a>` : UNCONFIRMED],
    ["하위 처리자", text("subprocessors")], ["SBOM 제출", yes("sbom_submitted")], ["VEX 제출", yes("vex_submitted")],
    ["계약 근거", text("contract_basis_ref")], ["종료 전략", text("exit_strategy")]];
}

function intakeProposalView(out) {
  const p = out.proposal, r = out.request, unknown = "확인 안 됨";
  const submitted = r.evidence?.intake_contract;
  const localRun = out.local_execution || p.local_execution || r.local_execution || r.evidence?.local_execution;
  return html`<div class="stack">
    ${p.blockers.map((b) => html`<div class="note warn" role="alert">${b.message}</div>`)}
    ${submitted?.catalog_hash && p.catalog && submitted.catalog_hash !== p.catalog.catalog_hash ? html`<div class="note warn">신청 후 도구 계약이 바뀌었습니다. 범위 탭에서 신청 당시 도구와 현재 승인 범위를 확인할 수 있습니다.</div>` : ""}
    ${out.local_env_warnings?.length ? html`<div class="note warn"><p>환경 변수 ${out.local_env_warnings.join(", ")}에 비밀 값으로 보이는 내용이 있습니다.</p><p>승인하면 신청 기록과 직원 PC의 실행 명세에 평문으로 남습니다. 서비스가 허용하면 값을 넣지 않고 서비스 자체 인증을 쓰십시오.</p></div>` : ""}
    <details class="intake-options"><summary>출처·계약 정보</summary>
      ${kv([["판본", r.commit_sha || p.catalog?.version || unknown], ["서버 ID", p.server_id],
        ["계약 지문", p.catalog?.catalog_hash || unknown], ["공급자 홈페이지", p.supplier_metadata?.homepage || unknown],
        ["라이선스", p.provenance?.license?.spdx || unknown]])}
      ${localRun ? html`<fieldset><legend>엔드포인트 실행</legend>${kv([
        ["관찰 엔드포인트", localRun.observer_device || unknown],
        ["실행 계정 번호", localRun.observer_uid == null ? unknown : String(localRun.observer_uid)],
        ["격리 구성", localRun.isolation_scope || unknown], ["사용자 매핑", localRun.user_mapping || unknown],
      ])}</fieldset>` : ""}
    </details></div>`;
}
function pendingBlockForm(r) {
  const mismatch = r.evidence?.source_block_mismatch;
  if (!mismatch) return "";
  const blocked = (r.evidence.source_block_override || r.evidence.source_approval).blocked_tools;
  return panel("차단 도구 이름 불일치", html`<form class="stack" data-form="pendingBlocks" data-id="${r.id}">
    ${kv([["PC에 없는 도구", mismatch.missing.join(", ")]])}
    <fieldset><legend>PC 도구 차단</legend><div class="check-list">${mismatch.tools.map((name) =>
      html`<label class="check"><input type="checkbox" name="blocked_tools" value="${name}" ${blocked.includes(name) ? raw("checked") : ""} />${name}</label>`)}</div></fieldset>
    <div><button type="submit" class="btn primary">차단 목록 저장 · 연결 재개</button></div></form>`);
}
function approvalAudience(r, fallback) {
  return r.requested_org ? audienceFields("departments", [r.requested_org.id]) : audienceFields(fallback);
}
function intakeScopeFields(out) {
  const p = out.proposal, pending = out.pending, scope = pending?.scope;
  const selected = new Set(scope?.tools || Object.keys(p.tools));
  const tools = (p.catalog?.tools || []).filter((t) => selected.has(t.name));
  const count = out.gate.critical?.count || 0;
  const reasonAttrs = (viewer.solo_approval ? "" : "required ") + 'minlength="10" maxlength="1000"';
  return html`${p.blockers.map((b) => html`<div class="note warn">${b.message}</div>`)}
  ${tools.length ? html`<fieldset><legend>승인 도구</legend>${tools.map((t) => {
    const action = scope?.actions?.[t.name] || p.tools[t.name];
    const addressed = (p.address_tools || []).includes(t.name);
    const hosts = scope?.destinations?.[t.name] ?? p.tool_reviews[t.name].destinations;
    return html`<div class="intake-tool">
      <div class="row-actions"><b>${t.name}</b><span class="chip" data-intake-action>${ACTION[action]}</span>${scope?.blocked_tools?.includes(t.name) ? chip("block", "차단") : ""}</div>
      ${t.description ? html`<div class="sub">${t.description}</div>` : ""}
      ${addressed ? html`<div class="sub">허용 주소 · <span data-intake-hosts>${destinationText(hosts)}</span></div>` : ""}
      ${(t.warnings || []).length ? chip("alert", "도구 설명 경고") : ""}
      <details class="intake-options"><summary>계약·인자 제한</summary><div class="stack">
        ${pending ? "" : html`<div class="grid c2">
          ${field.select(`action_${t.name}`, "허용 행위", Object.fromEntries(Object.entries(ACTION).slice(0, "rwx".indexOf(action) + 1)), action)}
          ${addressed ? field.text(`destinations_${t.name}`, "허용 주소", 'maxlength="300"', hosts.join(", ")) : ""}
        </div>`}
        <pre>${JSON.stringify({ input: t.input_schema, output: t.output_schema,
          constraints: p.parameter_constraints[t.name], scope: p.tool_reviews[t.name] }, null, 2)}</pre>
      </div></details></div>`;
  })}</fieldset>` : ""}
  ${pending || p.blockers.length ? "" : html`<details class="intake-options"><summary>사용 대상·기한</summary>
    <div class="grid c2">${field.select("valid_days", "사용 기한", VALIDITY, "90")}${approvalAudience(out.request, "all")}</div></details>`}
  ${!p.blockers.length && count && !pending ? field.text("critical_reason", "치명적 발견 수용 사유", reasonAttrs) : ""}
  ${!p.blockers.length && p.risk.tier === "very_high" ? field.text("risk_reason", "위험 수용 사유", reasonAttrs) : ""}`;
}
function intakeDock(out, id, formal = false) {
  const p = out.proposal, pending = out.pending, scope = pending?.scope;
  const need = p.risk.tier === "high" || p.risk.tier === "very_high" ? 2 : 1;
  return html`<div class="row-actions docked">
    ${pending ? html`<span class="small muted">${pending.approvers.length} / ${need} · ${scope.valid_days}일 · ${AUDIENCE[scope.audience || "all"]}${scope.audience_users?.length ? ` · ${scope.audience_users.join(", ")}` : ""}${scope.audience_departments?.length ? ` · ${scope.audience_departments.join(", ")}` : ""}</span>`
      : p.blockers.length ? "" : html`<button type="button" class="link-btn small" data-act="intake-audience" data-intake-approval-scope>${out.request.requested_org?.name || AUDIENCE.all} · ${VALIDITY["90"]}</button>`}
    <button class="btn" type="button" data-act="intake-reject" data-id="${id}">거부</button>
    <button class="btn primary" type="button" data-act="intake-confirm" data-id="${id}" ${p.blockers.length ? raw("disabled") : ""}>${formal ? "정식 승인" : "승인"}</button></div>`;
}

const APPROVABLE = ["HOLD", "VALIDATED", "REMOTE_REVIEWED", "APPROVED"];
let intakeApproval = null;
let lastPolicyTunables = [];
const remoteContract = (r) => r.evidence?.intake_contract || r.evidence?.approval_proposal?.catalog || null;
const LIGHT_TEXT = { allow: "통과", alert: "주의", block: "차단", outline: "미확인", na: "해당 없음" };
const lightText = (key, tone) => (key === "reputation" && tone === "allow" ? "높음" : LIGHT_TEXT[tone]);
const intakeLightsView = (r) => html`<span class="lights">${intakeLights(r).map(([key, label, tone]) => html`<span class="light ${tone}" title="${label} · ${lightText(key, tone)}"><i aria-hidden="true"></i><span>${label}</span><b>${lightText(key, tone)}</b></span>`)}</span>`;
async function intakeDetail(id, tab) {
  const [report, intakeCard] = await Promise.all([api(`/api/mcp-requests/${id}/report`), gw(`policy/intake-card/${encodeURIComponent(id)}`).catch(() => null), loadFeatureLedger(), loadOrgUnits()]);
  const r = report.request, evidence = r.evidence || {};
  const sourceApproved = Boolean(evidence.source_approval && evidence.source_approval.commit_sha === r.commit_sha);
  const sourceRelease = r.intake_kind === "repository" && !r.registered_server_id && (!evidence.local_run || sourceApproved);
  const published = sourceRelease && sourceApproved && r.status === "APPROVED";
  const downloadable = published && Date.parse(evidence.source_approval.expires_at) > Date.now();
  const reviewable = viewer.admin && (!r.own || viewer.solo_approval);
  const registered = r.registered_server_id ? (await gw("registry").catch(() => null))?.registrations?.[r.registered_server_id] : null;
  let out = null;
  let previewError = "";
  const sourceFormal = r.intake_kind === "repository" && r.provisional?.open && sourceApproved;
  if (reviewable && !sourceRelease && !sourceFormal && APPROVABLE.includes(r.status) && (!r.registered_server_id || r.endpoint_reapproval_required || r.provisional?.open)) {
    for (let attempt = 0; attempt < 2 && !out; attempt += 1) {
      try {
        out = await api(`/api/mcp-requests/${id}/approval-preview`, { method: "POST", body: {} });
        previewError = "";
      } catch (error) {
        previewError = error.message;
        if (error.status !== 409) break;
      }
    }
  }
  lastDocument = report;
  intakeApproval = out ? { id, out } : null;
  const needLocal = out && r.intake_kind === "repository" && out.proposal.blockers.some((b) => b.code === "execution-missing");
  const proposed = out?.proposal || evidence.approval_proposal || null;
  const proposedRisk = proposed?.blockers?.length === 0 ? proposed.risk : null;
  const tabs = intakeTabsOf(id, report, registered, proposedRisk, proposed),
    by = Object.fromEntries(tabs.map((t) => [t.key, t]));
  const remote = r.intake_kind === "remote-endpoint";
  const part = (keys) => html`<div class="stack">${keys.filter((k) => by[k]).map((k) => html`<section><h3>${by[k].label}</h3>${by[k].body}</section>`)}</div>`;
  const assurance = out?.pending?.scope?.supplier_assurance || out?.proposal.supplier_assurance || registered?.supplier_assurance || {};
  const supplier = assuranceRows(assurance).filter(([, v]) => v !== UNCONFIRMED);
  const termsBody = by.exit ? html`${supplier.length ? kv(supplier) : ""}${by.exit.body}` : supplier.length ? kv(supplier) : empty("공급자 정보 없음");
  const approveForm = out && !needLocal ? panel("승인 범위", html`<form id="intake-approve" class="stack form" data-form="intake-approve">${intakeScopeFields(out)}</form>`) : "";
  const afterApproval = r.registered_server_id && !out;
  const scopeBody = html`<div class="stack">${approveForm}
    ${afterApproval ? html`<div class="row-actions"><a class="btn sm" href="#/servers/${encodeURIComponent(r.registered_server_id)}">서버 상세에서 바꾸기</a></div>` : ""}
    ${by.scope?.body || ""}
    ${out && by.contract ? by.contract.body : ""}
    ${by.definitions ? html`<details><summary>승인 도구 계약</summary>${by.definitions.body}</details>` : ""}</div>`;
  const tier = RISK_TIER[proposedRisk?.tier || report.risk?.tier];
  const grade = (value, map) => (map[value] ? chip(...map[value]) : "");
  const dataClass = proposed?.data_class || r.risk_input?.data_class;
  const sourceChoice = reviewable && (sourceFormal || (sourceRelease && r.status === "VALIDATED" && !sourceApproved));
  const choices = sourceChoice ? panel("승인 범위", html`<form id="source-approve" class="form stack">${approvalAudience(r, r.own ? "all" : "requester")}</form>`) : "";
  const editable = sourceChoice || (out && !out.pending && !out.proposal.blockers.length);
  const review = out?.request.tool_review || r.tool_review;
  const currentBlocks = registered ? registered.blocked_tools
    : (out?.pending?.scope || evidence.one_click_scope || evidence.source_block_override || evidence.source_approval)?.blocked_tools;
  const controls = editable ? { form: sourceChoice ? "source-approve" : "intake-approve",
    has: (name) => sourceChoice || Object.hasOwn(out.proposal.tools, name) } : null;
  const summary = kv([["신청자", r.submitter_name || r.submitted_by], ["신청 범위", r.requested_org ? r.requested_org.name + " 한정" : "조직 제한 없음"], ["사용 목적", r.purpose],
    ["주소", r.endpoint_url ? html`<span class="mono">${r.endpoint_url}</span>` : html`<span class="mono">${[r.repository_url, r.repository_path].filter(Boolean).join("/")}</span>`],
    ["종류", remote ? "원격 MCP" : "소스 코드"], ["데이터 등급", DATA_CLASS[dataClass]], ["위험 등급", tier ? chip(...tier) : ""],
    ["공급자 평판", grade(evidence.supplier_reputation?.grade, SUPPLIER_GRADE)],
    ["패키지 평판", remote ? "해당 없음" : grade(evidence.reputation_summary?.grade, REPUTATION_GRADE)]]);
  const view = tabGroups([[
    { key: "summary", label: "요약", body: html`<div class="stack">${choices}${pendingBlockForm(r)}<div class="row-actions"><button class="btn sm" type="button" data-act="intake-reputation">선허용·평판 기준</button>
      ${report.criteria ? chip("outline", report.criteria.provisional_enabled ? "선허용 사용" : "선허용 끔") : ""}</div>${panel("도구", toolReviewView(review, controls), { flush: true,
      end: editable && review?.tools.length ? html`<span class="small" data-block-count>차단 0개</span>`
        : currentBlocks?.length ? chip("block", "차단 · " + currentBlocks.join(", ")) : "",
      sub: [toolReviewLine(review), review?.static ? "소스에서 읽은 도구" : ""].filter(Boolean).join(" · ") })}${intakeCard ? html`<a class="intake-card-line" href="#/intake/${encodeURIComponent(id)}?t=policies">${chip(...CARD_LEVEL[intakeCard.level])}<span>${`도입 점검 ${intakeCard.total}개 · 충족 ${intakeCard.counts.pass} · 확인 필요 ${intakeCard.counts.watch} · 미충족 ${intakeCard.counts.fail}`}</span><b>${intakeCard.score ?? "—"}점</b></a>` : ""}${r.provisional?.open ? panel("선허용", html`<p>${r.provisional.kind === "source" ? "정식 승인하면 기한이 90일로 바뀌고, 승인 취소하면 바로 닫힙니다."
        : "정식 승인하면 사용 대상과 기한을 새로 정하고, 회수하면 바로 닫힙니다."}</p>
      ${kv([r.provisional.kind === "source" ? ["열린 범위", "소스 승인(신청자)"] : ["먼저 열린 도구", r.provisional.tools.join(", ")], ...(r.provisional.deferred?.length ? [["정식 승인 뒤 열리는 도구", r.provisional.deferred.join(", ")]] : []),
        ["열린 근거", r.provisional.basis === "preapproval" ? "사전 승인 목록" : r.provisional.kind === "source" ? "High 이상 발견 없음 · 패키지 평판 높음" : "공급자 평판 높음 · 도구 설명 검사 통과"], ["만료", when(r.provisional.valid_until)]])}`) : ""}${out ? panel("신청 정보", intakeProposalView(out)) : ""}${previewError ? html`<div class="note warn" role="alert">${previewError}</div>` : ""}${evidence.managed_source_pending && !evidence.source_block_mismatch ? panel("PC 연결", evidence.managed_source_error ? html`<div class="note warn">PC에 연결하지 못했습니다: ${evidence.managed_source_error}</div>` : html`<p>PC에 등록하는 중</p>`) : ""}
    ${reviewable && sourceRelease && r.status === "VALIDATED" && !sourceApproved && !sourceRunnable(r) ? html`<div class="note warn">실행 진입 파일을 찾지 못해 MCP 서버로 등록되지 않습니다. 승인하면 신청자가 소스를 내려받을 수만 있습니다.</div>` : ""}
    ${downloadable ? panel("소스 받기", html`${evidence.managed_source ? "" : html`<p>실행 진입 파일을 찾지 못해 MCP 서버로 등록하지 않았습니다.</p>`}<p>신청자는 CLIMINT의 <code>mint sources</code>에서 받을 수 있습니다.</p>`) : ""}
    ${by.summary?.body || (out ? "" : by.contract.body)}</div>` },
    { key: "scope", label: "범위", body: scopeBody },
    { key: "risk", label: "위험", body: by.risk.body },
    ...(intakeCard ? [{ key: "policies", label: "도입 점검표", body: scorecardPanel(intakeCard, { intake: true }) }] : []),
    ...(featureLedger ? [{ key: "applicable", label: "적용 정책", body: applicablePanel({ remote: r.intake_kind === "remote-endpoint",
      actions: Object.values(proposed?.tools || {}).map((a) => (typeof a === "string" ? a : a?.action)).filter(Boolean) }) }] : []),
  ], [
    ...(by.findings || by.secrets || by.scanners ? [{ key: "scan", label: "검사", body: part(["scanners", "findings", "secrets"]) }] : []),
    { key: "reputation", label: "평판", body: html`<div class="stack">${reviewCriteria(report)}${by.reputation.body}</div>` },
    ...(by.sbom ? [{ key: "sbom", label: "구성요소", n: by.sbom.n, body: by.sbom.body }] : []),
    { key: "source", label: "출처", body: html`<div class="stack">${by.provenance.body}${r.internal_repo_url ? html`<div class="row-actions"><a class="btn sm" href="${sameSite(r.internal_repo_url)}" target="_blank" rel="noopener noreferrer">사내 저장소 ↗</a></div>` : ""}</div>` },
    { key: "exit", label: "종료 조건", body: termsBody },
    { key: "records", label: "기록", n: by.records.n, body: by.records.body },
  ]], ["", "증거"]);
  const dockCase = out && !needLocal;
  const primary = html`${reviewable && r.intake_kind === "repository" && r.provisional?.open ? html`<button class="btn primary" data-act="intake-source-approve" data-id="${id}">정식 승인</button>` : ""}${reviewable && sourceRelease && r.status === "VALIDATED" ? html`<button class="btn primary" data-act="intake-source-approve" data-id="${id}" >${sourceApproved ? "게시 재시도" : sourceRunnable(r) ? "승인" : "소스만 승인"}</button>` : ""}
    ${reviewable && !dockCase && ["HOLD", "VALIDATED", "FAILED", "REMOTE_REVIEWED"].includes(r.status) ? html`<button class="btn" data-act="intake-reject" data-id="${id}">거부</button>` : ""}`;
  const more = html`${r.intake_kind !== "remote-endpoint" && (["HOLD", "FAILED"].includes(r.status) || r.endpoint_reapproval_required) ? html`<button type="button" data-act="intake-queue" data-id="${id}">재검증</button>` : ""}
    ${reviewable && report.gate?.critical?.count && !report.gate.critical.covered && ["HOLD", "VALIDATED"].includes(r.status) ? html`<button type="button" data-act="intake-accept-risk" data-id="${id}" data-name="${r.display_name}">위험 수용</button>` : ""}
    ${viewer.admin && published ? html`<button type="button" data-act="intake-reject" data-id="${id}" data-withdraw="1">승인 취소</button>` : ""}
    ${viewer.admin && r.provisional?.open && r.registered_server_id ? html`<button type="button" data-act="provisional-revoke" data-id="${r.registered_server_id}" data-name="${r.display_name}">회수</button>` : ""}
    <button type="button" data-act="save-json" data-name="intake-${id}-report.json">보고서 JSON 저장</button>`;
  const body = page({
    head: head(r.display_name, { back: html`<a class="back" href="#/intake?t=review">← 도입 심사</a>`,
      status: html`${chip(...intakeStatusChip(r))}${r.provisional?.open ? chip("outline", `만료 ${when(r.provisional.valid_until)}`) : ""}${downloadable ? chip("allow", "CLIMINT 다운로드 가능") : published ? chip("alert", "사용 기한 만료") : ""}`,
      actions: html`${primary}${rowMenu(more, "더보기")}` }),
    kpis: html`<div class="summary-kv">${summary}</div>`,
    tabs: view, active: view.some((t) => t.key === tab) ? tab : "summary" });
  return { html: body, dock: out && !needLocal ? intakeDock(out, id, Boolean(r.provisional?.open)) : "", after: CHECKING.includes(r.status) ? () => watchIntakeDetail(id) : undefined };
}
function watchIntakeDetail(id) {
  const seq = routeSeq;
  intakeTimer = setInterval(async () => {
    if (document.hidden || seq !== routeSeq || $("#drawer").classList.contains("open") || $("#dialog").open) return;
    try {
      const out = await intakeDetail(id, current.query.get("t") || "");
      if (seq !== routeSeq) return;
      const markup = String(out.html);
      if (markup !== intakeRendered) {
        const y = window.scrollY;
        $("#view").innerHTML = markup + String(out.dock ?? "");
        intakeRendered = markup;
        window.scrollTo(0, y);
      }
      if (!out.after) stopIntake();
    } catch { }
  }, 4000);
}

const plainLine = (s) => String(s || "").replace(/<[^>]*>/g, " ").replace(/[*_`#|>]+/g, " ").replace(/\s+/g, " ").trim();
const evidenceLink = (url, label) => /^https:\/\/github\.com\//.test(String(url || ""))
  ? html`<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>` : html`${label}`;

const VERDICT = { met: ["allow", "충족"], unmet: ["block", "미충족"], unclear: ["alert", "불명확"] };
const EXIT_TERM_CRITERION = { provider_credential_disclosure: "C1", revocation_evidence: "C2", audit_access_retained: "C4" };
const CHECKING = ["VALIDATION_QUEUED", "VALIDATING"];
function exitConclusionChip(r) {
  const c = r.evidence?.exit_terms_conclusion;
  if (r.requested_transport === "stdio") return NONE;
  if (r.exit_terms?.verified_by) return termsVerified(r.exit_terms) ? chip("allow", "확인 완료") : chip("block", "조건 미충족");
  if (r.exit_terms?.risk_accepted_by) return chip("alert", "위험 수용");
  if (c?.grade) return gradeChip(c.grade, "예상 ");
  return CHECKING.includes(r.status) ? chip("outline", "확인 중") : NONE;
}
function exitTermsView(id, r, investigation, c) {
  const open = ["HOLD", "VALIDATION_QUEUED", "VALIDATING", "VALIDATED"].includes(r.status);
  const record = open && r.requested_transport !== "stdio"
    ? html`<div class="row-actions"><button class="btn sm" data-act="intake-terms" data-id="${id}" data-name="${r.display_name}">직접 확인 기록</button></div>` : "";
  if (!c?.grade) return html`<div class="stack">${empty(CHECKING.includes(r.status) ? "확인 중" : "확인 결과 없음")}
    ${open && !CHECKING.includes(r.status) ? html`<div class="row-actions center"><button class="btn primary" data-act="intake-queue" data-id="${id}">다시 확인</button></div>` : ""}${record}</div>`;
  return html`<div class="stack">
    <div class="row-actions">${gradeChip(c.grade, "예상 ")}<span class="small muted">문서 ${investigation?.scanned_files ?? 0}개</span></div>
    ${c.summary ? html`<p>${c.summary}</p>` : ""}
    <table class="data"><thead><tr><th>조건</th><th>판정</th><th>근거</th></tr></thead><tbody>
      ${Object.keys(EXIT_TERM_CRITERION).filter((key) => c.terms?.[key]).map((key) => [key, c.terms[key]]).map(([key, t]) => html`<tr>
        <td class="nowrap"><b>${EXIT_TERM_CRITERION[key]}</b> ${EXIT_TERMS[key]}</td>
        <td>${chip(...(VERDICT[t.verdict] || ["", t.verdict]))}</td>
        <td class="small">${(t.evidence || []).length ? t.evidence.map((e) => html`<div>${evidenceLink(e.url, `${e.path}:${e.line}`)}<span class="sub">${short(plainLine(e.excerpt), 140)}</span></div>`) : NONE}</td></tr>`)}
    </tbody></table>
    ${r.exit_terms?.verified_by ? panel("직접 확인", html`${chip(termsVerified(r.exit_terms) ? "allow" : "block", termsVerified(r.exit_terms) ? "충족" : "미충족")}
      <p>${r.exit_terms.note}</p><p class="small">${evidenceLink(r.exit_terms.evidence_url, r.exit_terms.evidence_url)}</p>`) : ""}
    ${r.exit_terms?.risk_accepted_by ? panel("위험 수용", html`<p>${r.exit_terms.risk_acceptance}</p>
      <p class="small muted">${r.exit_terms.risk_accepted_by} · ${when(r.exit_terms.risk_accepted_at)}</p>`) : ""}
    ${record}
  </div>`;
}

const verdictChip = (ok, yes = "일치", no = "미확인") => (ok ? chip("allow", yes) : chip("alert", no));
function intakeProvenanceView(p) {
  if (!p?.kind) return empty("기록 없음");
  const hosted = p.kind === "provider-hosted", a = p.artifact || {}, v = p.verification;
  return kv([
    ["공급 주소", html`<span class="mono">${p.source_url}</span>`],
    ["버전", p.version ? html`<code>${p.version}</code>` : NONE],
    ["라이선스", hosted ? "해당 없음" : p.license?.spdx ? `${p.license.spdx} · ${p.license.source === "operator" ? "승인자 기재" : "검사기"}` : NONE],
    ["배포 파일 해시", hosted ? "해당 없음" : a.sha256 ? html`<code>${a.sha256}</code>` : NONE],
    ["파일", !hosted && a.files != null ? `${a.files}개 · ${a.bytes}바이트` : ""],
    ["사본 대조", hosted ? "해당 없음" : v ? html`${verdictChip(v.match === true, "일치", "불일치")}<span class="sub">${when(v.at)} · ${v.by}</span>` : verdictChip(false)],
    ["서명·빌드 증명", hosted ? "해당 없음" : v?.provenance_status || "확인 안 됨"],
  ]);
}
const outcomeChip = (o) => chip(...(REVIEW_OUTCOME[o] || ["", o]));
function reviewRecords(events, r) {
  const consent = events.filter((e) => e.kind === "user-consent");
  const operator = events.filter((e) => !["user-consent", "runtime-egress"].includes(e.kind));
  return html`<div class="stack">
    ${panel("사용자 동의", html`<table class="data"><thead><tr><th>신청자</th><th>시각</th><th>목적</th></tr></thead><tbody>
      ${(consent.length ? consent : [{ actor: r.submitted_by, created_at: r.created_at, reason: r.purpose }]).map((e) => html`<tr><td>${e.actor}${basisMini(eventBasis("user-consent"))}</td>
        <td class="small nowrap">${when(e.created_at)}</td><td>${e.reason || NONE}</td></tr>`)}</tbody></table>`, { flush: true })}
    ${panel("운영자 승인", operator.length ? html`<table class="data"><thead><tr><th>시각</th><th>구분</th><th>처리자</th><th>결과</th><th>사유</th></tr></thead><tbody>
      ${operator.map((e) => html`<tr><td class="small nowrap">${when(e.created_at)}</td><td>${REVIEW_KIND[e.kind] || e.kind}${basisMini(eventBasis(e.kind))}</td><td>${e.actor}</td>
        <td>${outcomeChip(e.outcome)}</td><td>${e.reason ? short(e.reason, 120) : NONE}</td></tr>`)}</tbody></table>` : empty("기록 없음"), { flush: true })}
  </div>`;
}
const destinationText = (list) => ((list || []).length ? list.join(", ") : "없음");
// What the approved tools can actually do, not what the whole proposal could: a server whose read tools alone were
// approved has read permission, and only a remote server or a tool with an address can send outside.
function approvedProfile(s, registration) {
  const actions = Object.values(registration?.tools || {});
  const permission = actions.includes("x") ? "x" : actions.includes("w") ? "w" : actions.length ? "r" : registration?.risk_assessment?.input?.permission;
  const addressed = Object.values(registration?.tool_reviews || {}).some((r) => r?.destinations?.length || r?.open_addresses);
  return { permission, external: (s.deployment === "provider" && !String(s.endpoint || "").startsWith("local:")) || addressed };
}
function scopeTerms(item, remote = true) {
  const terms = [item.inputs && `입력 ${item.inputs.join(", ") || "없음"}`, item.mask && "입력 민감정보 가림",
    item.grade === "nonimportant" && (remote || item.destinations?.length || item.open_addresses) && `외부 전송 ${DATA_CLASS.nonimportant} 등급까지`,
    item.accepts_from?.length && `중요정보 수신 ${item.accepts_from.join(", ")}`, item.consent && "사용자 동의", item.confirm && "호출마다 본인 확인",
    item.high_impact && `중대 영향 · ${(item.impact_domains || []).map((d) => IMPACT_DOMAIN[d] || "—").join(" · ")}`].filter(Boolean);
  return terms.length ? html`<div class="pill-list">${terms.map((t) => chip("plain", t))}</div>` : NONE;
}
function scopeTable(tools, reviews, dataClass, serverId = null, addressTools = [], showClass = true, remote = true) {
  const names = Object.keys(tools || {});
  if (!names.length) return empty("범위 없음");
  return html`${dataClass && showClass ? kv([["데이터 등급", DATA_CLASS[dataClass] || dataClass]]) : ""}
    <table class="data"><thead><tr><th>도구</th><th>행위</th><th>목적</th><th>자산</th><th>외부 목적지</th><th>조건</th></tr></thead><tbody>
    ${names.map((name) => { const item = reviews?.[name]; return html`<tr><td><code>${breakName(name)}</code></td>
      <td>${chip({ r: "allow", w: "alert", x: "block" }[tools[name]] || "", ACTION[tools[name]] || tools[name])}</td>
      ${item ? html`<td>${item.purpose}</td><td>${item.asset}</td><td>${destinationText(item.destinations)}</td><td>${scopeTerms(item, remote)}
        ${serverId ? html`<button class="btn sm" data-act="impact-scope" data-id="${serverId}" data-tool="${name}">중대 영향 심사</button>` : ""}
        ${serverId && addressTools.includes(name) ? html`<button class="btn sm" data-act="destination-scope" data-id="${serverId}" data-tool="${name}">허용 주소</button>` : ""}</td>`
        : html`<td colspan="4">${chip("block", "범위 미심사")}</td>`}</tr>`; })}</tbody></table>
    <p class="note">최종 목적지 검증 미지원: 공급자가 호스팅하는 원격 서버의 내부 연결과 직원 PC에서 실행되는 로컬 서버의 외부 연결은 확인하지 못합니다.</p>`;
}
function toolSunsetRow(serverId, name) {
  const state = registry?.tool_sunset?.tools?.[`${serverId}/${name}`];
  return state ? [state.last_use ? when(state.last_use, { seconds: true }) : NONE,
    state.deadline ? when(state.deadline, { seconds: true }) : NONE, state.status || NONE] : [NONE, NONE, NONE];
}
function gateView(gate) {
  if (!gate) return NONE;
  const db = gate.vuln_db;
  return html`<div class="stack">
    ${gate.scanners.length ? html`<table class="data"><thead><tr><th>검사기</th><th>버전</th><th>결과</th><th>시각</th></tr></thead><tbody>
      ${gate.scanners.map((x) => html`<tr><td>${x.scanner}</td><td>${x.version || NONE}</td>
        <td>${x.status ? chip(...(SCAN_STATE[x.status] || ["", x.status])) : NONE}</td><td class="small">${x.scanned_at ? when(x.scanned_at) : "—"}</td></tr>`)}</tbody></table>` : ""}
    ${db ? kv([["취약점 DB 갱신", db.updated_at ? html`${when(db.updated_at)} · ${db.age_days < 1 ? "24시간 이내" : `${Math.floor(db.age_days)}일 전`} · 기준 ${db.max_days}일` : NONE]]) : ""}
    ${gate.critical?.count ? kv([["치명적 발견", html`${gate.critical.count}건 ${gate.critical.covered ? chip("restrict", "수용 중") : chip("block", "수용 필요")}`]]) : ""}
    ${gate.blockers.length ? html`<div class="pill-list">${gate.blockers.map((b) => chip("block", b.message))}</div>` : ""}</div>`;
}

const REPUTATION_GRADE = { trusted: ["allow", "평판 높음"], review: ["alert", "검토 필요"], unknown: ["outline", "판별 불가"], failed: ["block", "악성 패키지 일치"] };
const REPUTATION_REASON = { MALICIOUS_PACKAGE_RECORD: "악성 패키지 기록과 일치", SUSPECT_CODE: "의심 코드 규칙 발견", NEW_PACKAGE: "첫 발행이 30일 이내",
  DEPRECATED_VERSION: "폐기 표시된 판본", LOW_SCORECARD: "공급망 점검 점수 낮음", NO_SOURCE_REPO: "출처 저장소 확인 안 됨", NO_RECORD: "공개 발행 이력 없음" };
const REPUTATION_GAP = { GUARDDOG: "악성 코드 탐지 미완료", OSV: "악성 패키지 기록 조회 미완료", DEPS_DEV: "발행 이력 조회 미완료" };
const reasonText = (code) => REPUTATION_REASON[code] || REPUTATION_GAP[Object.keys(REPUTATION_GAP).find((k) => code.startsWith(k + "_"))] || code;
const PACKAGE_SYSTEM = { pypi: "PyPI", npm: "npm" };
const CHECK_WAIT = { VALIDATION_QUEUED: "검증 대기", VALIDATING: "검증 중" };
const checkWait = (status, idle = "검사 대기") => (status === "VALIDATING" ? "검사 중" : idle);
function reputationScope(m, dep) {
  const scope = m.scope || dep.scope;
  if (!scope?.path) return "";
  const where = m.scope?.scanned_path ?? dep.scope?.manifest_path ?? "";
  return html`<div class="note"><b>검사 범위:</b> <span class="mono">${scope.path}</span>${scope.fallback ? html`<span class="sub">신청 경로에 패키지 정의가 없어 상위 경로에서 검사했습니다. <span class="mono">${where || "/"}</span></span>` : ""}</div>`;
}
const OUT_OF_SCOPE = "신청 경로 밖 · 판정 제외";
const SUPPLIER_GRADE = { trusted: ["allow", "높음"], review: ["alert", "보통"], unknown: ["outline", "판별 불가"], failed: ["block", "낮음"] };
const SUPPLIER_REASON = { REGISTRY_DEPRECATED: "공식 목록에서 지원 중단 표시", REPOSITORY_ARCHIVED: "저장소 보관 처리됨", TLS_EXPIRED: "인증서 만료",
  TLS_UNVERIFIED: "인증서 검증 실패", DOMAIN_NEW: "도메인 등록 30일 미만", REGISTRY_VERIFIED: "공식 목록 등재·게시자 확인", DOMAIN_AGED: "도메인 등록 1년 이상",
  TLS_ORGANIZATION: "조직 확인 인증서", GITHUB_VERIFIED: "GitHub 조직 도메인 확인", GITHUB_ESTABLISHED: "GitHub 1년 이상·별 100개 이상", LOOKUP_FAILED: "조회 실패" };
const SUPPLIER_PUBLISHER = { domain: "도메인 소유 확인", github: "GitHub 계정 확인" };
function supplierRows(sig) {
  const lookup = (x, ok, evidence) => !x || x.status === "NOT_APPLICABLE" ? null : x.status === "FAILED" ? [chip("outline", "판별 불가"), x.error || "—"] : [ok, evidence];
  const reg = sig.registry, tls = sig.tls, dom = sig.domain, git = sig.github;
  return [
    ["공식 MCP 목록", lookup(reg, reg?.listed ? chip(reg.state === "active" ? "allow" : "block", reg.state === "active" ? "등재" : "지원 중단") : chip("outline", "미등재"),
      reg?.listed ? [reg.name, SUPPLIER_PUBLISHER[reg.publisher]].filter(Boolean).join(" · ") : "—")],
    ["TLS 인증서", lookup(tls, tls?.verified && !tls?.expired ? chip("allow", "확인") : chip("block", tls?.expired ? "만료" : "검증 실패"),
      tls?.verified ? [`발급 ${tls.issuer || "—"}`, tls.organization ? `조직 ${tls.organization}` : "조직 확인 없음", `만료까지 ${tls.days_left}일`].join(" · ") : tls?.error || "—")],
    ["도메인 등록", lookup(dom, dom?.age_days < 30 ? chip("block", "30일 미만") : chip("allow", "확인"), `${dom?.domain || ""} · ${dom?.registered || "—"} (${dom?.age_days}일 전)`)],
    ["GitHub 게시자", lookup(git, git?.found ? (git.archived ? chip("block", "보관됨") : git.verified ? chip("allow", "조직 확인") : chip("outline", "미확인")) : chip("outline", "계정 없음"),
      git?.found ? [git.owner, git.kind, git.created ? `생성 ${git.created} (${git.account_days}일 전)` : "", git.stars != null ? `별 ${git.stars}` : "", git.pushed ? `마지막 푸시 ${git.pushed}` : ""].filter(Boolean).join(" · ") : git?.owner || "—")],
  ].filter(([, cell]) => cell);
}
function reviewCriteria(report) {
  const c = report.criteria;
  if (!c) return "";
  const remote = report.request.intake_kind === "remote-endpoint";
  const opening = remote
    ? [["대상", "미등록 주소 · 도구 조회 성공 · 설명 경고 없음 · 공급자 평판 높음"],
       ["데이터 등급", c.classes.map((x) => DATA_CLASS[x]).join(" · ")],
       ["위험 등급", c.tiers.map((x) => RISK_TIER[x][1]).join(" · ")],
       ["열리는 범위", "신청자만 · 읽기 도구 · 주소 인자가 있으면 허용 호스트 확인"]]
    : [["대상", "직원 신청 · 소스 검증 완료 · 검사 통과"],
       ["검사", "High 이상 발견 없음 · 악성 패키지 없음 · 패키지 평판 높음"],
       ["열리는 범위", "신청자만 · 소스 승인"]];
  return html`<div class="stack">
    ${panel("선허용 기준", kv([...opening, ["기한", `${c.days}일`]]),
      { status: c.provisional_enabled ? chip("allow", "사용") : chip("outline", "끔") })}
    ${panel("공급자 평판 기준", kv([
      ["낮음 · 우선 적용", `도메인 등록 ${c.new_days}일 미만 · 저장소 보관 처리 · TLS 만료 또는 검증 실패 · 공식 목록 지원 중단 중 하나`],
      ["높음", `GitHub 조직 도메인 확인 또는 긍정 신호 ${c.signals}개 이상`],
      ["GitHub", `계정 생성 ${c.old_days}일 이상이고 저장소 별 ${c.stars}개 이상이면 긍정 신호 1개`],
      ["도메인 등록", `등록 ${c.old_days}일 이상이면 긍정 신호 1개`],
      ["기타 긍정 신호", "공식 MCP 목록 등재 및 게시자 확인 · 조직 확인 TLS 인증서"],
      ["보통", "조회 성공 · 높음과 낮음 기준에 해당 없음"],
      ["판별 불가", "조회에 성공한 항목 없음"]]))}</div>`;
}
function supplierView(sum) {
  if (!sum) return empty("조사 전");
  const rows = supplierRows(sum.signals || {});
  return html`<div class="stack">
    <p>${chip(...(SUPPLIER_GRADE[sum.grade] || ["outline", "판별 불가"]))}</p>
    ${sum.reasons?.length ? html`<div class="pill-list">${sum.reasons.map((c) => chip("plain", SUPPLIER_REASON[c] || c))}</div>` : ""}
    ${rows.length ? html`<table class="data"><thead><tr><th>항목</th><th>결과</th><th>근거</th></tr></thead>
      <tbody>${rows.map(([name, [result, evidence]]) => html`<tr><td>${name}</td><td>${result}</td><td class="small">${evidence}</td></tr>`)}</tbody></table>` : ""}
    <p class="small muted">조사 시각 ${sum.checked_at ? when(sum.checked_at) : "—"}</p>
  </div>`;
}
function reputationView(evidence, status) {
  const m = evidence.malware, sum = evidence.reputation_summary;
  if (!m || !sum) return empty(checkWait(status));
  const all = m.findings || [], found = all.filter((f) => !f.out_of_scope), other = all.filter((f) => f.out_of_scope);
  const hits = m.osv?.hits || [], otherHits = m.osv?.other_hits || [], dep = evidence.reputation || {};
  const suspect = found.filter((f) => !f.test_only && !f.capability).length;
  const lookup = (state) => (state === "FAILED" ? chip("outline", "판별 불가") : state === "DONE" ? chip("allow", "완료") : chip("outline", "해당 없음"));
  const noRecord = (dep.signals || []).includes("NO_RECORD");
  const absent = noRecord ? "공개 이력 없음" : NONE;
  const findingTable = (rows) => html`<table class="data"><thead><tr><th>규칙</th><th>위치</th><th>비고</th></tr></thead>
      <tbody>${rows.map((f) => html`<tr><td>${f.rule}</td><td class="mono small">${(f.locations || []).join(", ") || "—"}</td><td>${f.test_only ? "시험 파일에서만" : f.capability ? "기능 표지" : "—"}</td></tr>`)}</tbody></table>`;
  const hitTable = (rows) => html`<table class="data"><thead><tr><th>구성요소</th><th>판본</th><th>기록</th></tr></thead>
      <tbody>${rows.map((h) => html`<tr><td>${h.package}</td><td>${h.version || "—"}</td><td class="mono small">${h.id}${h.unverified ? html`<span class="sub">상세 확인 실패 · 일치로 유지</span>` : ""}</td></tr>`)}</tbody></table>`;
  return html`<div class="stack">
    <p>${chip(...(REPUTATION_GRADE[sum.grade] || ["outline", "판별 불가"]))}</p>
    ${sum.reasons.length ? html`<div class="pill-list">${sum.reasons.map((c) => chip("plain", reasonText(c)))}</div>` : ""}
    ${reputationScope(m, dep)}
    ${kv([
      ["악성 코드 탐지", html`${lookup(m.status)} ${m.status === "DONE" ? (suspect ? chip("alert", `의심 ${suspect}건`) : chip("allow", "발견 없음")) : ""}${m.error ? html`<span class="sub mono">${m.error}</span>` : ""}`],
      ["악성 패키지 기록", html`${lookup(m.osv?.status)} ${m.osv?.status === "DONE" ? (hits.length ? chip("block", `일치 ${hits.length}건`) : chip("allow", "일치 0건")) : ""}${otherHits.length ? chip("outline", `저장소의 다른 경로 ${otherHits.length}건`) : ""}`],
      ["조회한 패키지", dep.package ? html`<span class="mono">${PACKAGE_SYSTEM[dep.ecosystem] || dep.ecosystem} ${dep.package}${dep.version ? ` ${dep.version}` : ""}</span>` : absent],
      ["첫 발행", dep.first_release ? `${dep.first_release} (${dep.age_days}일 전)` : absent],
      ["발행 증명", dep.provenance === undefined ? absent : dep.provenance ? "확인됨" : "없음"],
      ["출처 저장소", dep.repo ? html`<span class="mono">${dep.repo}</span>` : absent],
      ["공급망 점검 점수", dep.scorecard ?? absent],
      ["발행 이력 조회", html`${lookup(dep.status)}${dep.error ? html`<span class="sub mono">${dep.error}</span>` : ""}`],
    ])}
    ${hits.length ? hitTable(hits) : ""}
    ${found.length ? findingTable(found) : ""}
    ${other.length || otherHits.length ? html`<h4>저장소의 다른 경로</h4><p class="small muted">등급 판정 제외</p>
      ${otherHits.length ? hitTable(otherHits) : ""}${other.length ? findingTable(other) : ""}` : ""}
  </div>`;
}

function intakeTabsOf(id, report, registered, proposedRisk = null, proposal = null) {
  const r = report.request, evidence = r.evidence || {}, investigation = report.exit_terms_discovery;
  const accepted = report.risk_acceptances || [];
  if (r.intake_kind === "remote-endpoint") {
    const review = evidence.remote_contract, approval = evidence.remote_approval;
    const offered = !review && Object.keys(proposal?.tools || {}).length ? proposal : null;
    const catalog = proposal?.catalog || evidence.intake_contract || null;
    const requested = r.requested_tools || [];
    const submittedTools = requested.length ? requested : (evidence.intake_contract?.tools || catalog?.tools || []).map((t) => t.name);
    const hosted = r.provenance?.kind ? r.provenance : proposal?.provenance?.kind ? proposal.provenance
      : catalog ? { kind: "provider-hosted", source_url: r.endpoint_url, version: catalog.version } : null;
    return [
      {key: "contract", label: "계약·범위", body: html`<div class="stack">
        ${panel("서비스", kv([["MCP 주소", html`<span class="mono">${r.endpoint_url}</span>`], ["사용 목적", r.purpose]]))}
        ${review ? panel("계약 검토", kv([["검토 내용", review.review_note], ["검토자", `${actorName(r, review.reviewed_by)} · ${when(review.reviewed_at)}`],
          ["허용 사용자", audienceText((review.allowed_principals || []).map((who) => actorName(r, who)))], ["사용 기한", when(review.valid_until)],
          ["서버", `${review.advertised_name} ${review.version}`], ["계약 해시", html`<code>${review.registration.catalog_hash}</code>`],
          ["승인 도구", Object.keys(review.registration.tools || {}).join(", ")]]))
          : panel("수집한 계약", catalog ? kv([["서버", [catalog.server_name, catalog.version].filter(Boolean).join(" ") || NONE],
            ["계약 지문", catalog.catalog_hash ? html`<code>${catalog.catalog_hash}</code>` : NONE], ["신청 도구", submittedTools.join(", ") || NONE],
            ...(evidence.intake_contract?.collected_at ? [["수집 시각", when(evidence.intake_contract.collected_at)]] : [])]) : empty("수집 전"))}
        ${panel("허용 인자 범위", review || offered ? html`<pre>${JSON.stringify((review || offered).parameter_constraints || {}, null, 2)}</pre>` : empty("검토 전"))}
        ${panel("도입 승인", approval ? kv([["승인", `${actorName(r, approval.actor)} · ${when(approval.at)}`], ["위험 수용", approval.risk_acceptance],
          ["검토 해시", html`<code>${approval.review_digest}</code>`]]) : empty("승인 전"))}
      </div>`},
      {key: "scope", label: "범위", body: review ? scopeTable(review.registration.tools, review.registration.tool_reviews, review.registration.data_class)
        : offered ? scopeTable(offered.tools, offered.tool_reviews, offered.data_class) : empty("검토 전")},
      {key: "risk", label: "영향평가", body: riskView(report.risk, proposedRisk)},
      {key: "provenance", label: "출처", body: intakeProvenanceView(hosted)},
      {key: "reputation", label: "평판", body: panel("공급자 평판", supplierView(evidence.supplier_reputation))},
      {key: "records", label: "승인 기록", body: reviewRecords(report.events || [], r)},
      {key: "definitions", label: "승인 도구 계약", body: review ? html`<pre>${JSON.stringify(review.tools, null, 2)}</pre>`
        : catalog?.tools ? html`<pre>${JSON.stringify(catalog.tools.filter((t) => !requested.length || requested.includes(t.name)), null, 2)}</pre>` : empty("검토 전")},
    ];
  }
  const scanners = Object.entries(evidence.scanners || {});
  const allFindings = report.reports.flatMap((scan) => (scan.summary?.findings || []).map((f) => ({ ...f, scanner: scan.scanner })));
  const findings = allFindings.filter((f) => f.scanner !== "Gitleaks");
  const secretFindings = allFindings.filter((f) => f.scanner === "Gitleaks");
  const inventory = report.reports.find((scan) => scan.scanner === "Syft")?.summary || {};
  return [
    { key: "summary", label: "요약", body: html`<div class="stack">
      ${panel("검증 결과", html`<p>${r.review_note || CHECK_WAIT[r.status] || "검증 대기"}</p>
        <p class="mono small">${r.repository_url}<br />${r.commit_sha || "—"}</p>
        ${kv([["SBOM 구성요소", evidence.sbom_components], ["치명", evidence.critical], ["높음", evidence.high], ["보통", evidence.medium]])}`)}
      ${panel("검사 기준", gateView(report.gate))}
    </div>` },
    { key: "scanners", label: "검사 단계", body: html`<div class="stack">
      ${scanners.length ? html`<table class="data"><thead><tr><th>검사기</th><th>결과</th><th>오류</th></tr></thead>
        <tbody>${scanners.map(([name, s]) => html`<tr><td>${name}</td><td>${chip(s.status === "DONE" ? "allow" : "block", s.status === "DONE" ? "완료" : "실패")}</td><td>${s.error || "—"}</td></tr>`)}</tbody></table>` : empty(checkWait(r.status))}
      ${report.artifacts.length ? html`<div class="row-actions">${report.artifacts.map((a) => html`
        <button class="btn sm" data-act="intake-download" data-id="${id}" data-kind="${a.kind}" data-name="${a.filename}">${ARTIFACT_KIND[a.kind] || a.kind} JSON</button>`)}</div>` : ""}
    </div>` },
    { key: "reputation", label: "평판", body: html`<div class="stack">
      ${panel("공급자 평판", supplierView(evidence.supplier_reputation))}
      ${panel("패키지 평판", reputationView(evidence, r.status))}
    </div>` },
    { key: "findings", label: "취약점·코드 검사", n: findings.length, body: html`
      ${report.reports.some((s) => s.summary?.truncated && s.scanner !== "Syft") ? html`<p class="small muted">검사기별 최대 200건</p>` : ""}
      ${findings.length ? html`<table class="data"><thead><tr><th>검사기·등급</th><th>발견</th><th>대상</th><th>설치 → 수정 버전</th></tr></thead>
      <tbody>${findings.map((f) => html`<tr><td>${f.scanner}<span class="sub">${f.severity}</span></td>
        <td><b>${f.id}</b><span class="sub">${f.title}</span></td><td>${f.target}<span class="sub">${f.package || ""}</span>${f.out_of_scope ? html`<span class="sub">${OUT_OF_SCOPE}</span>` : ""}</td>
        <td>${f.installed_version || "—"} → ${f.fixed_version || "—"}</td></tr>`)}</tbody></table>`
        : empty(scanners.some(([, s]) => s.status === "FAILED") || r.status === "FAILED" ? "검사 실패" : ["VALIDATED", "APPROVED", "REJECTED"].includes(r.status) ? "발견 없음" : checkWait(r.status))}` },
    {key: "secrets", label: "비밀 정보 검사", n: secretFindings.length, body: html`
      ${secretFindings.length ? html`<table class="data"><thead><tr><th>규칙·등급</th><th>파일</th><th>행</th></tr></thead><tbody>${secretFindings.map((f) => html`<tr><td>${f.id}<span class="sub">${f.severity}</span></td><td>${f.target}${f.out_of_scope ? html`<span class="sub">${OUT_OF_SCOPE}</span>` : ""}</td><td>${f.line || "—"}</td></tr>`)}</tbody></table>` : empty(evidence.scanners?.gitleaks?.status === "DONE" ? "발견 없음" : checkWait(r.status))}`},
    { key: "sbom", label: "SBOM", n: inventory.components, body: html`
      ${inventory.truncated ? html`<p class="small muted">최대 200개</p>` : ""}
      ${(inventory.inventory || []).length ? html`<table class="data"><thead><tr><th>이름</th><th>버전</th><th>유형</th><th>식별자·라이선스</th></tr></thead>
        <tbody>${inventory.inventory.map((c) => html`<tr><td>${c.name}</td><td>${c.version || "—"}</td><td>${c.type}</td>
          <td class="small">${c.purl || "—"}<span class="sub">${(c.licenses || []).map((l) => l.expression || l.license?.id || l.license?.name || "미상").join(", ")}</span></td></tr>`)}</tbody></table>`
        : empty(inventory.components === 0 ? "구성요소 없음" : r.status === "FAILED" ? "생성 실패" : "생성 대기")}` },
    { key: "exit", label: "종료 조건", body: exitTermsView(id, r, investigation, evidence.exit_terms_conclusion) },
    { key: "scope", label: "범위", body: registered ? scopeTable(registered.tools, registered.tool_reviews, registered.data_class) : empty("등록 전") },
    { key: "risk", label: "영향평가", body: riskView(report.risk, proposedRisk) },
    { key: "provenance", label: "출처", body: intakeProvenanceView(r.provenance) },
    { key: "records", label: "승인 기록", n: accepted.length || undefined, body: html`<div class="stack">${reviewRecords(report.events || [], r)}
      ${accepted.length ? panel("위험 수용", html`<table class="data"><thead><tr><th>수용자</th><th>기한</th><th>건수</th><th>사유</th></tr></thead><tbody>
        ${accepted.map((a) => html`<tr><td>${a.accepted_by}</td><td class="small nowrap">${when(a.expires_at)}</td><td class="num">${a.critical_count}</td><td>${short(a.reason, 120)}</td></tr>`)}</tbody></table>`, { flush: true }) : ""}</div>` },
  ];
}

ROUTES.termination = async (caseId, tab, query = new URLSearchParams()) => (caseId ? caseView(caseId, tab) : ROUTES.servers("", "termination", query));

function terminationList(result, relationships, attention, casePage) {
  if (!result) return empty("", { failed: true });
  const { cases, summary } = result;
  for (const r of relationships) r.actual_grade = cases.find((c) => String(c.id) === String(r.latest_case))?.grade;
  const caseTotal = result.total ?? cases.length, totalPages = Math.max(1, Math.ceil(caseTotal / (result.page_size || 50)));
  const caseHref = (p) => `#/servers?${new URLSearchParams({ t: "termination", ...(attention ? { attention } : {}), page: p })}`;
  const expected = (c) => relationships.find((r) => r.id === c.relationship_id)?.readiness?.best_attainable_grade;
  const chips = filterChips([["all", "전체", summary.total_cases, "#/servers?t=termination"], ["required", "조치 필요", summary.action_required, "#/servers?t=termination&attention=required"],
    ["overdue", "기한 초과", summary.overdue, "#/servers?t=termination&attention=overdue"]], attention || "all");
  return html`<div class="stack">${chips}${!caseTotal && !attention ? html`<div class="idle-state"><p class="empty" role="status">진행 중인 종료 없음</p><a class="btn" href="#/servers?t=servers">MCP 서버 보기</a></div>` : panel(attention === "required" ? "조치 필요" : attention === "overdue" ? "기한 초과" : "종료 처리", html`<table class="data"><thead><tr><th>MCP 서버</th><th>상태</th><th>단계</th><th class="num">미회수 대상</th><th>기한</th><th>예상 결과</th><th>실제 결과</th></tr></thead><tbody>
    ${cases.map((c) => { const due = caseDue(c, summary.sla_days); return html`<tr class="clickable" tabindex="0" data-act="open-case" data-id="${c.id}">
      <td><b>${c.display_name}</b></td>
      <td>${chip(c.status === "CLOSED" ? "outline" : "approval", CASE_STATUS[c.status] || c.status)}${c.overdue ? chip("block", "기한 초과") : ""}</td>
      <td><span class="rail" role="img" aria-label="${PROCEDURE[Math.min(caseDone(c), PROCEDURE.length - 1)]}" title="${PROCEDURE[Math.min(caseDone(c), PROCEDURE.length - 1)]}">${PROCEDURE.map((_, i) => html`<i class="${i < caseDone(c) ? "done" : i === caseDone(c) ? "now" : ""}"></i>`)}</span></td>
      <td class="num ${c.outstanding ? "bad-text" : ""}">${c.outstanding}개</td>
      <td class="small nowrap ${c.overdue ? "bad-text" : ""}">${due ? when(due) : "—"}</td>
      <td>${expected(c) ? gradeChip(expected(c)) : NONE}</td><td>${c.grade ? gradeChip(c.grade) : NONE}</td></tr>`; })}
    </tbody></table>${cases.length ? "" : empty("종료 처리 없음")}`, { flush: true,
      end: totalPages > 1 ? html`<div class="row-actions">${casePage > 1 ? html`<a class="btn sm" href="${caseHref(casePage - 1)}">이전</a>` : ""}<span>${casePage} / ${totalPages}</span>${casePage < totalPages ? html`<a class="btn sm" href="${caseHref(casePage + 1)}">다음</a>` : ""}</div>` : "" })}</div>`;
}

let termRelationships = [];
const REVOKE_KEY = { gateway_access: "게이트웨이 접근", endpoint_configs: "엔드포인트 설정", server_held: "서버 보유 자격" };
const revokeTotal = (revoke = {}) => Object.keys(REVOKE_KEY).reduce((sum, k) => sum + (Number(revoke[k]) || 0), 0);
const operatorLabel = (r) => (r.deployment === "provider" ? `제공자 ${r.provider || ""}`.trim() : "사내");
let currentCase = null;
const PROCEDURE = ["이용 관계 확정", "강제 경로 차단", "모집단 열거", "회수 조치", "상태 증거", "판정", "종결"];

function procedureState(d) {
  const c = d.case;
  const closed = c.status === "CLOSED";
  const stateEvidence = d.evidence.some((e) => e.meaning?.state);
  const unverifiable = d.targets.some((t) => t.status === "UNVERIFIABLE");
  const flags = [true, Boolean(c.cutover_at), d.targets.length > 0 && !unverifiable,
    d.targets.length > 0 && d.targets.every((t) => ["REVOKED", "EXPIRED"].includes(t.status)), stateEvidence,
    Boolean(c.grade) && ["ASSESSED", "CLOSED"].includes(c.status), closed];
  const now = closed ? -1 : flags.indexOf(false);
  return PROCEDURE.map((title, i) => ({ title, done: flags[i], now: !closed && i === now,
    gap: closed ? !flags[i] : i === now && i === 2 && unverifiable }));
}

function terminationOverview(d) {
  const c = d.case, act = d.activity || {}, closed = c.status === "CLOSED";
  return html`${panel("종료 개요", html`${kv([["종료 사유", c.reason || "—"], ["제공자", c.provider || "—"],
    ["시작", when(c.opened_at)], ["차단", when(c.cutover_at, { seconds: true })],
    ["처리 기한", c.due_at ? html`${when(c.due_at)} ${chip(closed ? "outline" : c.overdue ? "block" : "outline", closed ? "종결" : c.overdue ? "기한 초과" : "기한 내")}` : "—"],
    ["마지막 시도", when(act.last_attempt, { seconds: true })], ["실행 미확인", act.unknown ?? "—"],
    ...(closed ? [] : [["미회수", d.targets.filter((t) => t.status === "OUTSTANDING").length], ["확인 불가", d.targets.filter((t) => t.status === "UNVERIFIABLE").length],
      ["엔드포인트 잔존", d.endpoint_residue || 0]]), ["차단 후 실행", act.executed || 0], ["차단 후 거부", act.blocked || 0],
    ["재판정 사유", c.criteria?.stale_note || "—"]].filter(([, value]) => value !== 0))}
    <h3>허용 자원</h3>${(c.allowed_resources || []).length ? html`<div class="pill-list">${c.allowed_resources.map((a) => html`<span class="chip outline mono">${resourceName(a)}${typeof a === "object" && a.action ? ` / ${ACTION[a.action] || "—"}` : ""}</span>`)}</div>` : empty("기록 없음")}`)}
    ${closed ? panel("종결 후 잔여 상태", kv([["종결", when(c.closed_at)], ["판정 결과", c.grade ? gradeChip(c.grade) : "—"],
      ["미회수", d.targets.filter((t) => t.status === "OUTSTANDING").length], ["확인 불가", d.targets.filter((t) => t.status === "UNVERIFIABLE").length],
      ["엔드포인트 잔존", d.endpoint_residue ?? "—"], ["위험 수용 근거", c.risk_acceptance_note || "—"], ["위험 수용자", c.risk_accepted_by || "—"]])) : ""}`;
}

function nowAction(d) {
  const c = d.case;
  if (c.status === "CLOSED") return null;
  const step = procedureState(d).find((x) => x.now);
  if (!step) return null;
  const i = PROCEDURE.indexOf(step.title);
  const unverifiable = d.targets.find((t) => t.status === "UNVERIFIABLE");
  const pending = d.targets.find((t) => !["REVOKED", "EXPIRED"].includes(t.status));
  const button = (label, attrs) => html`<button class="btn primary" type="button" ${raw(attrs)}>${label}</button>`;
  if (i === 2) return { title: step.title, button: unverifiable ? button("대상 범위 확인", `data-act="target" data-id="${unverifiable.id}"`) : button("회수 대상 추가", 'data-act="add-target"') };
  if (i === 3 && pending) return { title: step.title, button: pending.kind === "server-held-credential" && pending.verification === "gitea-token" && pending.status === "OUTSTANDING"
    ? button("조직 권한으로 폐기", `data-act="revoke-credential" data-id="${pending.id}"`) : button("회수 상태 기록", `data-act="target-status" data-id="${pending.id}"`) };
  if (i === 4) return { title: step.title, button: button("증거 수집·판정", 'data-act="assess" data-collect="true"') };
  if (i === 5) return { title: step.title, button: button(c.status === "ASSESSED" ? "재판정" : "현재 증거로 판정", 'data-act="assess" data-collect="false"') };
  if (i === 6) return { title: step.title, button: button("종결", 'data-act="close-case"') };
  return null;
}

function terminationFollowup(d) {
  const closed = d.case.status === "CLOSED";
  const rows = d.targets.map((target) => {
    const gaps = ["C1", "C2", "C3", "C4"].flatMap((key) => target.criteria?.[key]?.met === false ? target.criteria[key].gaps?.length ? target.criteria[key].gaps : [CRITERIA[key]] : []);
    const task = target.status === "UNVERIFIABLE" ? "대상 범위 확인" : target.status === "OUTSTANDING" ? "회수 상태 확인"
      : target.criteria?.C4?.met === false ? "상태 증거 확인" : gaps.length ? "미충족 기준 확인" : !target.criteria ? "판정 자료 확인" : "";
    return { target, gaps, task };
  }).filter((row) => row.task);
  return panel(closed ? "종결 후 확인 항목" : "확인 및 조치", html`${rows.length ? html`<table class="data"><thead><tr><th>대상</th><th>확인 사항</th><th>다음 조치</th></tr></thead><tbody>
    ${rows.map(({ target, gaps, task }) => html`<tr><td>${target.label}</td><td>${gaps.length ? gaps.map((gap) => html`<span class="sub">${gap}</span>`) : TARGET_STATUS[target.status]?.[1] || "—"}</td>
      <td><button class="btn sm" data-act="target" data-id="${target.id}">${task}</button></td></tr>`)}</tbody></table>` : empty("확인할 항목 없음")}
    ${!closed && !d.targets.length ? html`<div class="row-actions"><button class="btn" data-act="add-target">회수 대상 추가</button></div>` : ""}`, { flush: rows.length > 0 });
}

function terminationHistory(d) {
  const labels = { opened: "종료 시작", cutover: "경로 차단", "target-state": "회수 상태 확인", evidence: "증거 등록", assessed: "판정", "risk-accepted": "위험 수용", closed: "종결" };
  return html`<details class="termination-history"><summary>처리 이력</summary>${kv([["기록 범위", "현재 보존된 기록"]])}
    ${(d.timeline || []).length ? html`<table class="data"><thead><tr><th>시각</th><th>처리</th><th>처리자</th><th>대상 및 내용</th></tr></thead><tbody>
      ${d.timeline.map((event) => html`<tr><td>${when(event.at, { seconds: true })}</td><td>${labels[event.kind] || "—"}</td><td>${event.actor || "—"}</td>
        <td>${event.target_id ? html`<button class="btn sm" data-act="target" data-id="${event.target_id}">${event.detail || "상세 확인"}</button>` : event.detail || "—"}</td></tr>`)}</tbody></table>` : empty("기록 없음")}</details>`;
}

async function caseView(caseId, tab) {
  const d = await gw(`termination/cases/${caseId}`);
  currentCase = d;
  const c = d.case;
  const criteria = c.criteria || {};
  const closed = c.status === "CLOSED";
  const outstanding = d.targets.filter((t) => t.status === "OUTSTANDING").length;
  const stateEvidence = d.evidence.filter((e) => e.meaning?.state).length;
  const now = nowAction(d);
  const closeNow = Boolean(procedureState(d)[6]?.now);
  return {
    html: page({
      head: html`${head(c.engagement_label, {
        back: html`<a class="back" href="#/servers?t=termination">← 종료·폐기</a>`,
        status: html`${chip(closed ? "outline" : "approval", CASE_STATUS[c.status] || c.status)}${gradeChip(c.grade)}`,
        actions: html`${c.grade ? html`<button class="btn" data-act="report">판정서</button>` : ""}
          ${c.deployment === "provider" ? html`<button class="btn" data-act="disclosure">고지 요청서</button>` : ""}
          ${closed ? html`<button class="btn" data-act="reopen-case">종료 처리 재개</button>` : ""}
          ${!closed ? html`<button class="btn ${c.status !== "ASSESSED" ? "primary" : ""}" data-act="assess" data-collect="${c.status !== "ASSESSED"}">${c.status === "ASSESSED" ? "재판정" : "증거 수집·판정"}</button>
            ${rowMenu(html`<button type="button" data-act="collect">수집 항목 선택</button>
              ${c.status !== "ASSESSED" ? html`<button type="button" data-act="assess">현재 증거로 판정</button>` : ""}
              ${c.status === "ASSESSED" && !closeNow ? html`<button type="button" data-act="close-case">종결</button>` : ""}`)}` : ""}
          ${c.status === "ASSESSED" && closeNow ? html`<button class="btn danger solid" data-act="close-case">종결</button>` : ""}` })}
        <ol class="stepper" aria-label="종료 판정 절차">${procedureState(d).map((s, i) => html`
          <li class="step ${s.done ? "done" : ""} ${s.now ? "now" : ""} ${s.gap ? "gap" : ""}"><span class="n">${s.done ? "✓" : i + 1}</span><b>${s.title}</b></li>`)}</ol>
        ${now ? html`<div class="now-action"><span class="what">지금 할 일 · ${now.title}</span>${now.button}</div>` : ""}`,
      active: tab === "scope" ? "verdict" : tab || "verdict",
      tabs: [
        { key: "verdict", label: "종료 현황", body: html`<div class="stack">${terminationOverview(d)}${terminationFollowup(d)}<div class="grid c12">
          ${panel("등급", html`${c.grade ? html`<div class="grade-big ${c.grade}">${GRADE[c.grade]}</div>` : html`<div class="grade-big">—</div>`}
            ${criteria.assessed_at ? html`<p class="muted small">${when(criteria.assessed_at)}</p>` : ""}
            ${c.grade && c.grade !== "T1" && (criteria.determined_by || []).length ? kv([["결정 대상", criteria.determined_by.join(", ")]]) : ""}
            ${(criteria.notes || []).map((n) => html`<p class="note bad">${n}</p>`)}
            ${kv([["위험 수용", c.risk_acceptance_note ? `${c.risk_acceptance_note} (${c.risk_accepted_by})` : ""], ["종결 사유", c.close_note],
              ["재개 사유", criteria.reopened_note]])}`)}
          ${panel("기준별 충족 대상", html`<div class="crit">${["C1", "C2", "C3", "C4"].map((k) => { const cr = criteria[k]; return html`<div class="c">
              <h4>${CRITERIA[k]} ${cr ? chip(cr.met ? "allow" : "block", cr.met ? "충족" : "미충족") : chip("outline", "미판정")}</h4>
              ${cr?.gaps?.length ? html`<ul>${cr.gaps.slice(0, 3).map((g) => html`<li>${g}</li>`)}${cr.gaps.length > 3 ? html`<li>+${cr.gaps.length - 3}</li>` : ""}</ul>` : ""}</div>`; })}</div>`,
            { sub: `대상 ${d.targets.length}개` })}</div>${terminationHistory(d)}</div>` },
        { key: "targets", label: "회수 대상", n: d.targets.length, hot: outstanding > 0, body: panel("회수 대상", html`<table class="data">
          <thead><tr><th>대상</th><th>상태</th><th>판정 기준</th><th>판정</th><th></th></tr></thead><tbody>
          ${d.targets.map((t) => html`<tr class="clickable" tabindex="0" data-act="target" data-id="${t.id}">
            <td><b>${t.label}</b><span class="sub">${TARGET_KIND[t.kind] || t.kind} · ${HOLDER[t.holder] || t.holder} · ${DISCOVERED[t.discovered_by] || t.discovered_by}</span></td>
            <td>${chip(...(TARGET_STATUS[t.status] || ["", t.status]))}</td>
            <td>${t.criteria ? html`${["C1", "C2", "C3", "C4"].filter((k) => t.criteria[k]?.met).length}/4 충족${["C1", "C2", "C3", "C4"].some((k) => t.criteria[k]?.met === false) ? html`<span class="sub">미충족: ${["C1", "C2", "C3", "C4"].filter((k) => t.criteria[k]?.met === false).map((k) => CRITERIA[k]).join(", ")}</span>` : ""}` : html`<span class="small muted">—</span>`}</td>
            <td>${t.grade ? gradeChip(t.grade) : ""}</td>
            <td class="num nowrap">${!closed && t.kind === "server-held-credential" && t.verification === "gitea-token" && t.status === "OUTSTANDING"
              ? html`<button class="btn sm danger" data-act="revoke-credential" data-id="${t.id}">조직 권한으로 폐기</button>` : ""}
              ${!closed ? html`<button class="btn sm" data-act="target-status" data-id="${t.id}">상태 기록</button>` : ""}</td></tr>`)}
          </tbody></table>`, { flush: true, tools: closed ? "" : html`<button class="btn sm" data-act="add-target">대상 추가</button>` }) },
        { key: "evidence", label: "증거", n: d.evidence.length, body: panel("증거", html`<div class="evidence">${d.evidence.map(evidenceItem)}</div>
          ${d.evidence.length ? "" : empty("증거 없음")}`, { sub: `상태 증거 ${stateEvidence}`, tools: closed ? "" : html`<button class="btn sm" data-act="add-evidence">증거 등록</button>` }) },

      ],
    }),
  };
}
function evidenceResult(e) {
  const d = e.detail || {};
  switch (e.kind) {
    case "gateway-denial": return d.blocked ? chip("allow", `실행 전 차단 · ${d.policy_id}`) : chip("block", `차단 안 됨 · ${DECISION[d.decision]?.[1] || d.decision || "—"} ${d.policy_id || ""}`);
    case "credential-check": return d.present === false ? chip("allow", "자격 없음") : d.present ? chip("block", "자격 남음") : chip("alert", `확인 실패 · HTTP ${d.http_status}`);
    case "resource-rejection": return d.rejected ? chip("allow", `자원 서버 거부 · ${d.http_status}`) : chip("block", `자원 서버 수락 · ${d.http_status}`);
    case "endpoint-inventory": return d.absent ? chip("allow", "설정 사라짐") : chip("block", `설정 남음 · ${when(d.last_report)}`);
    case "introspection": return d.active === false ? chip("allow", "비활성") : d.active ? chip("block", "활성") : "";
    case "revocation-response": return chip("outline", `처리 응답 ${d.http_status ?? ""}`.trim());
    case "liveness-probe": return d.reachable ? chip("alert", `응답함 ${d.status_code ?? ""}`.trim()) : chip("outline", "응답 없음");
    case "session-termination": return d.session_issued === false ? chip("outline", "세션 없음")
      : d.session_still_works ? chip("block", "세션 유지됨") : chip("outline", "세션 종료 요청");
    default: return d.statement ? chip("outline", "진술") : "";
  }
}

function evidenceItem(e) {
  const m = e.meaning || {};
  const target = currentCase?.targets.find((t) => t.id === e.target_id);
  return html`<div class="e">
    <div class="head"><b>${m.label || e.kind}</b>${m.state ? chip("allow", "상태 증거") : chip("outline", "처리 증거")}
      ${evidenceResult(e)}<span class="small muted">${when(e.observed_at, { seconds: true })} · ${e.source}</span></div>
    <div class="small">${e.subject}${target && target.label !== e.subject ? html` <span class="muted">→ ${target.label}</span>` : ""}</div>
    ${Object.keys(e.detail || {}).length ? html`<details><summary class="small">상세</summary>${json(e.detail)}</details>` : ""}</div>`;
}

function showTarget(id) {
  const t = currentCase?.targets.find((row) => row.id === id);
  if (!t) return;
  const own = currentCase.evidence.filter((e) => e.target_id === id);
  rememberDetail(id, "target");
  openDrawer(t.label, html`<div class="row-actions">${chip(...(TARGET_STATUS[t.status] || ["", t.status]))}${gradeChip(t.grade)}</div>`, [
    { key: "info", label: "대상", body: kv([["종류", TARGET_KIND[t.kind] || t.kind], ["보유 주체", HOLDER[t.holder] || t.holder],
      ["발견 경로", DISCOVERED[t.discovered_by] || t.discovered_by], ["식별자", t.subject_ref ? html`<code>${t.subject_ref}</code>` : ""],
      ["확인 방법", VERIFICATION[t.verification] || t.verification], ["만료 시각", t.expires_at ? when(t.expires_at, { seconds: true }) : ""],
      ["회수 시각", t.revoked_at ? when(t.revoked_at, { seconds: true }) : ""],
      ["자원 서버", t.criteria?.provider_side ? PROVIDER_SIDE[t.criteria.provider_side.state] : ""], ["메모", t.note]]) },
    { key: "criteria", label: "기준", body: t.criteria ? html`<div class="crit">${["C1", "C2", "C3", "C4"].map((k) => html`<div class="c"><h4>${CRITERIA[k]}
      ${chip(t.criteria[k].met ? "allow" : "block", t.criteria[k].met ? "충족" : "미충족")}</h4>
      ${t.criteria[k].gaps.length ? html`<ul>${t.criteria[k].gaps.map((g) => html`<li>${g}</li>`)}</ul>` : ""}</div>`)}</div>` : empty("미판정") },
    { key: "evidence", label: "증거", n: own.length, body: html`
      ${currentCase.case.status !== "CLOSED" ? html`<div class="row-actions"><button class="btn sm" data-act="add-evidence" data-target="${t.id}">이 대상의 증거 등록</button></div>` : ""}
      <div class="evidence">${own.map(evidenceItem)}</div>${own.length ? "" : empty("증거 없음")}` },
  ]);
}

let policyLedger = [];
const ledgerName = (id) => { const name = policyLedger.find((row) => row.policy_id === id)?.name; return name ? t(name) : ""; };
const orgPolicyTitle = (id) => { const found = organizationPolicies.find((p) => p.id === id); return found ? policyText(found, "title") : ""; };
// Rules edited on the organization policy screen carry generated ids; name them, never show the id.
const webRuleLabel = (id) => { if (id === "ORG-WEB-DEFAULT") return "조직 규칙 미일치"; const m = /^ORG-WEB-\d+-(\d+)$/.exec(id || ""); return m ? `조직 규칙 ${m[1]}` : ""; };
const policyLabel = (id) => ledgerName(id) || orgPolicyTitle(id) || webRuleLabel(id) || id || "—";
let loadedAlerts = [];
function alertGroups(alerts) {
  const groups = new Map();
  for (const a of alerts) {
    const [target] = alertTarget(a);
    const e = a.evidence || {};
    const evidence = Object.fromEntries(Object.entries(e).filter(([key]) => key !== "record_id").sort(([a], [b]) => a.localeCompare(b)));
    const key = JSON.stringify([a.kind, a.origin, evidence, a.reason, target, alertDetail(a)]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(a);
  }
  return [...groups.values()].map((rows) => ({ rows, first: rows.reduce((v,a) => a.created_at < v ? a.created_at : v, rows[0].created_at),
    last: rows.reduce((v,a) => a.created_at > v ? a.created_at : v, rows[0].created_at) }));
}
const freshAlertGroups = (alerts) => alertGroups(alerts.filter((a) => !alertSeen(a))).length;
const alertSeen = (a) => Boolean(a.acked_at);
const ALERT_HOURS = [["24", "24시간"], ["168", "7일"], ["720", "30일"], ["", "전체"]];
const alertsTab = (alertData, q, recipients) => {
  if (!alertData) return empty("", { failed: true });
  const state = ["new", "read"].includes(q.get("alert_state")) ? q.get("alert_state") : "";
  const all = alertGroups(alertData.alerts).sort((x, y) => Date.parse(y.last) - Date.parse(x.last));
  const fresh = all.filter(({ rows }) => rows.some((a) => !alertSeen(a)));
  const groups = state === "new" ? fresh : state === "read" ? all.filter(({ rows }) => rows.every(alertSeen)) : all;
  const link = (label, next, extra = "") => {
    const to = new URLSearchParams(q);
    to.set("t", "alerts"); to.delete("alert_state"); to.delete("before");
    if (next) to.set("alert_state", next);
    return html`<a class="btn sm" href="#/activity?${to}" ${next === state ? raw('aria-current="true"') : ""}>${label}${extra}</a>`;
  };
  const hoursLink = ([hours, label]) => {
    const to = new URLSearchParams(q);
    to.set("t", "alerts"); to.delete("before"); to.delete("hours");
    if (hours) to.set("hours", hours);
    return html`<a class="seg-btn" href="#/activity?${to}" aria-pressed="${String((q.get("hours") || "") === hours)}">${label}</a>`;
  };
  const more = new URLSearchParams(q);
  more.set("t", "alerts");
  if (alertData.next_before) more.set("before", alertData.next_before);
  return html`${settingLine("경보 수신처", recipients ? [recipients.primary?.name, recipients.secondary?.name].filter(Boolean).join(" · ") || "설정 안 됨" : "조회 실패", "alerts")}<div class="feed-toolbar row-actions inbox-filters">${link("전체", "", html` <b class="n">${all.length}</b>`)}${link("신규", "new", html` <b class="n">${fresh.length}</b>`)}${link("읽음", "read", html` <b class="n">${all.length - fresh.length}</b>`)}
    <span class="seg" role="group" aria-label="기간">${ALERT_HOURS.map(hoursLink)}</span>
    <button class="btn sm" type="button" data-act="alerts-ack-all" ${fresh.length ? "" : raw("disabled")}>모두 읽음 ${fresh.length}그룹</button></div>
    ${groups.length ? html`<table class="data rows-32"><thead><tr><th>시각</th><th>종류</th><th>대상</th><th>서버 · 도구</th><th>사유</th><th class="num">발생</th><th>상태</th><th>전달</th><th></th></tr></thead><tbody>
    ${groups.map(({ rows, last }) => {
      const a = rows[0], [target] = alertTarget(a), e = a.evidence || {};
      const [host, ...rest] = target.split(" · ");
      const resource = [a.server_name || e.label || e.server_id, e.tool_name || e.tool || (a.origin === "endpoint-tool" ? e.place : "")].filter(Boolean).join(" · ");
      return html`<tr class="clickable" tabindex="0" data-act="alert-detail" data-id="${a.id}"><td class="nowrap">${when(last, { seconds: true })}</td>
        <td>${chip("alert", ALERT_KIND[a.kind] || "경보")}</td><td class="cut"><b>${host}</b>${rest.length ? html`<span class="sub">${rest.join(" · ")}</span>` : ""}</td><td class="cut">${resource || "—"}</td>
        <td class="cut">${alertReason(a) || "—"}${basisMini(SIGNAL_BASIS[a.kind])}</td><td class="num">${rows.length}건</td>
        <td>${rows.every(alertSeen) ? chip("outline", "읽음") : chip("alert", "신규")}</td><td>${deliveryState(a, alertData.delivery)}</td>
        <td class="num">${rows.some((r) => !r.acked_at) ? html`<button class="btn sm" type="button" data-act="alert-ack" data-ids="${rows.filter((r) => !r.acked_at).map((r) => r.id).join(",")}">확인</button> ` : ""}<button class="btn sm" type="button" data-act="alert-detail" data-id="${a.id}">경보 상세</button></td></tr>`;
    })}</tbody></table>` : empty("경보 없음", { filtered: Boolean(state) })}
    ${alertData.has_more ? html`<a class="btn" href="#/activity?${more}">더 보기</a>` : ""}`;
};
let policyEvidence = {};
let organizationPolicies = [];

const policyExecutor = (p) => ({ opa: "정책 엔진", gateway: "게이트웨이", endpoint: "엔드포인트", vendor: "벤더" }[p.enforced_by] || "—");
const policyEnvironment = (env) => ({ prod: "운영 환경", stage: "사전 검증 환경", dev: "개발 환경" }[env] || "—");
const policyLinks = (p) => [...new Set([...(Array.isArray(p.pol_ids) ? p.pol_ids : []), ...organizationPolicies.filter((o) => (o.runtime_rule_ids || []).includes(p.policy_id)).map((o) => o.id)].filter((id) => /^POL-[A-Z]-\d{2}$/.test(id)))].sort();
const policyRecorded = (p) => Number.isSafeInteger(p.recent?.count) && p.recent.count > 0;
const policyRecordLabel = (p) => policyRecorded(p) ? "기록 있음" : p.recent?.count === 0 ? "기록 없음" : "미확인";
const policySourceLabel = (ledger) => ledger.source_state === "loaded" ? "조회 확인" : ledger.source_state === "unavailable" ? "조회 실패" : "미확인";
const policyDeployLabel = (ledger, key) => typeof ledger.deployment?.[key] !== "boolean" ? "미확인"
  : ledger.deployment[key] ? "일치" : "불일치";

function auditTools() {
  return html`<div class="row-actions"><button class="btn primary" data-act="audit-export">증빙 내보내기</button><button class="btn" id="audit-export-next" data-act="audit-export-next" hidden>다음 증빙 내보내기</button></div>`;
}

const incidentsPanel = (incidentData) => panel("사고 보고 기한", incidentData === null ? html`<div class="note bad">조회 실패</div>` : html`${incidentData.incidents.length ? html`<table class="data"><thead><tr><th>사고</th><th>관할·단계</th><th>기한</th><th>남은 시간</th><th>상태</th></tr></thead><tbody>${incidentData.incidents.flatMap((incident) => incident.deadlines.map((deadline) => html`<tr class="clickable" tabindex="0" data-act="incident-evidence" data-id="${incident.id}">
        <td>${incident.title}<span class="sub">${when(incident.detected_at)}</span></td><td>${deadline.jurisdiction_name}<span class="sub">${deadline.stage_name}</span></td><td>${deadline.due_at ? when(deadline.due_at) : "—"}</td><td>${deadline.remaining_seconds == null ? "—" : `${deadline.remaining_seconds < 0 ? "초과 " : ""}${Math.floor(Math.abs(deadline.remaining_seconds) / 86400)}일 ${Math.floor(Math.abs(deadline.remaining_seconds) % 86400 / 3600)}시간`}</td><td>${deadline.status}</td></tr>`))}</tbody></table>` : empty("사고 기록 없음")}`, {flush:true, sub: incidentData ? `타이머 ${incidentData.timer_status}` : ""});

let lastVerify = null;
const siemChip = (siem) => {
  if (!siem) return chip("alert", "관제 전달 조회 실패");
  if (!siem.configured) return chip("outline", "관제 전달 설정 안 됨");
  if (siem.pending > 0) return chip("alert", `관제 전달 미전달 ${siem.pending}건`);
  return chip("allow", siem.last_delivered ? `관제 전달 정상 · ${ago(siem.last_delivered)}` : "관제 전달 정상");
};
const DELIVERY_TIER = { primary: "1차 담당자", secondary: "상위 연락처" };
const deliveryChip = (delivery, href = "#/activity?t=alerts") => delivery?.problem ? html`<a href="${href}">${chip("alert", delivery.problem)}</a>` : "";
function deliveryState(a, health) {
  const by = Object.fromEntries((a.deliveries || []).map((d) => [d.tier, d]));
  if (a.acked_at) return chip("allow", "확인됨");
  if (a.resolved_at) return chip("allow", "해소됨");
  if (by.secondary) return by.secondary.delivered_at ? chip("alert", "상위 전달됨") : by.secondary.failed_at ? chip("block", "상위 전달 실패") : chip("alert", "상위 전달 중");
  if (by.primary?.delivered_at) return chip("outline", "1차 전달됨");
  if (by.primary?.failed_at) return chip("block", "전달 실패");
  if (by.primary?.attempts > 0) return chip("alert", "재시도 중");
  return health && health.configured === false ? chip("outline", "수신처 없음") : chip("outline", "전달 대기");
}
const deliveryList = (a) => (a.deliveries || []).length ? html`${a.deliveries.map((d) => html`<span class="sub">${DELIVERY_TIER[d.tier]}${d.recipient ? ` · ${d.recipient}` : ""} — ${d.delivered_at ? `전달됨 ${when(d.delivered_at, { seconds: true })}` : d.failed_at ? `전달 실패 ${when(d.failed_at, { seconds: true })}` : `재시도 ${d.attempts}회`}${d.tier === "secondary" ? ` (${d.reason === "delivery-failed" ? "1차 전달 실패" : "1차 미확인"})` : ""}</span>`)}` : "—";
function recipientsPanel(recipients) {
  if (!recipients) return panel("경보 수신처", empty("", { failed: true }));
  const row = (tier) => {
    const r = recipients[tier];
    return r ? html`${r.name} ${chip("outline", r.kind === "slack" ? "Slack" : "웹훅")}<span class="sub">${r.url}${r.last_test_at ? ` · 시험 ${r.last_test_ok ? "성공" : "실패"} ${ago(r.last_test_at)}` : ""}</span>` : "설정 안 됨";
  };
  return panel("경보 수신처", kv([["1차 담당자", row("primary")], ["상위 연락처", row("secondary")]]),
    { end: html`<button class="btn" type="button" data-act="alert-recipients" data-primary="${recipients.primary?.name || ""}" data-secondary="${recipients.secondary?.name || ""}">수신처 설정</button>
      ${["primary", "secondary"].filter((t) => recipients[t]).map((t) => html`<button class="btn" type="button" data-act="alert-test" data-tier="${t}">${DELIVERY_TIER[t]} 시험 송신</button>`)}` });
}
function auditTab(retention, incidentData) {
  const f = feed.filters;
  const input = (key, label, type, value) => html`<label>${label}<input data-filter="${key}" ${["since", "until"].includes(key) ? raw('data-ko="1" placeholder="2026.11.13 18:28"') : ""} type="${type}" value="${value}" aria-label="${label}" /></label>`;
  return html`<div class="stack">
    ${panel("무결성", lastVerify ? kv([["결과", chip(lastVerify.intact ? "allow" : "block", lastVerify.intact ? "정상" : "손상")],
      ["검증 시각", when(lastVerify.at, { seconds: true })], ["검증 건수", lastVerify.checked ?? "—"]]) : empty("아직 검증하지 않음"),
      { end: html`<button class="btn" type="button" data-act="audit-verify">지금 검증</button>` })}
    ${settingLine("보존 기간", retention ? `${retention.days}일` : "조회 실패", "retention")}
    ${panel("SIEM 전달", html`<p class="muted small">도구 인자와 결과 본문은 보내지 않습니다.</p>
      ${basisLine(["POL-E-25", "POL-E-26", "POL-E-27", "POL-E-28", "POL-O-16"])}`,
      { end: html`<button class="btn" type="button" data-act="siem-sample">OCSF 이벤트 보기</button>` })}
    ${panel("내보내기", html`<div class="filters">${input("since", "시작", "text", koInput(f.since))}${input("until", "종료", "text", koInput(f.until))}
      ${input("policy", "정책", "search", f.policy)}${auditTools()}</div>`)}
    ${incidentData === null || incidentData.incidents.length ? incidentsPanel(incidentData) : ""}</div>`;
}

const EVENT_KIND = { "tools/call": "도구 호출", "mcp-connection": "연결 거부" };
const TOOL_PATH = { gateway: ["brand", "게이트웨이"], connector: ["restrict", "커넥터"], local: ["alert", "로컬 MCP"] };
const byteText = (n) => { const v = Number(n) || 0; return v < 1024 ? `${v} B` : v < 1048576 ? `${(v / 1024).toFixed(1)} KB` : `${(v / 1048576).toFixed(1)} MB`; };
function endpointCallsPanel(toolData) {
  return panel("엔드포인트 관찰", !toolData ? empty("", { failed: true }) : toolData.rows.length ? html`<table class="data"><thead><tr><th>시각</th><th>엔드포인트</th><th>하네스</th><th>경로</th><th>MCP 서버 · 도구</th><th>게이트웨이 판정</th><th>도구 실행</th><th>업무 결과</th><th class="num">입력</th><th class="num">출력 크기</th></tr></thead><tbody>${toolData.rows.map((e) => html`<tr ${e.decision_id ? raw(`class="clickable" tabindex="0" data-act="decision" data-id="${Number(e.decision_id)}"`) : ""}>
        <td class="small nowrap">${when(e.called_at, { seconds: true })}</td><td>${e.hostname || e.endpoint_id}<span class="sub">${[e.owner_name, e.account].filter((v, i, all) => v && v !== e.hostname && all.indexOf(v) === i).join(" · ")}</span></td>
        <td>${chip("plain", harnessName(e.harness))}</td><td>${chip(...(TOOL_PATH[e.path] || ["outline", e.path]))}</td>
        <td><b>${e.server_name || e.server}</b><span class="sub mono">${e.tool}</span></td>
        <td>${e.decision ? html`${decisionChip(e.decision, { inColumn: true })}<span class="sub">${policyLabel(e.policy_id)}</span>${basisMini(ruleBasis(e.policy_id))}${e.link_strength === "supporting" ? html`<span class="sub">보조 연결</span>` : ""}` : e.outcome_axes?.decision || "—"}</td>
        <td>${e.outcome_axes?.execution || "—"}</td><td>${e.outcome_axes?.task ? outcomeSummary({ task: e.outcome_axes.task }) : e.failed === true ? chip("block", "도구 오류") : "—"}</td>
        <td class="num">${e.input_bytes == null ? "—" : byteText(e.input_bytes)}</td><td class="num">${e.output_bytes == null ? "—" : byteText(e.output_bytes)}</td></tr>`)}</tbody></table>` : empty("엔드포인트 관찰 기록 없음"), { flush: true, sub: toolData ? `관찰 ${toolData.total}건` : "" });
}

let policyWindow = { key: "24h", hours: 24, since: new Date(), until: new Date(), activity: null, enforcement: "enforce", exceptions: null };
const EXCEPTION_ROLE = { data_owner: "자료 소유 부서", security_admin: "보안 관리자" };
const EXCEPTION_MINUTES = { 10: "10분", 60: "1시간", 240: "4시간", 1440: "1일", 10080: "7일", 43200: "30일" };
function exceptionLeft(row) {
  const minutes = Math.max(1, Math.ceil((new Date(row.ends_at) - Date.now()) / 60000));
  return minutes >= 1440 ? html`${Math.floor(minutes / 1440)}일 남음` : minutes >= 60 ? html`${Math.floor(minutes / 60)}시간 남음` : html`${minutes}분 남음`;
}
function exceptionRows(rows, active) {
  return rows.map((row) => html`<tr><td><b>${row.display_name || row.user_id}</b></td>
    <td>${row.server_name || row.server_id}<span class="sub mono">${row.tool}</span></td>
    <td class="num">${row.base_limit.toLocaleString()} → ${row.terms.window_document_limit.toLocaleString()}</td>
    <td>${active ? exceptionLeft(row) : row.revoked_at ? html`회수됨<span class="sub">${when(row.revoked_at)}</span>` : html`기간 종료<span class="sub">${when(row.ends_at)}</span>`}</td>
    <td>${row.approver_name || row.approved_by}<span class="sub">${EXCEPTION_ROLE[row.approver_role] || row.approver_role}${row.solo_forced ? " · root 강제 집행" : ""}</span></td>
    <td class="cut">${row.reason}${row.revoked_reason ? html`<span class="sub">${row.revoked_reason}</span>` : ""}</td>
    <td class="num">${row.calls}</td>
    <td class="num">${active ? html`<button class="btn sm danger" type="button" data-act="exception-revoke" data-id="${row.id}">회수</button>` : ""}</td></tr>`);
}
function exceptionsPanel(active, ended) {
  if (!active || !ended) return panel("시한부 예외", empty("", { failed: true }));
  const head = html`<thead><tr><th>직원</th><th>서버 · 도구</th><th>문서 수 한도</th><th>남은 시간</th><th>승인자</th><th>사유</th><th>실행된 호출</th><th></th></tr></thead>`;
  const table = (rows, isActive) => html`<table class="data">${head}<tbody>${exceptionRows(rows, isActive)}</tbody></table>`;
  return html`${panel("적용 중인 예외", active.exceptions.length ? table(active.exceptions, true) : empty("적용 중인 예외 없음"), { flush: true, end: html`<button class="btn sm primary" type="button" data-act="exception-add">예외 추가</button>` })}
    ${panel("끝난 예외", ended.exceptions.length ? table(ended.exceptions, false) : empty("끝난 예외 없음"), { flush: true })}`;
}
async function exceptionDialog(preset = {}) {
  const [{ accounts }, catalog, info] = await Promise.all([api("/api/accounts"), api("/api/registry"), gw("policy/exceptions?state=active")]);
  const people = accounts.filter((a) => a.user_id && (a.status === "active" || a.user_id === preset.user));
  const tools = new Map();
  for (const tool of catalog.tools || []) if (tool.enabled !== false) tools.set(tool.server_id, [...(tools.get(tool.server_id) || []), tool.name]);
  if (preset.server && preset.tool && !(tools.get(preset.server) || []).includes(preset.tool)) tools.set(preset.server, [...(tools.get(preset.server) || []), preset.tool]);
  const servers = (catalog.servers || []).filter((s) => tools.has(s.id));
  if (!people.length || !servers.length) { toast("예외를 줄 사용자나 서버가 없습니다.", true); return false; }
  const server = servers.some((s) => s.id === preset.server) ? preset.server : servers[0].id;
  const pending = ask({ title: `예외 추가 · ${orgPolicyTitle("POL-E-17") || "POL-E-17"}`, confirm: "부여", fields: html`
    <p class="small muted">문서 수 한도만 기간 동안 바꿉니다. 다른 검사는 그대로 적용되고, 기간이 끝나거나 회수하면 기존 한도로 돌아갑니다.</p>
    ${field.select("user", "사용자", Object.fromEntries(people.map((a) => [a.user_id, a.display_name || a.user_id])), preset.user || "")}
    ${field.select("server", "서버", Object.fromEntries(servers.map((s) => [s.id, s.display_name || s.id])), server)}
    ${field.select("tool", "도구", Object.fromEntries((tools.get(server) || []).map((name) => [name, name])), preset.tool || "")}
    ${field.text("limit", "문서 수 한도", 'type="number" required min="1" max="1000000" step="1"')}
    ${field.select("minutes", "기간", Object.fromEntries(info.allowed_minutes.map((m) => [m, EXCEPTION_MINUTES[m]])), "60")}
    ${field.select("approver_role", "승인 주체", EXCEPTION_ROLE, "data_owner")}
    ${field.area("reason", "사유", 'required minlength="10" maxlength="1000"')}` });
  const form = $("#dialog-form");
  form.querySelector('[name="server"]').addEventListener("change", (event) => {
    form.querySelector('[name="tool"]').innerHTML = (tools.get(event.target.value) || []).map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("");
  });
  const fd = await pending;
  if (!fd) return false;
  await gw("policy/exceptions", { method: "POST", body: { policy_id: "POL-E-17", user_id: String(fd.get("user")), server_id: String(fd.get("server")),
    tool: String(fd.get("tool")), terms: { window_document_limit: Number(fd.get("limit")) }, minutes: Number(fd.get("minutes")),
    reason: String(fd.get("reason")), approver_role: String(fd.get("approver_role")) } });
  toast("시한부 예외를 부여했습니다.");
  return true;
}
const POLICY_MODE = { auto: "게이트웨이 규칙", feature: "제품 기능", manual: "수동 점검", structural: "구조적 차단" };
const POLICY_MODE_TONE = { auto: "brand", feature: "outline", manual: "alert", structural: "plain" };
const POLICY_RISK = { Critical: ["block", "치명"], High: ["alert", "높음"], Medium: ["outline", "보통"], Low: ["plain", "낮음"] };
const POLICY_STAGES = ["도입", "등록", "실행", "관리", "폐기"];
const POLICY_STAGE_ORDER = { I: 0, R: 1, E: 2, O: 3, D: 4 };
const POLICY_STATE = { on: "켜짐", locked: "항상 켜짐", report: "보고 전용", off: "꺼짐" };
const POLICY_VIEWS = { stage: "단계별", behavior: "행위별" };
const POLICY_ACTIONS = { r: "읽기", w: "쓰기", x: "실행" };
const POLICY_EXCEPTION = { yes: "예외 가능", no: "예외 불가" };
const POLICY_APPROVER = { none: "예외 심사 대상 아님", security_admin: "보안 관리자", data_owner: "자료 소유 부서" };
const POLICY_FILTER_TEXT = { stage: ["단계", "모든 단계"], mode: ["집행 방식", "모든 집행 방식"], state: ["현재 상태", "모든 상태"],
  behavior: ["행위 범주", "모든 행위 범주"], action: ["도구 행위", "모든 도구 행위"], exception: ["예외", "예외 전체"] };
const POLICY_TARGET = { "Tool / Resource": "도구·자원", "MCP Server": "MCP 서버", "MCP Host 및 MCP Client": "MCP 호스트·클라이언트", Agent: "에이전트" };
const POLICY_CATEGORY = { pac: "정책 코드 대응", implemented: "구현 반영", solution: "솔루션 대응", excluded: "범위 제외" };
const BASIS_SHORT = { "MCP Specification": "MCP 명세", "MCP Security Best Practices": "MCP 모범사례", "OWASP MCP Security Cheat Sheet": "OWASP 치트시트",
  "ISO/IEC 42001:2023": "ISO 42001", "NIST AI RMF 1.0": "NIST AI RMF", "개인정보 보호법": "개인정보보호법", "인공지능기본법": "인공지능기본법", "ISMS-P": "ISMS-P" };
const policyGroupCount = (shown, total, filtering) => filtering && shown !== total ? `${shown} / ${total}` : "";
const policyApplies = (p) => (p.applies_to || []).map((a) => POLICY_ACTIONS[a]).join(" · ") || "해당 없음";
const policyStage = (p) => POLICY_STAGES[POLICY_STAGE_ORDER[p.id.split("-")[1]]] || p.stage;
const policyRulesOf = (p) => (p.runtime_rule_ids || []).map((id) => policyLedger.find((rule) => rule.policy_id === id)).filter(Boolean);
const ruleInForce = (rule) => ["운영", "제한"].includes(rule.status);
const ruleOff = (rule) => rule.status === "중지";
const policyText = (p, key) => (lang() === "en" && p[`${key}_en`]) || p[key];
const basisLabel = (b) => (b.source === "OWASP MCP Top 10" ? `OWASP ${b.item.split(" ")[0]}` : BASIS_SHORT[b.source] || b.source);
const basisName = (b, key) => (lang() === "en" && b[`${key}_en`]) || b[key];
const riskChip = (risk) => (POLICY_RISK[risk?.level] ? chip(...POLICY_RISK[risk.level]) : NONE);
const decisionTotal = (activity, decision) => (activity ? activity.rows.filter((row) => row.decision === decision).reduce((n, row) => n + Number(row.n), 0) : null);
function basisTags(p) {
  const labels = [...new Set((p.basis || []).map(basisLabel))];
  return labels.length ? html`${labels.slice(0, 2).map((label) => chip("outline", label))}${labels.length > 2 ? html`<span class="muted">+${labels.length - 2}</span>` : ""}` : NONE;
}

function policyState(p, enforcement) {
  if (p.mode !== "auto") return "";
  const rules = policyRulesOf(p);
  if (!rules.length) return "";
  if (!rules.some(ruleInForce)) return "off";
  const active = rules.filter(ruleInForce);
  if (active.every((rule) => rule.monitor_behavior === "protected")) return "locked";
  return enforcement === "monitor" && active.some((rule) => rule.monitor_behavior === "eligible") ? "report" : "on";
}

function policyCounts(p, byRule) {
  const sum = Object.fromEntries([...DECISIONS, "total"].map((d) => [d, 0]));
  for (const rule of [...new Set([...(p.runtime_rule_ids || []), p.id])]) for (const [key, n] of Object.entries(byRule.get(rule) || {})) sum[key] += n;
  return sum;
}
function policyActivityByRule(activity) {
  const byRule = new Map();
  for (const row of activity?.rows || []) {
    const entry = byRule.get(row.policy_id) || {};
    entry[row.decision] = (entry[row.decision] || 0) + Number(row.n);
    entry.total = (entry.total || 0) + Number(row.n);
    byRule.set(row.policy_id, entry);
  }
  return byRule;
}
const policyFilters = (query) => ({ stage: POLICY_STAGES.includes(query.get("stage")) ? query.get("stage") : "", mode: POLICY_MODE[query.get("mode")] ? query.get("mode") : "",
  state: POLICY_STATE[query.get("state")] ? query.get("state") : "", has: query.get("has") === "1", text: (query.get("q") || "").trim().toLowerCase(),
  view: query.get("view") === "behavior" ? "behavior" : "stage", behavior: query.get("behavior") || "", action: POLICY_ACTIONS[query.get("action")] ? query.get("action") : "",
  exception: POLICY_EXCEPTION[query.get("exception")] ? query.get("exception") : "" });
const policyMatches = (row, f) => (!f.stage || row.stage === f.stage) && (!f.mode || row.mode === f.mode) && (!f.state || row.state === f.state)
  && (!f.has || Number(row.total) > 0) && (!f.text || row.text.includes(f.text)) && (!f.behavior || row.behavior === f.behavior)
  && (!f.action || (row.applies || "").split(" ").includes(f.action)) && (!f.exception || row.exception === f.exception);
function applyPolicyFilters(expand = false) {
  const control = (name) => $(`[data-policy-filter="${name}"]`);
  const f = { stage: control("stage")?.value || "", mode: control("mode")?.value || "", state: control("state")?.value || "", has: Boolean(control("has")?.checked),
    text: (control("text")?.value || "").trim().toLowerCase(), behavior: control("behavior")?.value || "", action: control("action")?.value || "", exception: control("exception")?.value || "" };
  if (expand && (f.stage || f.mode || f.state || f.has || f.text || f.behavior || f.action || f.exception)) {
    for (const body of document.querySelectorAll("#organization-policy-list tbody[data-group]")) {
      body.dataset.collapsed = "false";
      body.querySelector(".group-toggle")?.setAttribute("aria-expanded", "true");
    }
  }
  const shown = new Map();
  for (const row of document.querySelectorAll("#organization-policy-list tr[data-policy]")) {
    const match = policyMatches(row.dataset, f);
    row.hidden = !match || row.closest("tbody")?.dataset.collapsed === "true";
    if (match) shown.set(row.dataset.group, (shown.get(row.dataset.group) || 0) + 1);
  }
  const filtering = Boolean(f.stage || f.mode || f.state || f.has || f.text || f.behavior || f.action || f.exception);
  for (const body of document.querySelectorAll("#organization-policy-list tbody[data-group]")) {
    body.hidden = !shown.has(body.dataset.group);
    const count = body.querySelector("[data-count]");
    if (count) count.textContent = policyGroupCount(shown.get(body.dataset.group) || 0, Number(count.dataset.total), filtering);
  }
  const none = $("[data-list-empty=\"organization-policy-list\"]");
  if (none) none.hidden = shown.size > 0;
}

function tunableOverrides(item) {
  const { count, items } = item.overrides || { count: 0, items: [] };
  if (!count) return NONE;
  const unit = items.some((row) => row.tool) ? "도구" : "서버";
  return html`<b>${count}개 ${unit}</b>${items.slice(0, 3).map((row) => html`<span class="sub"><a href="#/servers/${encodeURIComponent(row.server_id)}">${row.server_name || row.server_id}${row.tool ? ` · ${row.tool}` : ""}</a> ${row.value}</span>`)}${count > 3 ? html`<span class="sub muted">외 ${count - 3}</span>` : ""}`;
}

function policyBand(enforcement, off, activity, since, until) {
  const logs = (decision) => `#/activity?${new URLSearchParams({ event_kind: "tools/call", since: since.toISOString(), until: until.toISOString(), decision })}`;
  const count = (value) => (value === null ? "조회 실패" : value > 0 ? value : "없음");
  const link = (label, value, href) => (value > 0 ? html`<a class="band-item" href="${href}">${label} <b>${value}</b></a>` : html`<span class="band-item">${label} <b>${count(value)}</b></span>`);
  const blocked = decisionTotal(activity, "Block"), alerted = decisionTotal(activity, "Alert");
  return html`<div class="policy-band"><span class="band-item">집행 모드 ${chip(enforcement === "enforce" ? "allow" : "alert", enforcement === "enforce" ? "집행" : "관찰")} <a href="#/settings?s=mode">설정에서 변경</a></span>
    ${off > 0 ? html`<a class="band-item alert" href="#/policy?t=ledger&state=off">꺼진 집행 규칙 <b>${off}</b></a>` : html`<span class="band-item">꺼진 집행 규칙 <b>없음</b></span>`}
    <span class="band-item muted">최근 24시간</span>${link("차단", blocked, logs("Block"))}${link("경보", alerted, logs("Alert"))}</div>`;
}

const POLICY_SOURCES = new Map([["default", "배포판 기본"], ["overlay", "부분 수정"], ["replace", "조직 정책만"]]);
function policyStartTab(ledger, tab, query) {
  if (["organization", "ledger", "exceptions", "tunables", "coverage", "editor"].includes(tab)) return tab;
  if (["stage", "mode", "behavior", "view", "q"].some((key) => query.has(key))) return "organization";
  return ledger.configured_mode === "default" ? "organization" : "ledger";
}
function policySourcePanel(ledger) {
  const mode = POLICY_SOURCES.get(ledger.configured_mode);
  const set = ledger.policy_set || {};
  const commands = (type) => html`<pre>python3 skills/mint-policy/scripts/scaffold.py --mode ${type} --output ../org-${type}</pre>
    <p>수정한 정책 검증</p><pre>./deploy/policy.sh check --mode ${type} --source ../org-${type}</pre>
    <p>운영에 적용</p><pre>./deploy/policy.sh apply --mode ${type} --source ../org-${type}</pre>`;
  return panel("실행 정책", html`
    <div class="policy-band policy-source">
      <span class="band-item">배포 설정 <b>${mode || "확인 불가"}</b>${mode ? html`<span class="mono">${ledger.configured_mode}</span>` : ""}</span>
      <a class="band-item" href="#/policy?t=ledger">엔진 관리대장
        ${ledger.source_state === "loaded" ? html`<b>${set.name || set.id || "—"}</b> ${set.version || ""} · ${ledger.policies.length}` : "조회 실패"}</a>
      ${engineChip(ledger.deployment)}
      <a class="band-item" href="#/policy?t=editor"><b>정책 편집기</b><span id="web-policy-active"></span></a>
    </div>
    <details><summary>서버에서 Rego 직접 관리</summary>
      <p>서버의 저장소 루트에서 초안을 만들고 조직에 맞게 수정하세요. 검증 후 적용하면 운영 정책이 바뀝니다.</p>
      <details><summary>부분 수정 · overlay</summary><p>기본 규칙을 유지하고 필요한 값만 바꿉니다. 같은 이름의 Rego 파일은 교체됩니다.</p>${commands("overlay")}</details>
      <details><summary>전체 교체 · replace</summary><p>기본 Rego 없이 시작합니다. 초안은 모든 호출을 차단하므로 허용 조건과 시험을 먼저 작성하세요.</p>${commands("replace")}</details>
      <details><summary>배포판 복원 · default</summary><pre>./deploy/policy.sh apply --mode default</pre></details>
      <p>교체 범위는 정책 엔진입니다. 사용자 인증, 도입 승인, PC 관리는 유지됩니다.</p>
      <a href="https://github.com/Team-AGI/mint/blob/main/policy/ORGANIZATION.md" target="_blank" rel="noreferrer">정책 작성 안내</a>
      · <a href="https://github.com/Team-AGI/mint/tree/main/skills/mint-policy" target="_blank" rel="noreferrer">정책 작성 스킬</a>
    </details>`);
}

ROUTES.policy = async (_, tab, query = new URLSearchParams()) => {
  const hours = 24, until = new Date(), since = new Date(until.getTime() - hours * 3600000);
  const soft = (promise) => promise.catch(() => null);
  const [{ enforcement }, ledger, activity, exceptionsActive, exceptionsEnded, editor] = await Promise.all([gw("enforcement"), gw("policy/ledger"), soft(gw(`policy/activity?hours=${hours}`)),
    soft(gw("policy/exceptions?state=active")), soft(gw("policy/exceptions?state=ended")), soft(gw("policy/editor")), loadFeatureLedger()]);
  policyLedger = ledger.policies;
  policyEvidence = ledger;
  organizationPolicies = ledger.organization?.policies || [];
  policyWindow = { key: "24h", hours, since, until, activity, enforcement, exceptions: exceptionsActive };
  const behaviors = ledger.organization?.behaviors || [];
  const behaviorName = Object.fromEntries(behaviors.map((b) => [b.id, b.name]));
  const f = policyFilters(query);
  if (!behaviors.length) f.view = "stage";
  if (!behaviorName[f.behavior]) f.behavior = "";
  const byBehavior = f.view === "behavior";
  const tunables = ledger.tunables || [];
  lastPolicyTunables = tunables;
  const byRule = policyActivityByRule(activity);
  const rows = organizationPolicies.map((p) => ({ p, counts: policyCounts(p, byRule), state: policyState(p, enforcement) }));
  const total = organizationPolicies.length;
  const sorted = [...rows].sort((a, b) => a.p.id.localeCompare(b.p.id));
  const groupOf = (p) => (byBehavior ? p.behavior : p.group);
  const groups = new Map();
  for (const row of [...sorted].sort((a, b) => a.p.group.localeCompare(b.p.group))) {
    if (!groups.has(groupOf(row.p))) groups.set(groupOf(row.p), []);
    groups.get(groupOf(row.p)).push(row);
  }
  const behaviorOrder = (id) => behaviors.findIndex((b) => b.id === id);
  const ordered = [...groups.entries()].sort(byBehavior ? ([a], [b]) => behaviorOrder(a) - behaviorOrder(b)
    : ([a], [b]) => POLICY_STAGE_ORDER[a[0]] - POLICY_STAGE_ORDER[b[0]] || a.localeCompare(b));
  const filtering = Boolean(f.stage || f.mode || f.state || f.has || f.text || f.behavior || f.action || f.exception);
  const rowData = (row) => ({ stage: policyStage(row.p), mode: row.p.mode, state: row.state, total: row.counts.total, text: `${row.p.id} ${row.p.title} ${row.p.title_en || ""}`.toLowerCase(),
    behavior: row.p.behavior || "", applies: (row.p.applies_to || []).join(" "), exception: !row.p.exception ? "" : row.p.exception === "none" ? "no" : "yes" });
  const filterOption = (name, items, current) => html`<select data-policy-filter="${name}" aria-label="${POLICY_FILTER_TEXT[name][0]}"><option value="">${POLICY_FILTER_TEXT[name][1]}</option>
    ${Object.entries(items).map(([value, text]) => html`<option value="${value}" ${value === current ? raw("selected") : ""}>${text}</option>`)}</select>`;
  const table = ordered.map(([group, items]) => {
    const quiet = !filtering && !items.some((row) => row.p.mode === "manual" || row.state === "off" || row.counts.total > 0);
    return html`<tbody data-group="${group}" data-collapsed="${String(quiet)}" ${items.some((row) => policyMatches(rowData(row), f)) ? "" : raw("hidden")}>
      <tr class="group-row"><th colspan="7" scope="colgroup"><button class="group-toggle" type="button" data-act="policy-group" aria-expanded="${String(!quiet)}"><span class="group-name">${byBehavior ? html`<b>${behaviorName[group]}</b>` : html`<b>${items[0].p.stage}</b> ${policyText(items[0].p, "group_title")}`}</span>
        <span class="muted" data-count data-total="${items.length}">${policyGroupCount(items.filter((row) => policyMatches(rowData(row), f)).length, items.length, filtering)}</span></button></th></tr>
      ${items.map((row) => { const d = rowData(row), p = row.p;
        return html`<tr class="clickable" tabindex="0" data-act="organization-policy" data-id="${p.id}" data-policy data-group="${group}" data-stage="${d.stage}" data-mode="${d.mode}" data-state="${d.state}" data-total="${d.total}" data-text="${d.text}" data-behavior="${d.behavior}" data-applies="${d.applies}" data-exception="${d.exception}" ${policyMatches(d, f) && !quiet ? "" : raw("hidden")}>
          <td class="mono">${p.id}</td><td>${policyText(p, "title")}</td><td>${chip(POLICY_MODE_TONE[p.mode], POLICY_MODE[p.mode])}</td>
          <td>${row.state ? chip(row.state === "off" ? "outline" : row.state === "report" ? "alert" : "allow", POLICY_STATE[row.state]) : NONE}</td>
          <td>${coverageChip(p.id)}</td><td>${riskChip(p.risk)}</td><td>${basisTags(p)}</td></tr>`; })}</tbody>`;
  });
  const controls = html`<div class="policy-filters">
    ${behaviors.length ? html`<div class="seg" role="group" aria-label="묶음 기준">${Object.entries(POLICY_VIEWS).map(([k, text]) => html`<button class="seg-btn" type="button" data-act="policy-view" data-view="${k}" aria-pressed="${String(k === f.view)}">${text}</button>`)}</div>` : ""}
    ${filterOption("stage", Object.fromEntries(POLICY_STAGES.map((s) => [s, s])), f.stage)}${behaviors.length ? filterOption("behavior", behaviorName, f.behavior) : ""}${filterOption("mode", POLICY_MODE, f.mode)}${filterOption("state", POLICY_STATE, f.state)}
    ${behaviors.length ? html`${filterOption("action", POLICY_ACTIONS, f.action)}${filterOption("exception", POLICY_EXCEPTION, f.exception)}` : ""}
    <label class="check"><input type="checkbox" data-policy-filter="has" ${f.has ? raw("checked") : ""} /> 최근 24시간 판정이 있는 정책만</label>
    <input type="search" data-policy-filter="text" placeholder="번호·이름 검색" aria-label="번호·이름 검색" maxlength="120" value="${query.get("q") || ""}" />
    <span class="policy-fold"><button class="btn sm" type="button" data-act="policy-groups" data-open="true">전체 펼치기</button><button class="btn sm" type="button" data-act="policy-groups" data-open="false">전체 접기</button></span></div>`;
  const behaviorChips = byBehavior ? filterChips([["all", "전체", total, "#/policy?view=behavior"],
    ...behaviors.map((b) => [b.id, b.name, organizationPolicies.filter((p) => p.behavior === b.id).length, `#/policy?${new URLSearchParams({ view: "behavior", behavior: b.id })}`])], f.behavior || "all") : "";
  const policyTab = html`${behaviorChips}
    ${panel("정책", total ? html`<table class="data policy-table" id="organization-policy-list"><thead><tr><th>번호</th><th>정책 이름</th><th>집행 방식</th><th>현재 상태</th><th>제품 충족</th><th>위험도</th><th>근거</th></tr></thead>${table}</table>
      <p class="empty" role="status" data-list-empty="organization-policy-list" hidden>조건에 맞는 결과 없음</p>`
      : empty(ledger.organization?.source_state === "available" ? "등록된 정책 없음" : "정책 원본 조회 실패"), { flush: true, tools: controls })}`;
  const tunedAny = tunables.some((item) => item.edit?.overridden);
  const tunableDefault = (item) => item.edit?.overridden ? html`${chip("approval", "조정됨")}<span class="sub">기본 ${item.edit.fields.map((f) => `${f.default.toLocaleString()}${f.unit}`).join(" / ")}</span>` : "";
  const tunableTab = panel("조정 값", html`<table class="data"><thead><tr><th>값</th><th>현재 값</th><th>도구별로 덮어쓴 값</th><th>바꾸는 곳</th><th>적용 시점</th><th>관련 정책</th><th></th></tr></thead><tbody>
    ${tunables.map((item) => html`<tr><td><b>${item.name}</b></td><td>${item.current ?? NONE}${tunableDefault(item)}</td><td>${tunableOverrides(item)}</td><td>${item.where}</td><td>${item.when}</td>
      <td>${item.policies.length ? item.policies.map((id) => html`<button class="btn sm" type="button" data-act="organization-policy" data-id="${id}">${id}</button>`) : NONE}</td>
      <td class="num">${viewer.admin && item.edit ? html`<button class="btn sm" type="button" data-act="tunable-edit" data-key="${item.key}">조정</button>` : ""}</td></tr>`)}</tbody></table>`,
    { flush: true, end: viewer.admin ? html`<button class="btn sm" type="button" data-act="tunable-reset" ${tunedAny ? "" : raw("disabled")}>기본 값으로 초기화</button>` : "" });
  const offRules = policyLedger.filter(ruleOff);
  const ruleFilter = query.get("state") === "off" ? "off" : "all";
  const ruleRows = ruleFilter === "off" ? offRules : policyLedger;
  const ledgerTab = html`${filterChips([["all", "전체", policyLedger.length, "#/policy?t=ledger"], ["off", "꺼짐", offRules.length, "#/policy?t=ledger&state=off"]], ruleFilter)}
    ${panel("집행 규칙", html`<table class="data"><thead><tr><th>규칙</th><th>집행 주체</th><th>등록 상태</th><th>정의된 결과</th><th>최근 24시간 판정</th><th>관련 정책</th></tr></thead><tbody>
      ${ruleRows.map((p) => html`<tr class="clickable" tabindex="0" data-act="policy" data-id="${p.policy_id}">
        <td><b>${p.name}</b><span class="sub mono">${p.policy_id}</span></td><td>${policyExecutor(p)}</td><td>${["운영", "중지", "폐기"].includes(p.status) ? p.status : "—"}</td>
        <td>${UNSUPPORTED_POLICY.has(p.policy_id) ? chip("outline", "지원 안 함") : outcomeDecision(p.outcome) ? decisionChip(outcomeDecision(p.outcome)) : "—"}</td>
        <td>${chip(policyRecorded(p) ? "plain" : "outline", policyRecordLabel(p))}</td><td>${policyLinks(p).join(", ") || "—"}</td></tr>`)}
      </tbody></table>${ruleRows.length ? "" : empty(policyLedger.length ? "꺼진 집행 규칙 없음" : ledger.source_state === "loaded" ? "등록된 정책 없음" : "정책 원본 조회 실패")}`, { flush: true })}`;
  return {
    html: page({
      head: head("정책"),
      kpis: html`${policyBand(enforcement, offRules.length, activity, since, until)}${policySourcePanel(ledger)}`,
      active: policyStartTab(ledger, tab, query),
      tabs: [{ key: "editor", label: "정책 편집기", body: html`<div id="policy-editor"></div>` },
        { key: "organization", label: "기본 정책 참고", body: policyTab },
        ...(featureLedger?.features?.length ? [{ key: "coverage", label: "충족 현황", body: coverageTab(organizationPolicies) }] : []),
        { key: "exceptions", label: "예외", n: exceptionsActive?.exceptions.length || null, body: exceptionsPanel(exceptionsActive, exceptionsEnded) },
        ...(tunables.length ? [{ key: "tunables", label: "조정 값", body: tunableTab }] : []),
        { key: "ledger", label: "집행 규칙", n: ledger.source_state === "loaded" ? policyLedger.length : null, body: ledgerTab }],
    }),
    after: () => {
      mountPolicyEditor($("#policy-editor"), $("#web-policy-active"), editor, ledger.policies,
        { html, raw, gw, t, decisionChip, detailText, enforcement });
      if (query.get("mode") || query.get("stage")) $("#organization-policy-list")?.scrollIntoView?.({ block: "nearest" });
    },
  };
};

let policyCodes = [];
const POLICY_ENFORCER = { rego: "정책 코드", "rego+sensor": "정책 코드·수집 센서", solution: "솔루션" };
const POLICY_SOURCE = "MCP 보안 관리 정책 D3-1 · 2026-11-01";
const policyLogs = (id) => `#/activity?${new URLSearchParams({ event_kind: "tools/call", policy: id, policy_exact: "1", since: policyWindow.since.toISOString(), until: policyWindow.until.toISOString() })}`;
const policyStateChip = (state) => (state ? chip(state === "off" ? "outline" : state === "report" ? "alert" : "allow", POLICY_STATE[state]) : "");

const coverageChip = (pid) => { const c = policyCoverage(pid); return c ? chip(...COVERAGE[c]) : chip("outline", "기능 없음"); };
const FEATURE_APPLIES = { all: "모든 MCP", remote: "원격 MCP", local: "로컬 MCP", "write-tools": "쓰기 도구가 있는 MCP", "exec-tools": "삭제·전송·실행 도구가 있는 MCP" };

// The policy scorecard (scorecard.py): status per applicable policy, a score, a risk level and its daily trend.
const CARD_STATUS = { pass: ["allow", "충족"], watch: ["alert", "확인 필요"], fail: ["block", "미충족"], na: ["outline", "해당 없음"] };
const CARD_LEVEL = { low: ["allow", "위험 낮음"], medium: ["alert", "위험 보통"], high: ["block", "위험 높음"] };
const scoreCell = (c) => c?.score == null ? html`<span class="muted">—</span>`
  : html`<span class="score-cell"><b>${c.score}</b>${chip(...CARD_LEVEL[c.level])}</span>${c.counts.fail ? html`<span class="sub">미충족 ${c.counts.fail}</span>` : ""}`;
function scoreTrend(history) {
  if (!history?.length) return "";
  const shown = history.slice(-14);
  return html`<div class="score-trend" role="img" aria-label="최근 ${shown.length}일 점수">${shown.map((h) =>
    html`<span class="score-bar ${CARD_LEVEL[h.level]?.[0] || ""} h${Math.round(h.score / 10) * 10}" title="${h.day} · ${h.score}"></span>`)}</div><span class="sub">최근 ${shown.length}일 점수</span>`;
}
function scorecardPanel(card, { intake = false } = {}) {
  if (!card) return empty("정책 점검표를 불러오지 못했습니다.");
  const order = ["도입 검토", "등록 및 연결", "실행", "관리", "연결 해제 및 폐기"];
  const stages = [...new Set(card.rows.map((r) => r.stage))].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const c = card.counts;
  return html`<div class="stack">
    <div class="score-head"><div class="score-big"><b>${card.score ?? "—"}</b><span>/ 100</span></div>
      <div><p class="coverage-lead">${intake ? `도입 점검 ${card.total}개 · 충족 ${c.pass} · 확인 필요 ${c.watch} · 미충족 ${c.fail}`
        : `적용 정책 ${card.total}개 · 충족 ${c.pass} · 확인 필요 ${c.watch} · 미충족 ${c.fail}`}</p>
        ${chip(...CARD_LEVEL[card.level])}${c.na ? html` <span class="sub">${`종료 시 적용 정책 ${c.na}개 제외`}</span>` : ""}
        ${scoreTrend(card.history)}</div></div>
    <table class="data applicable-table"><thead><tr><th>정책</th><th>상태</th><th>판단 근거</th><th>충족 기능</th></tr></thead>
    ${stages.map((stage) => html`<tbody><tr class="group-row"><th colspan="4" scope="colgroup">${stage}</th></tr>
      ${card.rows.filter((r) => r.stage === stage).sort((a, b) => ({ fail: 0, watch: 1, pass: 2, na: 3 }[a.status] - { fail: 0, watch: 1, pass: 2, na: 3 }[b.status]) || byPolicyId(a.policy_id, b.policy_id)).map((r) =>
        html`<tr><td><a href="${policyHref(r.policy_id)}"><b>${r.policy_id}</b></a><span class="sub">${lx(r, "title")}</span></td><td>${chip(...CARD_STATUS[r.status])}</td>
          <td class="small">${lx(r, "reason")}</td><td class="small">${lx(r, "feature")}<span class="sub">${COVERAGE[r.coverage][1]}</span></td></tr>`)}</tbody>`)}
    </table></div>`;
}

// The policies one MCP falls under: every feature that concerns it (by kind and tool classes), with the decisions
// recorded for it per rule when it is registered. Shown at intake review and in the server detail.
function applicablePolicies({ remote, actions = [] }) {
  const has = (a) => actions.includes(a);
  const fits = (f) => f.applies === "all" || (f.applies === "remote" && remote) || (f.applies === "local" && !remote)
    || (f.applies === "write-tools" && (has("w") || has("x"))) || (f.applies === "exec-tools" && has("x"));
  const out = new Map();
  for (const f of featureLedger?.features || []) {
    if (!fits(f)) continue;
    for (const [pid, e] of Object.entries(f.policies || {})) {
      const prev = out.get(pid);
      if (!prev || COVERAGE_RANK[e.coverage] < COVERAGE_RANK[prev.entry.coverage]) out.set(pid, { feature: f, entry: e });
    }
  }
  return [...out.entries()].sort(([a], [b]) => byPolicyId(a, b));
}
function applicablePanel(target, applied = null) {
  if (!featureLedger?.features?.length) return empty("정책 기능 대장을 불러오지 못했습니다.");
  const rows = applicablePolicies(target);
  const counts = Object.fromEntries(Object.keys(COVERAGE).map((c) => [c, rows.filter(([, x]) => x.entry.coverage === c).length]));
  const hits = (pid) => {
    const rules = [pid, ...(featureLedger.policies?.[pid]?.rules || [])];
    return rules.reduce((sum, r) => { const a = applied?.rules?.[r]; return a ? { n: sum.n + a.n, blocked: sum.blocked + a.blocked } : sum; }, { n: 0, blocked: 0 });
  };
  const order = ["도입 심사", "등록·연결", "호출 통제", "변경 관리", "기록·경보", "종료·폐기"];
  const areas = [...new Set(rows.map(([, x]) => x.feature.area))].sort((a, b) => (order.indexOf(a) + 99) % 99 - (order.indexOf(b) + 99) % 99);
  return html`<div class="stack"><p class="coverage-lead">${`적용 정책 ${rows.length}개 · 자동 집행 ${counts.enforced}개 · 기록·확인 ${counts.recorded}개 · 제품 밖 조치 필요 ${counts.partial}개`}</p>
    <table class="data applicable-table"><thead><tr><th>정책</th><th>충족 기능</th><th>방식</th>${applied ? html`<th class="num">최근 ${applied.days}일 판정</th>` : ""}</tr></thead>
    ${areas.map((area) => html`<tbody><tr class="group-row"><th colspan="${applied ? 4 : 3}" scope="colgroup">${area}</th></tr>
      ${rows.filter(([, x]) => x.feature.area === area).map(([pid, { feature: f, entry: e }]) => { const h = applied ? hits(pid) : null;
        return html`<tr><td><a href="${policyHref(pid)}"><b>${pid}</b></a><span class="sub">${policyTitle(pid)}</span></td><td>${lx(f, "name")}<span class="sub">${lx(e, "how")}</span></td>
          <td>${chip(...COVERAGE[e.coverage])}</td>${h ? html`<td class="num">${h.n ? html`${h.n}${h.blocked ? html`<span class="sub">차단 ${h.blocked}</span>` : ""}` : "—"}</td>` : ""}</tr>`; })}</tbody>`)}
    </table></div>`;
}

function policyFeaturesTab(p) {
  const list = featureLedger?.byPolicy.get(p.id) || [];
  if (!list.length) return empty("이 정책을 충족하는 제품 기능이 정리되지 않았습니다.");
  return html`<div class="stack">${list.map(({ feature: f, entry: e }) => html`<section class="feature-card">
    <h3>${lx(f, "name")} ${chip(...COVERAGE[e.coverage])}</h3>
    <p>${lx(e, "how")}</p>
    ${e.outside ? html`<p class="note warn"><b>제품 밖에서 할 일</b> ${lx(e, "outside")}</p>` : ""}
    ${kv([["영역", f.area], ["적용 대상", FEATURE_APPLIES[f.applies] || f.applies], ["확인하는 곳", html`<a href="${f.where}">${PAGES.find((pg) => pg.id === f.where.slice(2).split("?")[0])?.label || f.where}</a>`],
      ["구현 위치", html`${(e.evidence || []).map((x) => html`<code>${x}</code> `)}`]])}</section>`)}</div>`;
}

// Each reference standard the policies were drawn from, and how far the product covers the policies tied to it.
function standardsPanel(policies) {
  const by = new Map();
  for (const p of policies) for (const b of p.basis || []) {
    if (!by.has(b.source)) by.set(b.source, { policies: new Set(), items: new Set() });
    by.get(b.source).policies.add(p.id); by.get(b.source).items.add(b.item);
  }
  const rows = [...by.entries()].map(([source, v]) => {
    const ids = [...v.policies];
    const c = Object.fromEntries(Object.keys(COVERAGE).map((k) => [k, ids.filter((id) => policyCoverage(id) === k).length]));
    return { source, ids, items: v.items.size, c, rate: Math.round((100 * (c.enforced + c.recorded)) / ids.length) };
  }).sort((a, b) => b.ids.length - a.ids.length);
  if (!rows.length) return "";
  return panel("표준별 충족", html`<table class="data std-table"><thead><tr><th>표준·지침</th><th class="num">연결 조항</th><th class="num">관련 정책</th><th>제품 충족</th><th class="num">제품만으로</th></tr></thead><tbody>
    ${rows.map((r) => html`<tr><td><b>${r.source}</b></td><td class="num">${r.items}</td><td class="num">${r.ids.length}</td>
      <td>${stateBar("", [{ label: "자동 집행", value: r.c.enforced, tone: "allow" }, { label: "기록·확인", value: r.c.recorded, tone: "approval" }, { label: "일부 · 제품 밖 조치", value: r.c.partial, tone: "alert" }])}<span class="sub">${`자동 집행 ${r.c.enforced} · 기록·확인 ${r.c.recorded} · 일부 ${r.c.partial}`}</span></td>
      <td class="num"><b>${r.rate}%</b></td></tr>`)}</tbody></table>`, { flush: true });
}

function coverageTab(policies) {
  const ids = policies.map((p) => p.id);
  const count = (c) => ids.filter((id) => policyCoverage(id) === c).length;
  const none = ids.filter((id) => !policyCoverage(id)).length;
  const enforced = count("enforced"), recorded = count("recorded"), partial = count("partial");
  const outside = [];
  for (const f of featureLedger.features) for (const [pid, e] of Object.entries(f.policies || {})) if (e.outside) outside.push({ pid, f, e });
  outside.sort((a, b) => byPolicyId(a.pid, b.pid));
  return html`<div class="stack">
    ${panel("정책 충족 현황", html`${stateBar("정책 충족", [{ label: "자동 집행", value: enforced, tone: "allow" }, { label: "기록·확인", value: recorded, tone: "approval" },
        { label: "일부 · 제품 밖 조치", value: partial, tone: "alert" }, ...(none ? [{ label: "기능 없음", value: none, tone: "outline" }] : [])])}`, { sub: `${ids.length}개` })}
    ${standardsPanel(policies)}
    ${panel("기능별 충족 정책", html`<table class="data coverage-table"><thead><tr><th>기능</th><th>영역</th><th>적용 대상</th><th>충족 정책</th></tr></thead><tbody>
      ${featureLedger.features.map((f) => html`<tr><td><b>${lx(f, "name")}</b><span class="sub">${lx(f, "summary")}</span></td><td class="nowrap">${f.area}</td><td class="small">${FEATURE_APPLIES[f.applies] || f.applies}</td>
        <td><span class="policy-chips">${Object.entries(f.policies || {}).sort(([a], [b]) => byPolicyId(a, b)).map(([pid, e]) =>
          html`<button class="policy-chip ${COVERAGE[e.coverage][0]}" type="button" data-act="organization-policy" data-id="${pid}" title="${policyTitle(pid)} · ${COVERAGE[e.coverage][1]}">${pid}</button>`)}</span></td></tr>`)}
      </tbody></table>`, { flush: true })}
    ${outside.length ? panel("제품 밖에서 할 일", html`<table class="data"><thead><tr><th>정책</th><th>제품이 하는 일</th><th>제품 밖에서 할 일</th></tr></thead><tbody>
      ${outside.map(({ pid, f, e }) => html`<tr class="clickable" tabindex="0" data-act="organization-policy" data-id="${pid}"><td><b>${pid}</b><span class="sub">${policyTitle(pid)}</span></td>
        <td>${lx(f, "name")}<span class="sub">${lx(e, "how")}</span></td><td>${lx(e, "outside")}</td></tr>`)}</tbody></table>`, { flush: true }) : ""}</div>`;
}

function policyContentTab(p) {
  return kv([["한 줄 요약", policyText(p, "title")], ["정책 대상", POLICY_TARGET[p.name] || p.name], ["적용 단계", policyStage(p)],
    ["정책 내용", policyText(p, "content")], ["적용 조건", policyText(p, "condition")], ["검사 시점", policyText(p, "checkpoint")],
    ["통과 조건", policyText(p, "pass_condition")], ["차단 조건", policyText(p, "block_condition")], ["예외 심사", policyText(p, "exception_text")],
    ["필요 증빙", policyText(p, "required_evidence")], ...(p.limitation ? [["한계", policyText(p, "limitation")]] : [])]);
}

function policyBasisTab(p, rules) {
  const r = p.risk || {};
  const traced = rules.filter((rule) => (rule.requirement_ids || []).length || (rule.control_ids || []).length);
  return html`${kv([["원문", POLICY_SOURCE], ["연결 위험", r.rsk], ["연결 보안 요구사항", r.sr]])}
    <h3 class="code-title">위험 평가</h3>
    ${r.level ? kv([["CIA 영향", r.cia], ["영향도", `${r.impact} / 3`], ["발생 가능성", `${r.likelihood} / 3`], ["위험 점수", r.score], ["위험도", riskChip(r)],
      ["정책 수립 우선순위", `${r.priority} · ${r.priority_score}`]]) : empty("위험 평가 없음")}
    <h3 class="code-title">관련 표준 조항</h3>
    ${(p.basis || []).length ? html`<ul class="basis-list">${p.basis.map((b) => html`<li><a href="${b.url}" target="_blank" rel="noopener noreferrer">${basisName(b, "item")}</a><span class="sub">${basisName(b, "source")}</span></li>`)}</ul>` : empty("대응하는 표준 조항 없음")}
    ${traced.length ? html`<h3 class="code-title">집행 규칙 추적</h3>${kv(traced.map((rule) => [rule.name, [...(rule.requirement_ids || []), ...(rule.control_ids || [])].join(" · ")]))}` : ""}
    <details class="more"><summary>자세히</summary>${kv([["구현 분류", POLICY_CATEGORY[p.catalog?.category]], ["집행 주체", POLICY_ENFORCER[p.catalog?.enforced_by]]])}</details>`;
}

function codeBlock(block) {
  const index = policyCodes.push(block.code) - 1;
  return html`<div class="code-block"><div class="code-head"><span class="mono">${block.file}:${block.start}–${block.end}</span>${block.function ? html`<span class="mono muted">${block.function}</span>` : ""}
    <button class="btn sm" type="button" data-act="code-copy" data-i="${index}">복사</button></div>
    <pre class="code-view" tabindex="0">${block.code.split("\n").map((line, n) => html`<span class="ln" data-n="${block.start + n}">${line || " "}</span>`)}</pre></div>`;
}

function policyCodeTab(p) {
  const blocks = p.rego || [];
  const gateway = blocks.filter((b) => b.kind === "gateway"), python = blocks.filter((b) => b.kind === "python"), definition = blocks.filter((b) => b.kind === "definition");
  const rulePart = (id) => policyLedger.find((rule) => rule.policy_id === id)?.name || (id === p.id ? policyText(p, "title") : id);
  const deployed = policyEvidence.deployment?.rules_match;
  const status = !gateway.length ? "" : deployed === true ? chip("allow", "실행 중인 코드와 일치") : deployed === false ? chip("alert", "표시한 코드가 실행 중인 코드와 다릅니다") : chip("outline", "실행 중인 코드와 일치 여부 확인 불가");
  const rules = [...new Set(gateway.map((b) => b.rule))];
  const none = p.mode === "manual" ? "코드 없음 — 수동 점검" : p.mode === "structural" ? "코드 없음 — 게이트웨이가 중개하지 않음" : "코드 없음";
  if (!blocks.length) return empty(none);
  const pythonRules = [...new Set(python.map((b) => b.rule))];
  return html`${python.length ? html`<h3 class="code-title">게이트웨이 코드 집행</h3>
      ${pythonRules.map((id) => html`<h4 class="code-rule">${rulePart(id)} <span class="mono muted">${id}</span></h4>${python.filter((b) => b.rule === id).map(codeBlock)}`)}` : ""}
    ${gateway.length ? html`<h3 class="code-title">게이트웨이 판정 코드 ${status}</h3>
      ${rules.map((id) => html`<h4 class="code-rule">${rulePart(id)} <span class="mono muted">${id}</span></h4>${gateway.filter((b) => b.rule === id).map(codeBlock)}`)}` : ""}
    ${definition.length ? html`<h3 class="code-title">정책 정의 코드 ${chip("outline", "참고용 정의")}</h3>${definition.map(codeBlock)}` : ""}`;
}

function policyOpsTab(p, rules, counts, state) {
  const active = (policyWindow.exceptions?.exceptions || []).filter((row) => (row.policy_id || "POL-E-17") === p.id);
  const tunables = (p.tunables || []).map((key) => (policyEvidence.tunables || []).find((item) => item.key === key)).filter(Boolean);
  const logged = [...rules, ...(policyActivityByRule(policyWindow.activity).has(p.id) ? [{ policy_id: p.id, name: "정책 판정 기록" }] : [])];
  return html`${kv([["현재 상태", state ? policyStateChip(state) : "해당 없음"],
    ["최근 24시간 판정", counts.total ? html`<span class="row-actions">${DECISIONS.filter((d) => counts[d] > 0).map((d) => html`${decisionChip(d)}<b>${counts[d]}</b>`)}</span>` : "없음"],
    ["판정 기록", logged.length ? html`<span class="row-actions">${logged.map((rule) => html`<a class="btn sm" href="${policyLogs(rule.policy_id)}">${rule.name} <span aria-hidden="true">↗</span></a>`)}</span>` : "없음"],
    ["연결된 집행 규칙", rules.length ? html`<span class="row-actions">${rules.map((rule) => html`<button class="btn sm" type="button" data-act="policy" data-id="${rule.policy_id}">${rule.name}</button>`)}</span>` : (p.mode === "structural" ? "게이트웨이가 중개하지 않음" : "없음")],
    ...(p.behavior ? [["행위 범주", (policyEvidence.organization?.behaviors || []).find((b) => b.id === p.behavior)?.name], ["적용 도구 행위", policyApplies(p)],
      ["예외 심사 주체", POLICY_APPROVER[p.exception]], ["시한부 예외", p.exception === "none" ? "해당 없음" : p.jit ? "지원" : "지원 안 함"]] : []),
    ["적용 중 예외", active.length ? html`${active.map((row) => html`<span class="sub">${row.display_name || row.user_id} · ${row.server_name || row.server_id} · ${row.tool} · ${exceptionLeft(row)}</span>`)}<a class="btn sm" href="#/policy?t=exceptions">예외 보기</a>` : "없음"]])}
    ${tunables.length ? html`<h3 class="code-title">조정 값</h3>${kv(tunables.map((item) => [item.name, html`<dl class="tunable"><dt>현재 값</dt><dd><b>${item.current ?? NONE}</b></dd><dt>도구별로 덮어쓴 값</dt><dd>${tunableOverrides(item)}</dd><dt>바꾸는 곳</dt><dd>${item.where}</dd><dt>적용 시점</dt><dd>${item.when}</dd></dl>`]))}` : ""}`;
}

const field = {
  text: (name, label, attrs = "", value = null) => html`<label>${label}<input name="${name}" ${raw(attrs)} ${value === null ? "" : html`value="${value}"`} /></label>`,
  area: (name, label, attrs = "") => html`<label>${label}<textarea name="${name}" ${raw(attrs)}></textarea></label>`,
  select: (name, label, options, cur = "") => html`<label>${label}<select name="${name}">${Object.entries(options).map(([v, l]) =>
    html`<option value="${v}" ${v === cur ? raw("selected") : ""}>${Array.isArray(l) ? l[1] : l}</option>`)}</select></label>`,
};

function scopeFields(names, dataClass = "public") {
  return html`<fieldset><legend>도구 범위</legend>
    ${field.text("scope_purpose", "목적", 'required minlength="4" maxlength="200"')}
    ${field.text("scope_asset", "자산", 'required minlength="2" maxlength="200"')}
    ${field.text("scope_destinations", "외부 목적지 (쉼표 구분)", 'maxlength="300"')}
    <div class="grid c2">${field.select("scope_grade", "외부 전송 등급", { public: DATA_CLASS.public, nonimportant: DATA_CLASS.nonimportant }, dataClass === "nonimportant" ? "nonimportant" : "public")}
      ${field.text("scope_accepts", "중요정보를 받을 서버 (쉼표 구분)", 'maxlength="300"')}</div>
    <label class="check"><input type="checkbox" name="scope_mask" /> 입력 민감정보 가림</label>
    <label class="check"><input type="checkbox" name="scope_consent" /> 사용자 동의</label>
    <label class="check"><input type="checkbox" name="scope_confirm" /> 호출마다 본인 확인</label>
    ${field.select("scope_impact", "중대 영향", { none: "해당 없음", ...IMPACT_DOMAIN }, "none")}
    <details><summary>도구별 조정</summary>${names.map((name) => html`<div class="grid c2">
      ${field.text(`purpose:${name}`, html`<code>${name}</code> 목적`, 'maxlength="200"')}
      ${field.text(`asset:${name}`, "자산", 'maxlength="200"')}
      ${field.text(`destinations:${name}`, "외부 목적지", 'maxlength="300"')}
      ${field.text(`inputs:${name}`, "허용 입력 항목 (쉼표 구분)", 'maxlength="500"')}
      ${field.select(`impact:${name}`, "중대 영향", { "": "공통 설정", none: "해당 없음", ...IMPACT_DOMAIN })}</div>`)}</details></fieldset>`;
}
const hostList = (text) => String(text || "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
function collectScopes(fd, names) {
  const own = (key, name) => String(fd.get(`${key}:${name}`) || "").trim();
  const impact = (name) => own("impact", name) || String(fd.get("scope_impact") || "none");
  return Object.fromEntries(names.map((name) => [name, {
    purpose: own("purpose", name) || String(fd.get("scope_purpose")).trim(),
    asset: own("asset", name) || String(fd.get("scope_asset")).trim(),
    destinations: hostList(own("destinations", name) || fd.get("scope_destinations")),
    inputs: own("inputs", name) ? own("inputs", name).split(",").map((v) => v.trim()).filter(Boolean) : null,
    mask: fd.get("scope_mask") === "on", consent: fd.get("scope_consent") === "on", confirm: fd.get("scope_confirm") === "on",
    grade: String(fd.get("scope_grade") || "public"),
    high_impact: impact(name) !== "none", impact_domains: impact(name) === "none" ? [] : [impact(name)],
    accepts_from: String(fd.get("scope_accepts") || "").split(",").map((v) => v.trim()).filter(Boolean) }]));
}

const ACTIONS = {
  async "sbom-impact-stop"(el) {
    const fd = await ask({ title: "영향 서버 긴급 중지", fields: field.text("reason", "사유", 'required minlength="4" maxlength="500"'),
      confirm: "중지", danger: true });
    if (!fd) return;
    const result = await api("/api/supply-chain/impact/stop", { method: "POST", body: {
      package: el.dataset.package, version_range: el.dataset.range, reason: fd.get("reason").trim(),
    } });
    toast(`중지 ${result.counts.succeeded}건 · 건너뜀 ${result.counts.skipped}건 · 실패 ${result.counts.failed}건`, result.counts.failed > 0);
    reload();
  },
  async consent(el) {
    await api(`/api/consents/${el.dataset.id}`, { method: "POST", body: { decision: el.dataset.decision } });
    toast({ grant: "동의했습니다.", deny: "거부했습니다.", revoke: "철회했습니다." }[el.dataset.decision]);
    reload(); refreshBadges();
  },
  async "self-confirm"(el) {
    const confirm = el.dataset.decision === "confirm";
    if (confirm && !await ask({ title: "작업 확인", fields: html`<p>표시된 작업 내용을 확인했고, 이 요청 그대로 한 번 실행하도록 허용합니다.</p>`, confirm: "확인하고 실행 허용" })) return;
    await api(`/api/self-confirmations/${encodeURIComponent(el.dataset.id)}`, { method: "POST", body: { decision: el.dataset.decision } });
    toast(confirm ? "확인했습니다. 하네스에서 같은 요청을 다시 보내면 실행됩니다." : "거절했습니다.");
    reload(); refreshBadges();
  },
  async "consent-server"(el) {
    const ids = el.dataset.consents.split(",").map(Number);
    const rows = consentRows.filter((c) => c.server_id === el.dataset.id && ids.includes(c.id));
    if (!rows.length || rows.length !== ids.length) return;
    if (!await ask({ title: el.dataset.decision === "grant" ? "모두 허용" : "모두 거부",
      fields: kv([["서버", el.dataset.id], ["도구 수", rows.length],
        ["목적지", [...new Set(rows.flatMap((c) => c.terms?.destinations || []))].join(", ") || "—"],
        ["데이터 등급", [...new Set(rows.map((c) => DATA_CLASS[c.grade] || "—"))].join(", ")]]),
      confirm: "확인", danger: el.dataset.decision !== "grant" })) return;
    await api(`/api/consents/server/${encodeURIComponent(el.dataset.id)}`, { method: "POST", body: {
      decision: el.dataset.decision, consent_ids: el.dataset.consents.split(",").map(Number),
    } });
    toast(el.dataset.decision === "grant" ? "허용했습니다." : "거부했습니다.");
    reload(); refreshBadges();
  },
  async "alert-detail"(el) {
    const seq = routeSeq, detail = ++detailSeq;
    const a = loadedAlerts.find((r) => String(r.id) === String(el.dataset.id))
      || (await gw(`audit/alerts?alert_id=${encodeURIComponent(el.dataset.id)}`)).alerts[0];
    if (!a) return;
    const [target, href] = alertTarget(a);
    if (seq !== routeSeq || detail !== detailSeq) return;
    rememberDetail(a.id, "alert-detail");
    openDrawer("경보", html`${basisPanel(SIGNAL_BASIS[a.kind], { tone: "alert" })}${kv([["사유", alertDetail(a) || ALERT_KIND[a.kind] || "—"],
      ["실행", a.execution || "미확인"], ["조치", href || alertCallsHref(a) ? html`${href ? html`<a class="btn sm" href="${href}">${a.kind === "unapproved-endpoint-mcp" || (a.evidence?.policy_id || "").startsWith("MCP-SHADOW-") ? "미등록 MCP 보기" : "대상 보기"}</a>` : ""}${a.kind === "package-vulnerability" && /^\d+\.\d+\.\d+$/.test(a.evidence?.version || "") ? html`<a class="btn sm" href="#/servers?t=supply&package=${encodeURIComponent(a.evidence.package)}&range=${encodeURIComponent(`=${a.evidence.version}`)}">영향 서버 조회</a>` : ""}${alertCallsHref(a) ? html`<a class="btn sm" href="${alertCallsHref(a)}">관련 호출</a>` : ""}` : "—"],
      ["전달", deliveryList(a)],
      ...(a.resolved_at ? [["해소", RESOLVED_REASON[a.resolved_reason] || "해소됨"], ["해소 시각", when(a.resolved_at)]] : []),
      ["확인", a.acked_at ? `${a.acked_by} · ${when(a.acked_at)}` : html`<button class="btn sm" type="button" data-act="alert-ack" data-ids="${(alertGroups(loadedAlerts).find((g) => g.rows.some((r) => r.id === a.id))?.rows || [a]).filter((r) => !r.acked_at).map((r) => r.id).join(",")}">확인</button>`],
      ["종류", ALERT_KIND[a.kind] || "—"], ["대상", target], ["엔드포인트 식별자", a.evidence?.endpoint_id || "—"], ["시각", when(a.created_at)]])}`);
  },
  async "audit-event"(el) {
    const seq = routeSeq, detail = ++detailSeq;
    const event = await gw(`audit/events/${el.dataset.id}`);
    if (seq !== routeSeq || detail !== detailSeq) return;
    rememberDetail(event.id, "audit-event");
    openDrawer(`감사 이벤트 #${event.id}`, html`${decisionAction(event)}<div class="row-actions">${decisionChip(event.decision)}${event.invalid ? chip("outline", "무효 처리") : ""}<code>${event.policy_id}</code></div>`,
      [{key:"record", label:"기록", body:html`${outcomeChips(event.outcome_axes)}${kv([
        ["시각", when(event.created_at)], ["사용자", event.user_token], ["서버", event.server_id], ["도구", event.tool_name],
        ["호출 유형", EVENT_KIND[event.event_kind] || "—"], ["추적 ID", event.trace_id],
        ["행위", ACTION[event.action] || "—"], ["데이터 등급", DATA_CLASS[event.data_class] || "—"],
        ["승인 요청", event.approval_id], ["응답 해시", event.response_sha256], ["감사 해시", event.entry_sha256],
        ["무효 처리", event.invalid ? `${event.invalid.reason} · ${event.invalid.by} · ${when(event.invalid.at)}` : "—"]])}`}]);
  },
  async "incident-evidence"(el) {
    const seq = routeSeq, detail = ++detailSeq;
    const result = await gw(`audit/incidents/${el.dataset.id}`);
    const pack = result.evidence_package;
    if (seq !== routeSeq || detail !== detailSeq) return;
    rememberDetail(el.dataset.id, "incident-evidence");
    openDrawer("사고 증빙", html`<code>${result.incident.id}</code>`, [{key:"evidence", label:"증빙", body:kv([
      ["영향 호출", `${pack.included_count} / ${pack.query_count}`], ["건수 일치", pack.count_matches ? "정상" : "불일치"],
      ["전체 호출", pack.total_count], ["무효 호출", pack.invalid_count], ["유효 호출", pack.valid_count],
      ["해시 사슬", pack.chain_verification?.intact ? "정상" : "무결성 미확인"], ["패키지 해시", pack.package_sha256],
      ["패키지 검증", result.package_hash_valid ? "정상" : "실패"]])}]);
  },
  async "audit-export"() {
    await exportCallEvidence();
  },
  async "audit-export-next"() {
    await exportCallEvidence(true);
  },
  async "identity-bind"() {
    const fd = await ask({title:"SSO 계정 연결", fields:html`${field.text("principal", "사용자 ID", "required maxlength=150")}${field.text("subject", "SSO 사용자 ID (sub)", "required maxlength=255")}`, confirm:"연결"});
    if (!fd) return;
    const r = await api("/api/identity/bindings", {method:"POST", body:{principal:fd.get("principal").trim(), subject:fd.get("subject").trim()}});
    toast(r.message); reload();
  },
  async "identity-unbind"(el) {
    if (!await ask({title:"SSO 연결 해제", body:"로그인 세션도 함께 종료됩니다.", confirm:"해제", danger:true})) return;
    const r = await api(`/api/identity/bindings/${el.dataset.id}`, {method:"DELETE"});
    toast(r.message); reload();
  },
  async "account-invite"() {
    await loadOrgUnits();
    const result = await ask({ title: "사용자 초대", confirm: "초대 링크 만들기", fields: html`
      ${field.area("usernames", "아이디 (쉼표·줄바꿈 구분)", "required maxlength=1700")}
      ${viewer.user_id === "root" ? field.select("role", "역할", { employee: ROLE.employee, admin: ROLE.admin }, "employee") : ""}
      ${field.select("org_unit_id", "조직", { ...orgOptions(viewer.user_id === "root" ? "지정 안 함" : ""), __new__: "새 조직" }, orgUnitList[0]?.id || "__new__")}
      ${field.text("new_org", "새 조직 이름", 'minlength="2" maxlength="80"')}` });
    if (!result) return;
    const usernames = String(result.get("usernames")).split(/[,\s]+/).filter(Boolean);
    let org = String(result.get("org_unit_id") || "");
    if (org === "__new__") {
      const name = String(result.get("new_org") || "").trim();
      if (name.length < 2) { toast("새 조직 이름을 2자 이상 입력하세요.", true); return; }
      org = (await api("/api/org-units", { method: "POST", body: { name } })).id;
    }
    const issued = await api("/api/account-invitations", { method: "POST", body: { usernames, org_unit_id: org || null, role: result.get("role") || "employee" } });
    openDrawer("초대 링크", html`${issued.invitations.map((item) => html`<section class="panel"><div class="body"><b>${item.username}</b><p><a href="${item.url}" target="_blank" rel="noopener noreferrer">${item.url}</a></p><span class="small muted">${when(item.expires_at)}까지 · 1회용</span></div></section>`)}`);
  },
  sidebar() {
    const closed = !document.documentElement.classList.contains("nav-collapsed");
    setNavCollapsed(closed);
    if (!matchMedia("(max-width: 900px)").matches) localStorage.setItem(NAV_KEY, String(closed));
    else if (!closed) $("#nav a")?.focus();
    charts.redrawAll();
  },
  theme() {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem(THEME_KEY, next);
    charts.redrawAll();
  },
  async logout() {
    await api("/auth/logout", { method: "POST" }).catch(() => {});
    localStorage.removeItem(TOKEN_KEY);
    location.replace("/login");
  },
  "close-drawer": closeDrawer,
  async tab(el) {
    const key = el.dataset.tab;
    const bar = el.closest(".tabs");
    const scope = bar.parentElement;
    for (const b of bar.querySelectorAll(".tab")) {
      const on = b.dataset.tab === key;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
    }
    for (const p of scope.querySelectorAll(":scope > .tabpanel")) p.hidden = p.dataset.panel !== key;
    if (!el.closest(".drawer")) {
      rememberTab(key);
    } else {
      const q = new URLSearchParams(current.query); q.set("dt", key);
      current.query = q; history.replaceState(history.state, "", routeHash(q));
    }
    charts.mountVisible(scope);
    if (current.page === "my" && key !== "new" && !el.closest(".drawer")) refreshMy().catch(() => {});
    if (key === "new" && ["intake", "my"].includes(current.page)) {
      if (!el.matches(":focus-visible")) scope.querySelector("#intake-address")?.focus();
      const input = scope.querySelector("[data-catalog-search]");
      const query = input.value.trim();
      const data = await api(`/api/mcp-catalog/search?q=${encodeURIComponent(query)}`).catch(() => null);
      if (!data) { if (input.isConnected && input.value.trim() === query) $("#catalog-results").innerHTML = String(empty("", { failed: true })); return; }
      if (input.isConnected && input.value.trim() === data.query)
        $("#catalog-results").innerHTML = String(catalogResults(data));
    }
  },
  decision: (el) => showDecision(el.dataset.id),
  "endpoint-device": (el) => showEndpoint(el.dataset.id),
  person: (el) => showPerson(el.dataset.id),
  approval: (el) => showApproval(el.dataset.id),
  "approval-refresh": () => reload(),
  "performance-refresh": () => reload(),
  skip: () => $("#view").focus(),
  live(el) {
    feed.live = !feed.live;
    el.innerHTML = String(icon(feed.live ? "pause" : "play"));
    el.setAttribute("aria-label", feed.live ? "일시정지" : "실시간 재개");
    el.title = feed.live ? "일시정지" : "실시간 재개";
    el.setAttribute("aria-pressed", String(!feed.live));
    if (feed.live && feed.pending.length) {
      feed.highlight = feed.pending.map((row) => row.id);
      feed.pending = [];
      feed.page = 1;
      feed.analysisAt = 0;
      reload();
    } else renderFeedStatus();
  },
  async "analysis-refresh"() {
    const seq = routeSeq, key = feedQuery({}).toString();
    const extra = feed.query ? { q: feed.query } : {};
    const analysis = await gw(`activity/analysis?${feedQuery(extra)}`);
    if (seq !== routeSeq || key !== feedQuery({}).toString()) return;
    feed.analysis = analysis;
    feed.analysisKey = feedQuery({}).toString();
    feed.analysisAt = Date.now();
    $("#analysis-total").textContent = `전체 ${analysis.total ?? 0}건`;
    $("#analysis-updated-time").textContent = koClock();
    for (const [id, build] of Object.entries(feedCharts(analysis))) {
      if ($(`#${id}`)) charts.redraw(id, build);
    }
    renderAnalysisDetails();
  },
  "feed-page"(el) {
    feed.page = Math.max(1, Number(el.dataset.page) || 1);
    rememberFeed();
    if (feed.page === 1 && feed.pending.length) {
      feed.highlight = feed.pending.map((row) => row.id);
      feed.pending = [];
    }
    reload();
  },
  "feed-reset"() {
    feed.filters = defaultFeedFilters();
    feed.query = "";
    feed.page = 1;
    rememberFeed();
    reload();
  },
  "feed-custom"(el) {
    const bar = el.closest(".filters"), custom = bar?.querySelector(".feed-custom");
    if (custom) custom.hidden = !custom.hidden;
  },
  "feed-window"(el) {
    feed.filters.since = Number(el.dataset.hours) === 24 ? defaultFeedFilters().since : Number(el.dataset.hours) > 0 ? new Date(Date.now() - Number(el.dataset.hours) * 3600000).toISOString() : "";
    feed.filters.until = "";
    feed.page = 1;
    rememberFeed();
    reload();
  },
  goto(el) { location.hash = el.dataset.href; },
  "cov-page"(el) {
    const state = covPaging[el.dataset.list];
    if (Number(el.dataset.dir) > 0) {
      if (!state.next) return;
      state.cursors[state.index + 1] = state.next;
      state.index += 1;
    } else if (state.index) state.index -= 1;
    const q = new URLSearchParams(current.query), key = el.dataset.list;
    q.delete(`${key}_cursor`);
    for (const cursor of state.cursors) q.append(`${key}_cursor`, cursor || "");
    q.set(`${key}_page`, state.index);
    current.query = q; history.replaceState(history.state, "", routeHash(q));
    reload();
  },
  async "endpoint-record"(el) {
    const seq = routeSeq, detail = ++detailSeq;
    const [record, related] = await Promise.all([gw(`endpoint/records/${el.dataset.kind}/${el.dataset.id}`),
      gw(`endpoint/correlation?kind=${el.dataset.kind}&record_id=${el.dataset.id}`).catch(() => null)]);
    if (seq !== routeSeq || detail !== detailSeq) return;
    rememberDetail(record.id, record.record_kind);
    const view = provenanceView(record.provenance);
    const details = record.details || {};
    openDrawer(`${RECORD_KIND[record.record_kind]} #${record.id}`, html`<div class="drawer-summary">${record.record_kind === "os-event" ? (["mcp-intercepted", "kill-attempt", "watch-health"].includes(record.kind) ? chip(osEventTone(record), osEventKind(record)) : chip(...denialClass(record.denial_class))) : ""}
      ${chip("outline", originLabel(record.origin))}<span class="muted small">${when(record.at, { seconds: true })}</span></div>`, [
      { key: "record", label: "기록", body: kv(record.record_kind === "os-event" && record.kind === "watch-health" ? [
        ["엔드포인트", record.endpoint_id], ["호스트", record.hostname], ["종류", osEventKind(record)],
        ...watchDetails(details), ["수신", when(record.received_at, { seconds: true })]]
        : record.record_kind === "os-event" && record.kind === "mcp-intercepted" ? [
        ["엔드포인트", record.endpoint_id], ["호스트", record.hostname], ["종류", osEventKind(record)],
        ["조치 결과", osEventResult(details.action)], ["전송 방식", MCP_TRANSPORT[details.transport] || details.transport], ["메서드", details.method], ["도구", details.tool],
        ["대상", details.target], ["MCP 서버", details.server_name], ["프로세스", details.process], ["상위 프로세스", details.parent],
        ["탐지 근거", details.evidence], ["근거 정책", details.policy_id], ["발생", when(record.observed_at, { seconds: true })], ["수신", when(record.received_at, { seconds: true })]]
        : record.record_kind === "os-event" && record.kind === "kill-attempt" ? [
        ["엔드포인트", record.endpoint_id], ["호스트", record.hostname], ["종류", osEventKind(record)],
        [details.method === "restart" ? "대상" : "보낸 프로세스", details.process], ["신호", details.signal], ["발생", when(record.observed_at, { seconds: true })],
        ["수신", when(record.received_at, { seconds: true })]]
        : record.record_kind === "os-event" ? [
        ["엔드포인트", record.endpoint_id], ["호스트", record.hostname], ["종류", osEventKind(record)],
        ["대상", osEventTarget(record)], ["실행 시도 프로세스", details.parent_executable], ["프로파일", details.profile],
        ["작업", details.operation], ["발생", when(record.observed_at, { seconds: true })], ["수신", when(record.received_at, { seconds: true })]]
        : record.record_kind === "listener" ? [
        ["엔드포인트", record.endpoint_id], ["호스트", record.hostname], ["주소", `${record.address}${record.port ? `:${record.port}` : ""}`],
        ["프로세스", record.process_name], ["서버", record.server_name], ["MCP 여부", MCP_EVIDENCE_LABEL[record.mcp_evidence]],
        ["분류", (ENDPOINT_CLASS[record.classification] || [, ""])[1]], ["관측", when(record.observed_at, { seconds: true })]]
        : [["엔드포인트", record.endpoint_id], ["호스트", record.hostname], ["설정 파일", record.config_path], ["서버", record.server_label],
        ["연결", `${TRANSPORT[record.transport] || "—"} ${short(record.endpoint_ref, 80)}`], ["분류", (ENDPOINT_CLASS[record.classification] || [, ""])[1]],
        ["보고", when(record.reported_at, { seconds: true })]]) },
      { key: "source", label: "출처", body: kv([
        ["출처", originLabel(record.origin)], ["수집기", COLLECTOR[record.provenance?.collector] || record.provenance?.collector],
        ["수신", when(record.provenance?.received_at, { seconds: true })], ["원본 해시", view.raw === "—" ? "" : html`<code>${view.raw}</code>`],
        ["보고 해시", view.agent === "—" ? "" : html`<code>${view.agent}</code>`], ["저장 해시", view.server === "—" ? "" : html`<code>${view.server}</code>`],
        ["대조", view.state === "unreported" ? "" : chip(view.tone, view.label)],
        ["변환", view.steps.length ? html`<div class="pill-list">${view.steps.map((s) => chip("outline", transformLabel(s)))}</div>` : ""]]) },
      { key: "related", label: "연관 기록", n: related ? related.records.length : undefined, body: relatedBody(related) },
    ]);
  },
  "coverage-filter"(el) {
    const q = new URLSearchParams(current.query);
    if (el.dataset.value) q.set(el.dataset.key, el.dataset.value); else q.delete(el.dataset.key);
    q.set("t", "items");
    location.hash = `#/connections?${q}`;
  },
  async integration(el) {
    const i = integrationItems.find((x) => x.key === el.dataset.key);
    if (!i) return;
    const v = i.vendor_control;
    const connector = connectorGroups.find((g) => g.key === i.item_key);
    const gatewayId = i.key.startsWith("gateway:") ? i.key.slice(8) : "";
    const rel = gatewayId ? (await gw("termination/relationships").catch(() => ({ relationships: [] })))
      .relationships?.find((r) => r.server_id === gatewayId) : null;
    const plane = (name, applies, body) => html`<tr><th>${name}</th><td>${applies ? body : NONE}</td></tr>`;
    rememberDetail(el.dataset.key, "integration");
    openDrawer(i.name, html`<div class="row-actions">${statusPair(i)}${chip("outline", INTEGRATION_CLASS[i.class] || i.class)}
      ${connector ? html`<a class="btn sm primary" href="#/connections?${new URLSearchParams({ t: "vendor", detail_kind: "connector", detail_id: connector.key })}">승인 관리</a>` : ""}
      ${i.class === "vendor_native_connector" ? html`<button class="btn sm" type="button" data-act="vendor-control" data-key="${i.item_key}" data-name="${i.name}">벤더 콘솔 확인 기록</button>` : ""}</div>`, [
      { key: "planes", label: "통제", body: html`<table class="data"><tbody>
        ${plane("게이트웨이", i.managed_by === "gateway", html`${chip(i.state === "bypass_possible" ? "block" : "allow", i.state === "bypass_possible" ? "게이트웨이 경로만 통제" : "게이트웨이 통제")}<span class="sub">${i.evidence}</span>`)}
        ${plane("엔드포인트", i.managed_by === "endpoint" || i.evidence_kind === "kernel", html`${controlChip(i.state)}<span class="sub">${i.evidence}</span>`)}
        ${plane("벤더", i.class === "vendor_native_connector" || (i.residual || []).length > 0, v
          ? html`${chip("restrict", VENDOR_CONSOLE[v.console_state] || v.console_state)}<span class="sub">수동 확인 · ${v.verified_by} · ${when(v.verified_at)}${(v.oauth_scopes || []).length ? ` · 범위 ${v.oauth_scopes.join(", ")}` : ""}${v.role_access ? ` · 역할 ${v.role_access}` : ""}</span>`
          : html`${chip("outline", "확인 기록 없음")}${(i.residual || []).map((r) => html`<span class="sub">${r}</span>`)}`)}
        </tbody></table>${kv([["우회 경로", (i.bypass || []).length ? html`<div class="pill-list">${i.bypass.map((b) => chip("block", b))}</div>` : "없음"],
          ["사용자·엔드포인트", `${(i.owners || [i.owner]).filter(Boolean).join(", ") || "—"}${i.pcs > 1 ? ` · 엔드포인트 ${i.pcs}대` : i.device ? ` · ${i.device}` : ""}`],
          ["발견", `${discoveredLabel(i.discovered_from)}${i.discovered_at ? ` · ${when(i.discovered_at, { year: true })}` : ""}`],
          ["대상", i.target ? html`<span class="mono">${i.target}</span> <button class="btn sm" type="button" data-act="copy-id" data-value="${i.target}">복사</button>` : ""], ["마지막 확인", i.last_verified_at ? when(i.last_verified_at, { year: true }) : ""]])}` },
      { key: "approval", label: "승인", body: kv([["상태", approvalLabel(i.approval?.state)], ["만료 시각", i.approval?.expires_at ? when(i.approval.expires_at) : ""],
        ["결정자", i.approval?.decided_by], ["검토 기한", i.approval?.review_days ? `${i.approval.review_days}일` : ""]]) },
      ...(gatewayId ? [{ key: "exit", label: "종료 시", body: rel ? kv([
        ["예상 등급", gradeChip(rel.readiness?.best_attainable_grade, "예상 ")],
        ...Object.entries(REVOKE_KEY).map(([k, label]) => [label, rel.readiness?.would_revoke?.[k] ?? 0]),
        ["제약", (rel.readiness?.blockers || []).join(" · ")]]) : empty("이용 관계 없음") }] : []),
    ]);
  },
  async "vendor-control"(el) {
    const fd = await ask({ title: `벤더 콘솔 확인 · ${el.dataset.name}`, confirm: "기록",
      fields: html`${field.select("console_state", "콘솔 상태", VENDOR_CONSOLE, "unknown")}
        ${field.text("allowed_actions", "허용 동작 (쉼표 구분)", 'maxlength="600"')}
        ${field.text("oauth_scopes", "OAuth 범위 (쉼표 구분)", 'maxlength="600"')}
        ${field.text("role_access", "역할 접근", 'maxlength="200"')}
        ${field.text("evidence_url", "근거 주소", 'maxlength="500"')}
        ${field.area("note", "메모", 'maxlength="500"')}` });
    if (!fd) return;
    const list = (k) => fd.get(k).split(",").map((s) => s.trim()).filter(Boolean);
    await api("/api/integrations/vendor-control", { method: "PUT", body: { key: el.dataset.key, console_state: fd.get("console_state"),
      allowed_actions: list("allowed_actions"), oauth_scopes: list("oauth_scopes"), role_access: fd.get("role_access").trim(),
      evidence_url: fd.get("evidence_url").trim(), note: fd.get("note").trim() } });
    toast("기록했습니다."); closeDrawer(); reload();
  },
  async "audit-verify"() {
    const r = await gw("audit/verify");
    lastVerify = { ...r, at: new Date().toISOString() };
    if (r.intact) toast(`무결성 정상 · ${r.checked}건`);
    else toast(`무결성 손상 · #${r.broken_at ?? "마지막"}: ${r.reason}`, true);
    reload();
  },
  async "audit-retention"(el) {
    const fd = await ask({ title: "보존 기간 변경", fields: field.text("days", "보존 일수", `type="number" required min="${el.dataset.floor}" step="1"`, el.dataset.days), confirm: "저장" });
    if (!fd) return;
    await gw("audit/retention", { method: "PUT", body: { days: Number(fd.get("days")), jurisdictions: JSON.parse(el.dataset.jurisdictions || "[]") } });
    toast("보존 기간을 저장했습니다.");
    reload();
  },
  async "vuln-scan-run"() {
    await gw("ops/vuln-scan/run", { method: "POST" });
    toast("취약점 점검을 시작했습니다. 잠시 뒤 새로 고치면 결과가 보입니다.");
  },
  async "exception-grant"(el) {
    if (await exceptionDialog({ user: el.dataset.user, server: el.dataset.server, tool: el.dataset.tool })) reload();
  },
  async "exception-revoke"(el) {
    const fd = await ask({ title: "예외 회수", confirm: "회수", danger: true, body: "이후 호출부터 기존 한도가 적용됩니다.",
      fields: field.area("reason", "회수 사유", 'required minlength="10" maxlength="1000"') });
    if (!fd) return;
    await gw(`policy/exceptions/${el.dataset.id}/revoke`, { method: "POST", body: { reason: String(fd.get("reason")) } });
    toast("예외를 회수했습니다.");
    reload();
  },
  async "alert-ack"(el) {
    const result = await gw("audit/alerts/ack", { method: "POST", body: { ids: el.dataset.ids.split(",").map(Number) } });
    toast(`경보 ${result.acknowledged}건을 확인했습니다.`);
    refreshAlertBell();
    reload();
  },
  async "alert-recipients"(el) {
    const fd = await ask({ title: "경보 수신처 설정", confirm: "저장", fields: html`
      <p class="small muted">웹훅 주소는 HTTPS만 사용할 수 있습니다. 주소를 비워 두면 저장된 주소를 유지합니다. 상위 연락처 이름을 비우면 상위 연락처를, 1차 담당자 이름을 비우면 수신처를 모두 삭제합니다. 저장하면 최근 24시간 안의 확인하지 않은 경보부터 이 수신처로 전달합니다.</p>
      ${field.text("primary_name", "1차 담당자 이름", 'maxlength="60"', el.dataset.primary)}
      ${field.text("primary_url", "1차 담당자 웹훅 주소", 'maxlength="500" placeholder="https://"')}
      ${field.text("secondary_name", "상위 연락처 이름", 'maxlength="60"', el.dataset.secondary)}
      ${field.text("secondary_url", "상위 연락처 웹훅 주소", 'maxlength="500" placeholder="https://"')}` });
    if (!fd) return;
    const entry = (key) => ({ name: fd.get(`${key}_name`).trim(), url: fd.get(`${key}_url`).trim() || null });
    const primary = entry("primary");
    await gw("ops/alert-recipients", { method: "PUT", body: primary.name
      ? { primary, secondary: entry("secondary").name ? entry("secondary") : null } : { primary: null, secondary: null } });
    toast(primary.name ? "경보 수신처를 저장했습니다." : "경보 수신처를 삭제했습니다.");
    reload();
  },
  async "alert-test"(el) {
    const result = await gw("ops/alert-recipients/test", { method: "POST", body: { tier: el.dataset.tier } });
    toast(result.ok ? "시험 경보를 전달했습니다." : `시험 경보를 전달하지 못했습니다. ${result.error}`, !result.ok);
    reload();
  },
  async "alerts-ack-all"() {
    const ids = loadedAlerts.filter((a) => !a.acked_at).map((a) => Number(a.id)).slice(0, 500);
    if (ids.length) await gw("audit/alerts/ack", { method: "POST", body: { ids } });
    refreshAlertBell();
    reload();
  },
  async approve(el) {
    const a = approvalRows.find((row) => row.id === el.dataset.id);
    if (!a?.pending || (a.own && !viewer.solo_approval)) return;
    let r;
    if (a?.explanation) {
      const b = await gw(`approvals/${a.id}/evidence`);
      const fd = await ask({ title: "중대 영향 호출 승인", fields: html`${impactExplanation(b.explanation)}${APPROVAL_WINDOW_FIELD()}`,
        confirm: "범위 확인 및 승인" });
      if (!fd) return;
      r = await gw(`approvals/${a.id}/approve`, { method: "POST", body: { evidence_sha256: b.evidence_sha256, reason: "scope_confirmed",
        window_minutes: Number(fd.get("window_minutes") ?? 30) } });
    } else {
      const fd = await ask({ title: "호출 승인", fields: html`${kv([["도구", `${a.server_id}.${a.tool}`], ["승인 사유", a.reason || "—"]])}${APPROVAL_WINDOW_FIELD()}`,
        confirm: "승인" });
      if (!fd) return;
      r = await api(`/approvals/${el.dataset.id}/approve`, { method: "POST", body: { window_minutes: Number(fd.get("window_minutes") ?? 30) } });
    }
    toast(`승인했습니다 · ${r.window_minutes ? `${r.window_minutes}분 동안` : "1회"} 사용할 수 있습니다`);
    reload(); refreshBadges();
  },
  async "intent-resolve"(el) {
    const executed = el.dataset.outcome === "executed";
    const fd = await ask({ title: executed ? "실행됨으로 기록" : "실행 안 됨으로 기록", fields: field.area("note", "확인 내용", 'maxlength="500"'), confirm: "기록" });
    if (!fd) return;
    await gw(`dispatch-intents/${el.dataset.id}/resolve`, { method: "POST", body: { outcome: el.dataset.outcome, note: fd.get("note") } });
    toast("기록했습니다."); reload();
  },
  async reject(el) {
    const a = approvalRows.find((row) => row.id === el.dataset.id);
    if (!a?.pending) return;
    if (a?.explanation) {
      const b = await gw(`approvals/${a.id}/evidence`);
      if (!await ask({ title: "중대 영향 호출 거부", fields: impactExplanation(b.explanation), confirm: "요청 부적합 · 거부", danger: true })) return;
      await gw(`approvals/${a.id}/reject`, { method: "POST", body: { note: "request_inappropriate", evidence_sha256: b.evidence_sha256 } });
      toast("거부했습니다."); reload(); refreshBadges(); return;
    }
    const fd = await ask({ title: "승인 요청 거부", fields: field.area("note", "사유", 'required maxlength="500"'), confirm: "거부", danger: true });
    if (!fd) return;
    await api(`/approvals/${el.dataset.id}/reject`, { method: "POST", body: { note: fd.get("note") } });
    toast("거부했습니다."); reload(); refreshBadges();
  },
  async "approval-revoke"(el) {
    const b = await gw(`approvals/${el.dataset.id}/evidence`);
    if (!await ask({ title: "승인 번복", fields: impactExplanation(b.explanation), confirm: "승인 판단 변경 · 번복", danger: true })) return;
    await gw(`approvals/${el.dataset.id}/revoke`, { method: "POST", body: { evidence_sha256: b.evidence_sha256 } });
    toast("번복을 기록했습니다."); reload();
  },
  async "approval-close"(el) {
    if (!await ask({ title: "승인 종료", body: "남은 사용 기간을 지금 끝냅니다. 이후 호출은 다시 승인을 받아야 합니다.", confirm: "종료", danger: true })) return;
    await gw(`approvals/${el.dataset.id}/revoke`, { method: "POST" });
    toast("승인을 종료했습니다."); reload();
  },
  async "approval-export"(el) {
    const b = await gw(`approvals/${el.dataset.id}/evidence`);
    const url = URL.createObjectURL(new Blob([JSON.stringify(b, null, 2)], { type: "application/json" }));
    Object.assign(document.createElement("a"), { href: url, download: `mint-decision-${el.dataset.id}.json` }).click();
    URL.revokeObjectURL(url);
  },
  async "catalog-refresh"() {
    const { results } = await gw("catalog/refresh", { method: "POST" });
    const drift = Object.values(results || {}).filter((status) => status !== "READY").length;
    toast(drift ? `계약 변경 서버 ${drift}개` : "모든 서버 계약 일치", Boolean(drift));
    reload();
  },
  async "server-check"(el) {
    const r = await gw(`registry/${encodeURIComponent(el.dataset.id)}/check`, { method: "POST" });
    if (r.state === "healthy") toast(`연결 정상 · ${r.advertised_name || r.server_id} ${r.version} · ${Math.round(r.latency_ms)}ms`);
    else if (r.state === "retired") toast("폐기된 서버는 확인하지 않습니다.");
    else toast(`연결 실패 · ${r.error}`, true);
  },
  async "approve-contract"(el) {
    const fd = await ask({ title: "계약 변경 승인", fields: field.area("note", "검토 내용", 'required minlength="5" maxlength="500"'), confirm: "승인본 갱신" });
    if (!fd) return;
    await gw(`registry/${el.dataset.id}/approve-contract`, { method: "POST", body: { note: fd.get("note") } });
    toast("승인본을 갱신했습니다."); reload();
  },
  async "approve-baseline"(el) {
    const fd = await ask({ title: "서버 판본·보안 설정 변경 승인", fields: field.area("note", "검토 내용", 'required minlength="5" maxlength="500"'), confirm: "변경 승인" });
    if (!fd) return;
    await gw(`registry/${el.dataset.id}/approve-baseline`, { method: "POST", body: { note: fd.get("note") } });
    toast("변경을 승인했습니다."); reload();
  },
  async "account-status"(el) {
    const fd = await ask({ title: `${el.dataset.name} 계정 상태`,
      fields: html`<fieldset><legend>상태</legend>${Object.entries({ active: "사용", disabled: "중지", locked: "잠김" }).map(([value, label]) =>
        html`<label class="check"><input type="radio" name="status" value="${value}" ${value === el.dataset.status ? raw("checked") : ""} required />${label}</label>`)}</fieldset>
        ${field.text("note", "메모", 'maxlength="300"')}` });
    if (!fd) return;
    const r = await api(`/api/accounts/${el.dataset.id}/status`, { method: "PUT", body: { status: fd.get("status"), note: fd.get("note") || "" } });
    await reload();
    toast(r.message);
  },
  async "account-stop"(el) {
    const { accounts } = await api("/api/accounts");
    const a = accounts.find((account) => account.token === el.dataset.principal);
    if (!a || a.user_id === viewer.user_id || !["employee", "partner"].includes(a.role)) {
      toast("이 호출의 사용자 계정을 확인할 수 없습니다.", true); return;
    }
    if (a.status !== "active") { toast("이미 사용할 수 없는 계정입니다."); return; }
    const fd = await ask({ title: `${a.display_name || a.user_id} 계정 중지`,
      body: "이 사용자의 로그인과 모든 MCP 이용이 중지됩니다.",
      fields: html`${kv([["사용자", a.user_id], ["호출", `#${el.dataset.decision}`]])}
        ${field.text("note", "메모 (선택)", 'maxlength="240"')}`, confirm: "계정 중지", danger: true });
    if (!fd) return;
    const r = await api(`/api/accounts/${encodeURIComponent(a.user_id)}/status`, { method: "PUT", body: {
      status: "disabled", note: fd.get("note").trim(), decision_id: Number(el.dataset.decision) } });
    el.hidden = true;
    toast(r.message);
  },
  async "account-rename"(el) {
    const fd = await ask({ title: `${el.dataset.name} 아이디 변경`,
      fields: field.text("user_id", "새 아이디", 'required minlength="3" maxlength="32" pattern="[a-z][a-z0-9]*(?:[._\\-][a-z0-9]+)*" autocomplete="off"', el.dataset.id),
      confirm: "변경" });
    if (!fd) return;
    const r = await api(`/api/accounts/${encodeURIComponent(el.dataset.id)}/name`, { method: "PUT", body: { user_id: fd.get("user_id").trim().toLowerCase() } });
    await reload();
    toast(r.message);
  },
  async "account-password"(el) {
    const min = el.dataset.role === "admin" ? 12 : 8;
    const fd = await ask({ title: `${el.dataset.name} 비밀번호 재설정`,
      fields: html`${field.text("new_password", "새 비밀번호", `type="password" required minlength="${min}" maxlength="150" autocomplete="new-password"`)}
        ${field.text("confirm_password", "새 비밀번호 확인", `type="password" required minlength="${min}" maxlength="150" autocomplete="new-password"`)}`,
      confirm: "변경" });
    if (!fd) return;
    if (fd.get("new_password") !== fd.get("confirm_password")) { toast("새 비밀번호가 서로 다릅니다.", true); return; }
    const r = await api(`/api/accounts/${encodeURIComponent(el.dataset.id)}/password`, { method: "PUT", body: { new_password: fd.get("new_password") } });
    toast(r.message);
  },
  async password() {
    const min = viewer.admin ? 12 : 8;
    const fd = await ask({ title: "비밀번호 변경",
      fields: html`${field.text("current_password", "현재 비밀번호", 'type="password" required maxlength="150" autocomplete="current-password"')}
        ${field.text("new_password", "새 비밀번호", `type="password" required minlength="${min}" maxlength="150" autocomplete="new-password"`)}
        ${field.text("confirm_password", "새 비밀번호 확인", `type="password" required minlength="${min}" maxlength="150" autocomplete="new-password"`)}`,
      confirm: "변경" });
    if (!fd) return;
    if (fd.get("new_password") !== fd.get("confirm_password")) { toast("새 비밀번호가 서로 다릅니다.", true); return; }
    const r = await api("/auth/password", { method: "POST", body: { current_password: fd.get("current_password"), new_password: fd.get("new_password") } });
    toast(r.message);
  },
  async "suspend-open"(el) {
    const { servers } = await gw("registry");
    const fd = await ask({ title: `${el.dataset.name} · MCP 이용 중지`,
      fields: html`${field.select("server_id", "서버", Object.fromEntries(servers.map((s) => [s.id, s.display_name || s.id])))}
        ${field.text("reason", "사유", 'required minlength="4" maxlength="500"', "관리자 수동 중지")}`,
      confirm: "이용 중지", danger: true });
    if (!fd) return;
    await gw("suspensions", { method: "POST", body: { user_token: el.dataset.token, server_id: fd.get("server_id"), reason: fd.get("reason").trim() } });
    toast("이용을 중지했습니다."); reload();
  },
  async "suspend-resume"(el) {
    const fd = await ask({ title: `${el.dataset.name} · ${el.dataset.server} 이용 재개`,
      fields: field.text("note", "메모", 'required minlength="4" maxlength="500"', "중지 해소"), confirm: "재개" });
    if (!fd) return;
    await gw(`suspensions/${encodeURIComponent(el.dataset.id)}/resume`, { method: "POST", body: { note: fd.get("note").trim() } });
    toast("이용을 재개했습니다."); reload();
  },
  async "suspend-all"(el) {
    const fd = await ask({ title: `${el.dataset.name} · 전체 MCP 이용 중지`,
      fields: field.text("reason", "사유", 'required minlength="4" maxlength="500"', "관리자 수동 중지"),
      confirm: "전체 중지", danger: true });
    if (!fd) return;
    const r = await gw("user-suspensions/stop-all", { method: "POST", body: { user_token: el.dataset.token, reason: fd.get("reason").trim() } });
    toast(`중지 ${r.suspended.length}건 · 건너뜀 ${r.skipped.length}건 · 실패 ${r.failed.length}건`, r.failed.length > 0);
    reload();
  },
  async "resume-all"(el) {
    const fd = await ask({ title: `${el.dataset.name} · 전체 MCP 이용 재개`,
      fields: field.text("note", "메모", 'required minlength="4" maxlength="500"', "중지 해소"), confirm: "전체 재개" });
    if (!fd) return;
    const r = await gw("user-suspensions/resume-all", { method: "POST", body: { user_token: el.dataset.token, note: fd.get("note").trim() } });
    toast(`재개 ${r.resumed.length}건 · 건너뜀 ${r.skipped.length}건 · 실패 ${r.failed.length}건`, r.failed.length > 0);
    reload();
  },
  async "account-delete"(el) {
    const fd = await ask({ title: `${el.dataset.name} 계정 삭제`,
      body: "로그인과 사내 저장소 접근이 즉시 차단됩니다.", confirm: "계정 삭제", danger: true });
    if (!fd) return;
    const r = await api(`/api/accounts/${encodeURIComponent(el.dataset.id)}`, { method: "DELETE" });
    await reload();
    toast(r.message);
  },
  async "account-restore"(el) {
    const fd = await ask({ title: `${el.dataset.name} 계정 복구`,
      body: "이전 엔드포인트와 동의는 복구되지 않습니다.", confirm: "계정 복구" });
    if (!fd) return;
    const r = await api(`/api/accounts/${encodeURIComponent(el.dataset.id)}/restore`, { method: "POST" });
    await reload();
    toast(r.message);
  },
  async "signup-approve"(el) {
    await loadOrgUnits();
    const fd = await ask({ title: `가입 승인${el.dataset.name ? ` · ${el.dataset.name}` : ""}`, confirm: "승인",
      fields: field.select("org_unit_id", "조직", orgOptions("지정 안 함"), orgUnitList[0]?.id || "") });
    if (!fd) return;
    const r = await api(`/api/signup-requests/${el.dataset.id}/approve`, { method: "POST", body: { org_unit_id: fd.get("org_unit_id") || null } });
    toast(r.message); reload();
  },
  async "account-org"(el) {
    await loadOrgUnits();
    const fd = await ask({ title: `${el.dataset.name} · 조직 변경`, confirm: "변경",
      fields: field.select("org_unit_id", "조직", orgOptions("미지정"), el.dataset.org || "") });
    if (!fd) return;
    const r = await api(`/api/accounts/${encodeURIComponent(el.dataset.id)}/org-unit`, { method: "PUT", body: { org_unit_id: fd.get("org_unit_id") || null } });
    closeDrawer(); toast(orgMoveText(r), Boolean(r.propagation?.error)); reload();
  },
  async "org-create"() {
    const fd = await ask({ title: "조직 추가", confirm: "추가", fields: field.text("name", "조직 이름", 'required minlength="2" maxlength="80"') });
    if (!fd) return;
    const unit = await api("/api/org-units", { method: "POST", body: { name: String(fd.get("name")).trim() } });
    toast(`${unit.name} 조직을 추가했습니다.`);
    await reload();
    showOrg(unit.id);
  },
  "org-unit": (el) => showOrg(el.dataset.id),
  async "org-rename"(el) {
    const fd = await ask({ title: "조직 이름 변경", confirm: "변경", fields: field.text("name", "조직 이름", 'required minlength="2" maxlength="80"', el.dataset.name) });
    if (!fd) return;
    const r = await api(`/api/org-units/${el.dataset.id}`, { method: "PUT", body: { name: String(fd.get("name")).trim() } });
    toast(r.propagation?.error ? "조직 이름을 변경했습니다 · 권한 반영 대기" : "조직 이름을 변경했습니다.", Boolean(r.propagation?.error));
    await reload(); showOrg(el.dataset.id);
  },
  async "org-retire"(el) {
    if (!await ask({ title: `${el.dataset.name} 조직 삭제`, confirm: "삭제", danger: true })) return;
    await api(`/api/org-units/${el.dataset.id}`, { method: "DELETE" });
    closeDrawer(); toast("조직을 삭제했습니다."); reload();
  },
  async "org-add-members"(el) {
    const others = peopleList.filter((a) => a.state !== "deleted" && a.user_id !== "root" && a.org_unit_id !== el.dataset.id);
    const fd = await ask({ title: `${el.dataset.name} · 구성원 추가`, confirm: "추가", fields: others.length
      ? html`<div class="check-list" data-filterable>${others.map((a) => html`<label class="check"><input type="checkbox" name="user_id" value="${a.user_id}" />${a.display_name}<span class="muted small">${a.user_id} · ${a.department || "미지정"}</span></label>`)}</div>`
      : empty("추가할 사용자 없음") });
    if (!fd) return;
    const ids = fd.getAll("user_id").map(String);
    if (!ids.length) return;
    const r = await api(`/api/org-units/${el.dataset.id}/members`, { method: "POST", body: { user_ids: ids } });
    toast(orgMoveText(r), Boolean(r.propagation?.error)); await reload(); showOrg(el.dataset.id);
  },
  async "org-move-members"(el) {
    const box = el.closest("[data-org-detail]");
    const ids = [...box.querySelectorAll("input[name=member]:checked")].map((i) => i.value);
    if (!ids.length) { toast("구성원을 고르세요.", true); return; }
    await loadOrgUnits();
    const fd = await ask({ title: `구성원 ${ids.length}명 이동`, confirm: "이동",
      fields: field.select("org_unit_id", "이동할 조직", Object.fromEntries(Object.entries(orgOptions("미지정")).filter(([k]) => k !== box.dataset.orgDetail))) });
    if (!fd) return;
    const target = fd.get("org_unit_id");
    const r = target ? await api(`/api/org-units/${target}/members`, { method: "POST", body: { user_ids: ids } })
      : await Promise.all(ids.map((id) => api(`/api/accounts/${encodeURIComponent(id)}/org-unit`, { method: "PUT", body: { org_unit_id: null } })))
        .then((all) => ({ moved: all.flatMap((x) => x.moved), propagation: all.find((x) => x.propagation?.error)?.propagation || {} }));
    toast(orgMoveText(r), Boolean(r.propagation?.error)); await reload(); showOrg(box.dataset.orgDetail);
  },
  async "org-suspend"(el) {
    const box = el.closest("[data-org-detail]");
    const ids = [...box.querySelectorAll("input[name=server]:checked")].map((i) => i.value);
    if (!ids.length) { toast("서버를 고르세요.", true); return; }
    const fd = await ask({ title: `${el.dataset.name} · MCP 이용 중지 ${ids.length}건`, confirm: "이용 중지", danger: true,
      fields: field.text("reason", "사유", 'required minlength="4" maxlength="500"', "조직 이용 중지") });
    if (!fd) return;
    const r = await gw("org-suspensions", { method: "POST", body: { org_id: box.dataset.orgDetail, server_ids: ids, reason: fd.get("reason").trim() } });
    const unclosed = r.suspended.reduce((n, x) => n + (x.sessions_unclosed || []).length, 0);
    toast(`중지 ${r.suspended.length}건 · 건너뜀 ${r.skipped.length}건 · 실패 ${r.failed.length}건${unclosed ? ` · 세션 종료 대기 ${unclosed}건` : ""}`,
      r.failed.length > 0 || unclosed > 0);
    await reload(); showOrg(box.dataset.orgDetail, "servers");
  },
  "access-toggle"(el) {
    const s = accessData?.servers.find((x) => x.server_id === el.dataset.server);
    if (!s) return;
    const row = accessRow(s);
    const ids = row.basis === "org" ? row.org_ids : [];
    stageAccess(s, { basis: "org", org_ids: ids.includes(el.dataset.org) ? ids.filter((id) => id !== el.dataset.org) : [...ids, el.dataset.org] });
  },
  "access-range"(el) {
    const s = accessData?.servers.find((x) => x.server_id === el.dataset.server);
    if (!s) return;
    stageAccess(s, accessRow(s).basis === "all" ? { basis: "org", org_ids: s.basis === "org" ? s.org_ids : [] } : { basis: "all", org_ids: [] });
  },
  "access-cancel"() { accessDraft = new Map(); redrawAccess(); },
  async "access-save"() {
    const changes = [...accessDraft].map(([id, row]) => ({ s: accessData.servers.find((x) => x.server_id === id), row }));
    const empty_ = changes.filter((c) => c.row.basis === "org" && !c.row.org_ids.length);
    if (empty_.length) { toast(`조직을 하나 이상 고르세요 · ${empty_.map((c) => c.s.display_name).join(", ")}`, true); return; }
    if (!await ask({ title: `MCP 사용 범위 변경 ${changes.length}건`, confirm: "저장", fields: html`<table class="data"><thead><tr><th>MCP</th><th>변경 전</th><th>변경 후</th></tr></thead><tbody>
      ${changes.map((c) => html`<tr><td><b>${c.s.display_name}</b></td><td class="small">${accessLabel(c.s, c.s)}</td><td class="small">${accessLabel(c.s, c.row)}</td></tr>`)}</tbody></table>` })) return;
    const failed = [];
    for (const c of changes) {
      const error = await saveAudience(c.s.server_id, c.row);
      if (error) failed.push(c.s.display_name);
    }
    toast(failed.length ? `변경 ${changes.length - failed.length}건 · 실패 ${failed.length}건 · ${failed.join(", ")}` : `변경 ${changes.length}건`, failed.length > 0);
    await reload();
  },
  async "org-grant"(el) {
    const box = el.closest("[data-org-detail]");
    const id = box.dataset.orgDetail;
    const servers = (await api(`/api/org-units/${id}/servers`)).servers.filter((x) => x.basis === "other-org" || x.basis === "people");
    const fd = await ask({ title: `${el.dataset.name} · MCP 허용`, confirm: "허용", fields: servers.length
      ? html`<div class="check-list" data-filterable>${servers.map((x) => html`<label class="check"><input type="checkbox" name="server_id" value="${x.server_id}" />${x.display_name}
          <span class="muted small">${x.basis === "people" ? `개인 지정${x.people ? ` ${x.people}명` : ""} → 조직 지정` : `조직 지정 · ${(x.orgs || []).join(", ")}`}</span></label>`)}</div>`
      : empty("허용할 MCP 없음") });
    if (!fd) return;
    const picked = fd.getAll("server_id").map(String);
    if (!picked.length) return;
    const failed = [];
    for (const serverId of picked) {
      const x = servers.find((row) => row.server_id === serverId);
      const error = await saveAudience(serverId, { basis: "org", org_ids: [...new Set([...(x.basis === "people" ? [] : x.org_ids), id])] });
      if (error) failed.push(x.display_name);
    }
    toast(failed.length ? `허용 ${picked.length - failed.length}건 · 실패 ${failed.length}건 · ${failed.join(", ")}` : `허용 ${picked.length}건`, failed.length > 0);
    await reload(); showOrg(id, "servers");
  },
  async "org-revoke"(el) {
    const box = el.closest("[data-org-detail]");
    const id = box.dataset.orgDetail;
    const ids = [...box.querySelectorAll("input[name=server]:checked")].map((i) => i.value);
    if (!ids.length) { toast("서버를 고르세요.", true); return; }
    const servers = (await api(`/api/org-units/${id}/servers`)).servers.filter((x) => ids.includes(x.server_id));
    const own = servers.filter((x) => x.basis === "org" && x.org_ids.length > 1);
    const kept = servers.filter((x) => !own.includes(x));
    if (!own.length) { toast("조직 지정으로 다른 조직과 함께 허용된 MCP만 해제할 수 있습니다.", true); return; }
    if (!await ask({ title: `${el.dataset.name} · 허용 해제 ${own.length}건`, confirm: "허용 해제", danger: true,
      fields: html`<ul class="plain">${own.map((x) => html`<li>${x.display_name}</li>`)}</ul>${kept.length ? html`<p class="small muted">제외 ${kept.map((x) => x.display_name).join(", ")}</p>` : ""}` })) return;
    const failed = [];
    for (const x of own) {
      const error = await saveAudience(x.server_id, { basis: "org", org_ids: x.org_ids.filter((org) => org !== id) });
      if (error) failed.push(x.display_name);
    }
    toast(failed.length ? `해제 ${own.length - failed.length}건 · 실패 ${failed.length}건` : `해제 ${own.length}건`, failed.length > 0);
    await reload(); showOrg(id, "servers");
  },
  async "org-resume"(el) {
    const fd = await ask({ title: `${el.dataset.name} · 이용 재개`, confirm: "재개",
      fields: field.text("note", "메모", 'required minlength="4" maxlength="500"', "중지 해소") });
    if (!fd) return;
    const servers = (el.dataset.servers || el.dataset.server || "").split(",").filter(Boolean);
    if (!servers.length) return;
    const r = { resumed: [], failed: [] };
    for (let i = 0; i < servers.length; i += 100) {
      const part = await gw("org-suspensions/resume", { method: "POST", body: { org_id: el.dataset.org, server_ids: servers.slice(i, i + 100), note: fd.get("note").trim() } });
      r.resumed.push(...part.resumed); r.failed.push(...part.failed);
    }
    toast(`재개 ${r.resumed.length}건 · 실패 ${r.failed.length}건`, r.failed.length > 0);
    await reload(); if (el.closest("[data-org-detail]")) showOrg(el.dataset.org, "servers");
  },
  async "signup-reject"(el) {
    await api(`/api/signup-requests/${el.dataset.id}/reject`, { method: "POST" });
    toast("가입 신청을 거부했습니다."); reload();
  },
  "pc-kit"() {
    const kit = viewer.kit;
    const preferred = preferredKitPlatform();
    const os = (kit.platforms || []).includes(preferred) ? preferred : (kit.platforms || [])[0];
    openDrawer("내 PC 연결", html`<div data-kit>${kitView(kit, os)}</div>`);
  },
  "pc-kit-os"(el) {
    el.closest("[data-kit]").innerHTML = String(kitView(viewer.kit, el.dataset.os));
  },
  async "pc-kit-download"(el) {
    const label = el.textContent;
    el.disabled = true;
    el.textContent = "준비 중…";
    try {
      const os = el.dataset.os || "linux";
      const query = os === "macos" ? "&delivery=command" : "&packaging=oneclick";
      const action = `/api/pc-kit?platform=${encodeURIComponent(os)}${query}`;
      const response = await fetch(`${action}&issue_ticket=true`,
        { method: "POST", headers: { authorization: `Bearer ${token}` } })
        .catch(() => { throw new Error("설치 파일을 받지 못했습니다."); });
      if (!response.ok) {
        const r = await response.json().catch(() => ({}));
        throw new Error(detailText(r.detail) || "설치 파일을 받지 못했습니다.");
      }
      const result = await response.json().catch(() => ({}));
      if (!/^[A-Za-z0-9_-]{43}$/.test(result.ticket || "")) throw new Error("설치 파일을 받지 못했습니다.");
      let frame = document.getElementById("pc-kit-download-frame");
      if (!frame) {
        frame = document.createElement("iframe");
        frame.id = frame.name = "pc-kit-download-frame";
        frame.hidden = true;
        document.body.append(frame);
      }
      const form = document.createElement("form");
      form.method = "POST"; form.action = action; form.target = frame.name;
      form.enctype = "application/x-www-form-urlencoded"; form.hidden = true;
      const input = document.createElement("input");
      input.type = "hidden"; input.name = "ticket"; input.value = result.ticket;
      form.append(input); document.body.append(form);
      try { form.submit(); } finally { form.remove(); }
      toast("다운로드를 시작했습니다.");
    } finally {
      el.textContent = label;
      el.disabled = false;
    }
  },
  async "allow-current-account"(el) {
    const result = await gw("endpoint/registration/allow-current-account", { method: "POST" });
    if (result.registration_restricted === false) {
      el.closest("[data-registration-restriction]")?.remove();
      toast("신규 PC 등록 허용됨");
    }
    reload();
  },
  async "device-activate"(el) {
    const fd = await ask({ title: `엔드포인트 활성화 · ${el.dataset.id}`,
      fields: field.area("note", "확인 내용", 'required minlength="20" maxlength="1000"'), confirm: "활성화" });
    if (!fd) return;
    await gw(`endpoint/devices/${encodeURIComponent(el.dataset.id)}/activate`, { method: "POST", body: { policy_hash: el.dataset.hash, note: fd.get("note") } });
    toast("엔드포인트를 활성화했습니다."); reload();
  },
  async "device-issue"() {
    const owners = Object.fromEntries([["", "지정 안 함"], ...peopleAccounts.filter((a) => a.status === "active")
      .map((a) => [a.token, `${a.display_name} · ${a.department || ROLE[a.role] || a.role}`])]);
    const fd = await ask({ title: "엔드포인트 등록",
      fields: html`${field.text("endpoint_id", "엔드포인트 ID", 'required minlength="3" maxlength="120" pattern="[A-Za-z0-9._\\-]+" placeholder="laptop-001"')}
        ${field.text("hostname", "호스트명", 'required maxlength="200"')}
        ${field.select("platform", "플랫폼", { windows: "Windows", linux: "Linux", macos: "macOS", unknown: "기타" }, "linux")}
        ${field.select("owner_token", "사용자", owners)}
        <fieldset><legend>수집 항목</legend>
          <label class="check"><input type="checkbox" name="scopes" value="inventory" checked /> MCP 설정</label>
          <label class="check"><input type="checkbox" name="scopes" value="enforcement" /> 엔드포인트 감시 기록</label>
          <label class="check"><input type="checkbox" name="scopes" value="netscan" /> 내부망 MCP 탐색</label></fieldset>`,
      confirm: "등록" });
    if (!fd) return;
    const scopes = fd.getAll("scopes");
    if (!scopes.length) { toast("수집 항목을 하나 이상 선택하세요.", true); return; }
    const r = await gw("endpoint/devices", { method: "POST", body: {
      endpoint_id: fd.get("endpoint_id").trim(), hostname: fd.get("hostname").trim(), platform: fd.get("platform"),
      owner_token: fd.get("owner_token") || null, scopes } });
    await reload();
    lastDocument = r.enrollment_key;
    openDrawer("엔드포인트 등록 키", html`<p class="note warn">이 키는 다시 표시되지 않습니다.</p>
      ${kv([["엔드포인트", html`<code>${r.endpoint_id}</code>`], ["수집 항목", r.scopes.map((s) => ({ inventory: "MCP 설정", enforcement: "엔드포인트 감시 기록", netscan: "내부망 MCP 탐색" })[s] || s).join(", ")], ["등록 키", html`<code>${r.enrollment_key}</code>`]])}
      <div class="row-actions"><button class="btn sm primary" type="button" data-act="copy-doc">키 복사</button></div>`);
  },
  async "device-revoke"(el) {
    const fd = await ask({ title: `엔드포인트 등록 해제 · ${el.dataset.id}`, confirm: "해제", danger: true });
    if (!fd) return;
    await gw(`endpoint/devices/${encodeURIComponent(el.dataset.id)}`, { method: "DELETE" });
    toast("등록을 해제했습니다."); reload();
  },
  async "intake-queue"(el) {
    const r = await api(`/api/mcp-requests/${el.dataset.id}/queue-validation`, { method: "POST" });
    toast(r.message); reload();
  },
  async "available-mcp"(el) {
    const { servers } = await api("/api/approved-mcp");
    const server = servers.find((s) => s.server_id === el.dataset.id);
    if (!server) { toast("현재 사용할 수 없는 MCP입니다.", true); return; }
    showAvailableMcp(server);
  },
  async "available-mcp-copy"(el) {
    const { servers } = await api("/api/approved-mcp");
    const server = servers.find((s) => s.server_id === el.dataset.id);
    const address = server ? approvedMcpAddress(server) : "";
    if (!address) { toast("현재 사용할 수 없는 MCP입니다.", true); return; }
    await navigator.clipboard.writeText(address);
    toast("MCP 주소를 복사했습니다.");
  },
  async "mcp-source-download"(el) {
    const response = await fetch(`/api/approved-mcp/${encodeURIComponent(el.dataset.id)}/source?commit=${encodeURIComponent(el.dataset.commit)}`,
      { headers: { authorization: `Bearer ${token}` } });
    if (!response.ok) {
      if (response.status === 401) { localStorage.removeItem(TOKEN_KEY); location.replace("/login"); }
      const body = await response.json().catch(() => ({}));
      throw new Error(detailText(body.detail) || `다운로드하지 못했습니다 (${response.status}).`);
    }
    const url = URL.createObjectURL(await response.blob());
    Object.assign(document.createElement("a"), { href: url, download: `${el.dataset.id}-${el.dataset.commit.slice(0, 12)}.zip` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  async "intake-download"(el) {
    const response = await fetch(`/api/mcp-requests/${el.dataset.id}/artifacts/${encodeURIComponent(el.dataset.kind)}`,
      { headers: { authorization: `Bearer ${token}` } });
    if (!response.ok) {
      if (response.status === 401) { localStorage.removeItem(TOKEN_KEY); location.replace("/login"); }
      const body = await response.json().catch(() => ({}));
      throw new Error(detailText(body.detail) || `다운로드하지 못했습니다 (${response.status}).`);
    }
    const url = URL.createObjectURL(await response.blob());
    Object.assign(document.createElement("a"), { href: url, download: el.dataset.name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  async "registry-export"(el) {
    const format = el.dataset.format;
    const response = await fetch(`/gw/registry/export?format=${encodeURIComponent(format)}`, { headers: { authorization: `Bearer ${token}` } });
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(detailText(body.detail) || `등록부를 내보내지 못했습니다 (${response.status}).`);
    }
    const blob = await response.blob(), url = URL.createObjectURL(blob);
    Object.assign(document.createElement("a"), { href: url, download: `mint-registry.${format}` }).click();
    toast(`등록부 SHA-256 · ${response.headers.get("X-Registry-SHA256") || "—"}`);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  async "intake-terms"(el) {
    const fd = await ask({ title: `종료 조건 확인 · ${el.dataset.name}`,
      fields: html`<fieldset><legend>제공자가 약속한 항목</legend>
          ${Object.entries(EXIT_TERMS).map(([k, label]) => html`<label class="check"><input type="checkbox" name="${k}" /> ${label}</label>`)}</fieldset>
        ${field.text("evidence_url", "근거 문서 (HTTPS)", 'type="url" required pattern="https://.+" maxlength="500"')}
        ${field.area("note", "확인 내용", 'required minlength="10" maxlength="1000"')}`,
      confirm: "기록" });
    if (!fd) return;
    const body = { evidence_url: fd.get("evidence_url").trim(), note: fd.get("note").trim() };
    for (const k of Object.keys(EXIT_TERMS)) body[k] = fd.get(k) === "on";
    const r = await api(`/api/mcp-requests/${el.dataset.id}/exit-terms`, { method: "PUT", body });
    toast(r.message); reload();
  },
  async "intake-reputation"() { await ACTIONS.tab($("#p-tab-reputation")); },
  async "intake-audience"() {
    await ACTIONS.tab($("#p-tab-scope"));
    const box = [...document.querySelectorAll("#intake-approve details.intake-options")].find((d) => d.querySelector("[data-audience]"));
    if (box) { box.open = true; box.querySelector("[data-audience]").focus(); }
  },
  async "intake-source-approve"(el) {
    const form = $("#source-approve"), fd = form && new FormData(form);
    const body = fd ? { ...audienceBody(fd), blocked_tools: fd.getAll("blocked_tools") } : null;
    const r = await api(`/api/mcp-requests/${el.dataset.id}/source-approve`, { method: "POST", ...(body ? { body } : {}) });
    toast(r.message);
    route();
  },
  async "intake-confirm"(el) {
    const ctx = intakeApproval, form = $("#intake-approve");
    if (!ctx || ctx.id !== el.dataset.id || !form) return;
    const fd = new FormData(form), out = ctx.out, scope = out.pending?.scope;
    const validDays = fd.get("valid_days"), audience = fd.get("audience");
    if (!scope && (!Object.hasOwn(VALIDITY, validDays) || !Object.hasOwn(AUDIENCE, audience))) {
      toast("사용 기한과 사용 대상을 확인한 뒤 다시 승인하세요.", true);
      return;
    }
    const selected = scope?.tools || Object.keys(out.proposal.tools);
    const critical = String(fd.get("critical_reason") || "").trim(), accepted = String(fd.get("risk_reason") || "").trim();
    const tooShort = (reason) => (!viewer.solo_approval || reason) && reason.length < 10;
    const missing = !scope && out.gate.critical?.count && tooShort(critical) ? "critical_reason"
      : out.proposal.risk.tier === "very_high" && tooShort(accepted) ? "risk_reason" : null;
    if (missing) {
      await ACTIONS.tab($("#p-tab-scope"));
      form.querySelector(`[name="${missing}"]`)?.focus();
      toast("수용 사유를 10자 이상 입력하세요.", true);
      return;
    }
    const actions = scope ? scope.actions || {} : Object.fromEntries(selected.map((name) => [name, fd.get(`action_${name}`)])
      .filter(([name, action]) => action && action !== out.proposal.tools[name]));
    const destinations = scope ? scope.destinations || {} : Object.fromEntries(selected
      .filter((name) => (out.proposal.address_tools || []).includes(name)).map((name) => [name, hostList(fd.get(`destinations_${name}`))]));
    const assurance = scope?.supplier_assurance || Object.fromEntries(Object.keys(ASSURANCE_LABELS).map((key) => [key, given(out.proposal.supplier_assurance, key)])
      .filter(([, value]) => typeof value === "string"));
    const result = await api(`/api/mcp-requests/${ctx.id}/approve-and-register`, { method: "POST", body: {
      blocked_tools: scope ? scope.blocked_tools || [] : fd.getAll("blocked_tools"),
      proposal_sha256: out.proposal_sha256, valid_days: scope?.valid_days ?? Number(validDays),
      critical_reason: critical, risk_reason: accepted, supplier_assurance: assurance, actions, destinations,
      ...(scope ? { audience: scope.audience || "all", audience_users: scope.audience_users || [], audience_org_ids: scope.audience_org_ids || [],
        audience_departments: scope.audience_org_ids?.length ? [] : scope.audience_departments || [] } : audienceBody(fd)) } });
    toast(result.message);
    refreshBadges();
    if (result.pending) route(); else location.hash = `#/servers/${encodeURIComponent(out.proposal.server_id)}`;
  },
  async "server-suspend"(el) {
    const fd = await ask({ title: `긴급 중지 · ${el.dataset.name}`, body: "이 서버의 호출이 즉시 차단됩니다.", fields: field.text("reason", "사유 (선택)", 'maxlength="500"'),
      confirm: "중지", danger: true });
    if (!fd) return;
    await gw(`ops/servers/${encodeURIComponent(el.dataset.id)}/suspend`, { method: "POST", body: { reason: fd.get("reason").trim() } });
    closeDrawer(); toast("서버를 중지했습니다."); reload();
  },
  async "tool-block"(el) {
    const blocked = el.dataset.blocked === "1";
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tools/${encodeURIComponent(el.dataset.tool)}/block`, { method: "POST", body: { blocked } });
    closeDrawer(); toast(blocked ? "도구를 차단했습니다." : "도구 차단을 해제했습니다."); reload();
  },
  async "account-kit"(el) {
    await loadFeatureLedger();
    const gateway = el.dataset.mode === "gateway";
    const kitFeatures = (featureLedger?.features || []).filter((f) => f.where === "#/endpoints");
    const body = gateway
      ? "게이트웨이를 거치는 호출의 판정·기록은 그대로입니다. PC에서만 볼 수 있는 아래 통제가 이 직원에게는 빠집니다. 이 직원은 다음 로그인부터 비밀번호로 로그인해 게이트웨이 주소와 토큰으로 MCP를 씁니다."
      : "다음 로그인부터 관리형 PC(키트)로만 MCP를 쓸 수 있습니다. 키트가 설치되지 않은 PC에서는 호출이 거부됩니다.";
    const fd = await ask({ title: `${gateway ? "키트 없이 게이트웨이만" : "관리형 PC 필수"} · ${el.dataset.name}`, body,
      fields: html`${gateway && kitFeatures.length ? html`<div class="stack kit-loss">${kitFeatures.map((f) => html`<div><b>${lx(f, "name")}</b><span class="sub">${lx(f, "summary")}</span>
        ${basisLine(Object.keys(f.policies || {}), "빠지는 정책 근거")}</div>`)}</div>` : ""}
        ${field.text("reason", "변경 사유", 'required minlength="4" maxlength="500"')}`, confirm: "변경", danger: gateway });
    if (!fd) return;
    const out = await api(`/api/accounts/${encodeURIComponent(el.dataset.id)}/kit`, { method: "PUT", body: { mode: el.dataset.mode, reason: fd.get("reason").trim() } });
    closeDrawer(); toast(out.message); reload();
  },
  async "tunable-edit"(el) {
    const item = (lastPolicyTunables || []).find((t) => t.key === el.dataset.key);
    if (!item?.edit) return;
    const fd = await ask({ title: `조정 · ${item.name}`, body: "저장하면 실행 중인 게이트웨이에 바로 적용되고, 재시작 뒤에도 유지됩니다.",
      fields: html`${item.edit.fields.map((f) => field.text(f.name, `${f.label}(${f.unit}) · 기본 ${f.default.toLocaleString()}`, `type="number" required min="${f.min}" max="${f.max}" step="1"`, f.value))}`, confirm: "저장" });
    if (!fd) return;
    const values = Object.fromEntries(item.edit.fields.map((f) => [f.name, Number(fd.get(f.name))]));
    await gw(`policy/tunables/${encodeURIComponent(item.key)}`, { method: "PUT", body: { values } });
    toast("조정 값을 저장했습니다."); reload();
  },
  async "tunable-reset"() {
    const ok = await ask({ title: "기본 값으로 초기화", body: "화면에서 바꾼 조정 값을 모두 지우고 배포 설정의 기본 값으로 되돌립니다. 도구별로 덮어쓴 값은 그대로입니다.", confirm: "초기화", danger: true });
    if (!ok) return;
    await gw("policy/tunables/reset", { method: "POST" });
    toast("조정 값을 기본 값으로 되돌렸습니다."); reload();
  },
  async "siem-sample"() {
    const out = await gw("audit/siem/sample");
    if (!out.event) { toast("아직 호출 판정 기록이 없습니다."); return; }
    await ask({ title: "OCSF 이벤트 · 최근 호출 판정", body: out.pseudonymized ? "사용자·서버·도구 식별자는 SHA-256 값으로 바꿔 보냅니다." : "SIEM 수신 주소에 이 형식으로 보냅니다.",
      fields: html`<pre class="code-view json-view" tabindex="0">${JSON.stringify(out.event, null, 2)}</pre>`, confirm: "닫기" });
  },
  async "revision-review"(el) {
    const view = await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/revision`);
    if (!view.changes.length) { toast("승인한 정의와 다른 도구가 없습니다."); return; }
    const flagged = view.changes.some((c) => c.poisoning?.length);
    const fd = await ask({ title: `정의 변경 검토 · ${el.dataset.name}`,
      body: "서버가 지금 알리는 도구 정의를 승인한 정의와 비교합니다. 바뀐 승인 도구는 결정 전까지 차단됩니다.",
      fields: html`<div class="revision-list">${view.changes.map((c) => revisionRow(c, view.source_review))}</div>
        ${flagged ? html`<label class="check"><input type="checkbox" name="poisoning_ack" value="1" /> 지시성 문구 표시를 읽고 확인했습니다</label>` : ""}
        ${field.text("reason", "검토 사유", 'required minlength="4" maxlength="500"')}`, confirm: "결정 저장" });
    if (!fd) return;
    const decisions = {}, actions = {};
    for (const c of view.changes) {
      decisions[c.tool] = fd.get(`d:${c.tool}`);
      const lowered = fd.get(`a:${c.tool}`);
      if (lowered && lowered !== c.action && ["adopt", "approve"].includes(decisions[c.tool])) actions[c.tool] = lowered;
    }
    const out = await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/revision`, { method: "POST",
      body: { catalog_hash: view.catalog_hash, decisions, actions, reason: fd.get("reason").trim(), poisoning_ack: fd.get("poisoning_ack") === "1" } });
    closeDrawer(); toast(`변경 검토를 저장했습니다 · 서버 ${SERVER_STATUS[out.status] || out.status}`); reload();
  },
  async "revision-check"(el) {
    const out = await api(`/api/registry/servers/${encodeURIComponent(el.dataset.id)}/revisions/check`, { method: "POST", body: {} });
    toast(out.message || "확인했습니다."); reload();
  },
  async "revision-watch"(el) {
    const fd = await ask({ title: "상류 감시 방식", fields: field.select("mode", "감시 방식", WATCH_MODE, el.dataset.mode), confirm: "저장" });
    if (!fd) return;
    await api(`/api/registry/servers/${encodeURIComponent(el.dataset.id)}/revisions/watch`, { method: "POST", body: { mode: fd.get("mode") } });
    toast("감시 방식을 저장했습니다."); reload();
  },
  async "revision-adopt"(el) {
    const r = await revisionOf(el);
    const critical = r.scan?.critical || [];
    const fd = await ask({ title: `판 채택 · ${el.dataset.name}`,
      body: `${revisionText(r)} 판을 운영 판으로 채택합니다. 이전 판은 7일 동안 되돌릴 수 있습니다.`,
      fields: html`${critical.map((f) => field.text(`risk:${f.key}`, html`치명적 발견 수용 사유 · ${f.title || f.key}`, 'required minlength="10" maxlength="500"'))}
        ${field.text("reason", "채택 사유", 'required minlength="4" maxlength="500"')}`, confirm: "채택" });
    if (!fd) return;
    const accepted = Object.fromEntries(critical.map((f) => [f.key, fd.get(`risk:${f.key}`).trim()]));
    const out = await api(`/api/registry/servers/${encodeURIComponent(el.dataset.id)}/revisions/${r.rev}/adopt`, { method: "POST",
      body: { reason: fd.get("reason").trim(), accepted_risks: accepted } });
    const changed = (out.tools?.changed || []).length;
    closeDrawer(); toast(changed ? `판을 채택했습니다. 바뀐 도구 ${changed}개는 정의 변경 검토 뒤 열립니다.` : "판을 채택했습니다."); reload();
  },
  async "revision-reject"(el) {
    const r = await revisionOf(el);
    const fd = await ask({ title: `판 거부 · ${el.dataset.name}`, body: `${revisionText(r)} 판을 거부합니다. 운영 판은 그대로입니다.`,
      fields: field.text("reason", "거부 사유", 'required minlength="4" maxlength="500"'), confirm: "거부", danger: true });
    if (!fd) return;
    await api(`/api/registry/servers/${encodeURIComponent(el.dataset.id)}/revisions/${r.rev}/reject`, { method: "POST", body: { reason: fd.get("reason").trim() } });
    closeDrawer(); toast("판을 거부했습니다."); reload();
  },
  async "revision-rollback"(el) {
    const r = await revisionOf(el);
    const fd = await ask({ title: `판 되돌리기 · ${el.dataset.name}`, body: `${revisionText(r)} 판을 다시 운영 판으로 올립니다.`,
      fields: field.text("reason", "되돌리기 사유", 'required minlength="4" maxlength="500"'), confirm: "되돌리기", danger: true });
    if (!fd) return;
    await api(`/api/registry/servers/${encodeURIComponent(el.dataset.id)}/revisions/${r.rev}/rollback`, { method: "POST", body: { reason: fd.get("reason").trim() } });
    closeDrawer(); toast("이전 판으로 되돌렸습니다."); reload();
  },
  async "tool-approve"(el) {
    const risky = el.dataset.action === "x";
    const fd = await ask({ title: `도구 승인 · ${el.dataset.tool}`,
      body: `행위 「${ACTION[el.dataset.action] || el.dataset.action}」로 승인합니다. 검토한 도구 정의와 일치할 때만 열립니다.${risky ? " 삭제·전송·실행 도구는 호출마다 요청자 본인의 확인을 받습니다." : ""}`,
      fields: field.text("reason", "승인 사유", 'required minlength="4" maxlength="500"'), confirm: "승인", danger: risky });
    if (!fd) return;
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tools/${encodeURIComponent(el.dataset.tool)}/approve`, { method: "POST", body: { intake_id: el.dataset.intake, reason: fd.get("reason").trim() } });
    closeDrawer(); toast("도구를 승인했습니다."); reload();
  },
  async "tool-confirm"(el) {
    const confirm = el.dataset.confirm === "1";
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tools/${encodeURIComponent(el.dataset.tool)}/confirm`, { method: "POST", body: { confirm } });
    closeDrawer(); toast(confirm ? "이 도구는 호출마다 요청자 본인의 확인을 받습니다." : "이 도구의 본인 확인을 껐습니다."); reload();
  },
  async "tool-window"(el) {
    const fd = await ask({ title: `시간창 한도 · ${el.dataset.tool}`, body: "비워 두면 기본 값을 따릅니다.",
      fields: html`${field.text("limit", "시간창 문서 수 한도", 'type="number" min="1" max="1000000" step="1"', el.dataset.limit)}
        ${field.text("minutes", "시간창(분)", 'type="number" min="1" max="1440" step="1"', el.dataset.minutes)}`, confirm: "저장" });
    if (!fd) return;
    const num = (key) => (String(fd.get(key) || "").trim() === "" ? null : Number(fd.get(key)));
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tools/${encodeURIComponent(el.dataset.tool)}/window-volume`,
      { method: "POST", body: { window_document_limit: num("limit"), window_minutes: num("minutes") } });
    closeDrawer(); toast("시간창 한도를 저장했습니다."); reload();
  },
  async "server-resume"(el) {
    const fd = await ask({ title: `재개 · ${el.dataset.name}`, fields: field.text("note", "확인 내용", 'required minlength="4" maxlength="500"'), confirm: "재개" });
    if (!fd) return;
    await gw(`ops/servers/${encodeURIComponent(el.dataset.id)}/resume`, { method: "POST", body: { note: fd.get("note").trim() } });
    closeDrawer(); toast("서버를 재개했습니다."); reload();
  },
  async "device-quarantine"(el) {
    const fd = await ask({ title: `PC 격리 · ${el.dataset.name}`, body: "이 PC는 승인된 서버에 연결할 수 없게 되고, 관리자가 다시 활성화할 때까지 유지됩니다.",
      fields: field.text("note", "사유", 'required minlength="4" maxlength="1000"'), confirm: "격리", danger: true });
    if (!fd) return;
    await gw(`endpoint/devices/${encodeURIComponent(el.dataset.id)}/quarantine`, { method: "POST", body: { note: fd.get("note").trim() } });
    closeDrawer(); toast("PC를 격리했습니다."); reload();
  },
  "shadow-group": (el) => showShadowGroup(Number(el.dataset.index)),
  async "server-extend"(el) {
    const fd = await ask({ title: `사용 기한 연장 · ${el.dataset.name}`, confirm: "연장", fields: html`${kv([["현재 기한", when(el.dataset.until)]])}
      <label>연장 기간<select name="days">${[30, 90, 180].map((d) => html`<option value="${d}" ${d === 90 ? raw("selected") : ""}>${d}일</option>`)}</select></label>
      <label>연장 사유<textarea name="reason" required minlength="10" maxlength="500"></textarea></label>` });
    if (!fd) return;
    const result = await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/extend`, { method: "POST",
      body: { days: Number(fd.get("days")), reason: String(fd.get("reason")).trim() } });
    closeDrawer(); toast(`사용 기한을 ${when(result.valid_until)}까지 연장했습니다.`); reload(); refreshBadges();
  },
  async "server-audience"(el) {
    const s = registry?.servers.find((row) => row.id === el.dataset.id);
    if (!s) return;
    const current = registry.registrations?.[el.dataset.id];
    await loadOrgUnits();
    const orgs = current?.allowed_org_ids || orgUnitList.filter((u) => (current?.allowed_departments || []).includes(u.name)).map((u) => u.id);
    const fd = await ask({ title: `사용 대상 · ${s.display_name}`, fields: audienceFields(current?.allowed_departments?.length ? "departments" : (current?.allowed_principals || []).includes("*") ? "all" : "requester", orgs), confirm: "변경" });
    if (!fd) return;
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/audience`, { method: "POST",
      body: (({ audience, audience_users, audience_org_ids }) => ({ audience, users: audience_users, org_ids: audience_org_ids }))(audienceBody(fd)) });
    closeDrawer(); toast("사용 대상을 변경했습니다."); reload();
  },
  async "endpoint-request-close"(el) {
    if (!await ask({ title: "검토 종료", fields: kv([["서버", el.dataset.name || "—"], ["엔드포인트", el.dataset.endpoint || "—"],
      ["결과", "도입 요청 검토 종료"]]), confirm: "검토 종료", danger: true })) return;
    await gw(`endpoint/requests/${encodeURIComponent(el.dataset.id)}/close`, { method: "POST" });
    toast("검토를 종료했습니다."); reload(); refreshBadges();
  },
  async "intake-accept-risk"(el) {
    const fd = await ask({ title: `위험 수용 · ${el.dataset.name}`,
      fields: html`${field.select("days", "수용 기한", { 7: "7일", 14: "14일", 30: "30일" }, "7")}
        ${field.area("reason", "수용 사유", 'required minlength="10" maxlength="1000"')}`, confirm: "수용" });
    if (!fd) return;
    const r = await api(`/api/mcp-requests/${el.dataset.id}/accept-risk`, { method: "POST", body: { reason: fd.get("reason").trim(), days: Number(fd.get("days")) } });
    toast(r.message); reload();
  },
  async "tool-scope"(el) {
    const s = registry?.servers.find((row) => row.id === el.dataset.id);
    const registration = registry?.registrations?.[el.dataset.id];
    if (!s || !registration) return;
    const pending = Object.keys(registration.tools || {}).filter((name) => !registration.tool_reviews?.[name]);
    const fd = await ask({ title: `도구 범위 심사 · ${s.display_name}`, fields: scopeFields(pending, registration.data_class), confirm: "기록" });
    if (!fd) return;
    const r = await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tool-reviews`, { method: "POST", body: { reviews: collectScopes(fd, pending) } });
    closeDrawer(); toast(`도구 ${r.reviewed.length}개의 범위를 기록했습니다.`); reload();
  },
  async "impact-scope"(el) {
    const item = registry?.registrations?.[el.dataset.id]?.tool_reviews?.[el.dataset.tool];
    if (!item) return;
    const fd = await ask({ title: "중대 영향 심사", fields: html`<fieldset><legend>영향 영역</legend>
      ${Object.entries(IMPACT_DOMAIN).map(([key, label]) => html`<label class="check"><input type="checkbox" name="impact" value="${key}" ${(item.impact_domains || []).includes(key) ? raw("checked") : ""} /> ${label}</label>`)}</fieldset>`, confirm: "기록" });
    if (!fd) return;
    const { purpose, asset, destinations, inputs, mask, grade, accepts_from, consent, confirm } = item;
    const domains = fd.getAll("impact");
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tool-reviews`, { method: "POST", body: {
      reviews: { [el.dataset.tool]: { purpose, asset, destinations, inputs, mask, grade, accepts_from, consent, confirm,
        high_impact: domains.length > 0, impact_domains: domains } } } });
    toast("기록했습니다."); closeDrawer(); reload();
  },
  async "destination-scope"(el) {
    const item = registry?.registrations?.[el.dataset.id]?.tool_reviews?.[el.dataset.tool];
    if (!item) return;
    const fd = await ask({ title: `허용 주소 · ${el.dataset.tool}`,
      fields: field.text("destinations", "허용 주소", 'maxlength="300"', (item.destinations || []).join(", ")), confirm: "기록" });
    if (!fd) return;
    const { purpose, asset, inputs, mask, grade, accepts_from, consent, confirm, high_impact, impact_domains } = item;
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}/tool-reviews`, { method: "POST", body: {
      reviews: { [el.dataset.tool]: { purpose, asset, destinations: hostList(fd.get("destinations")), inputs, mask, grade, accepts_from, consent, confirm,
        high_impact: Boolean(high_impact), impact_domains: impact_domains || [] } } } });
    toast("기록했습니다."); closeDrawer(); reload();
  },
  async "provisional-revoke"(el) {
    const fd = await ask({ title: "선허용 회수", body: `${el.dataset.name}을(를) 바로 닫습니다. 신청자는 더 이상 이 MCP를 쓸 수 없습니다.`, confirm: "회수", danger: true });
    if (!fd) return;
    await gw(`registry/servers/${encodeURIComponent(el.dataset.id)}`, { method: "DELETE" });
    toast("선허용을 회수했습니다."); refreshBadges(); reload();
  },
  async "intake-reject"(el) {
    const label = el.dataset.withdraw ? "승인 취소" : "거부";
    const fd = await ask({ title: label, fields: field.text("note", "사유", 'required minlength="2" maxlength="500"'), confirm: label, danger: true });
    if (!fd) return;
    await api(`/api/mcp-requests/${el.dataset.id}/reject`, { method: "POST", body: { note: fd.get("note") } });
    toast(el.dataset.withdraw ? "승인을 취소했습니다." : "거부했습니다."); refreshBadges();
    if (current.arg) location.hash = "#/intake?t=review"; else reload();
  },
  "organization-policy"(el) {
    const p = organizationPolicies.find((row) => row.id === el.dataset.id);
    if (!p) return;
    rememberDetail(p.id, "organization-policy");
    const rules = policyRulesOf(p);
    const counts = policyCounts(p, policyActivityByRule(policyWindow.activity));
    const state = policyState(p, policyWindow.enforcement);
    policyCodes = [];
    openDrawer(p.id, detailHead({ title: policyText(p, "title"), status: html`${chip(POLICY_MODE_TONE[p.mode], POLICY_MODE[p.mode])}${policyStateChip(state)}${riskChip(p.risk)}` }), [
      { key: "content", label: "내용", body: policyContentTab(p) },
      { key: "basis", label: "근거", body: policyBasisTab(p, rules) },
      { key: "code", label: "코드", body: policyCodeTab(p) },
      { key: "operations", label: "운영", body: policyOpsTab(p, rules, counts, state) },
      ...(featureLedger ? [{ key: "features", label: "충족 기능", body: policyFeaturesTab(p) }] : []),
    ]);
  },
  async "code-copy"(el) {
    try { await navigator.clipboard.writeText(policyCodes[Number(el.dataset.i)] || ""); toast("복사했습니다."); } catch { toast("복사하지 못했습니다.", true); }
  },
  async "exception-add"() {
    if (await exceptionDialog()) reload();
  },
  policy(el) {
    const p = policyLedger.find((row) => row.policy_id === el.dataset.id);
    if (!p) return;
    rememberDetail(el.dataset.id, "policy");
    const links = policyLinks(p);
    const logs = new URLSearchParams({ t: "events", policy: p.policy_id });
    if (policyEvidence.record_window_hours === 24 && Number.isFinite(Date.parse(policyEvidence.checked_at))) {
      logs.set("since", new Date(Date.parse(policyEvidence.checked_at) - 86400000).toISOString());
      logs.set("until", policyEvidence.checked_at);
    }
    policyCodes = [];
    const owned = organizationPolicies.flatMap((o) => o.rego || []).filter((block) => block.rule === p.policy_id);
    const gateway = [...new Map(owned.filter((block) => block.kind === "gateway").map((block) => [`${block.file}:${block.start}`, block])).values()];
    const python = [...new Map(owned.filter((block) => block.kind === "python").map((block) => [`${block.file}:${block.start}`, block])).values()];
    const trace = [...(p.risk_ids || []), ...(p.requirement_ids || []), ...(p.control_ids || [])].join(" · ");
    openDrawer(p.name, html`<a class="btn" href="#/activity?${logs}">판정 기록 보기</a>`, [
      { key: "definition", label: "규칙 정의", body: kv([["규칙 ID", p.policy_id], ["목적", p.purpose],
        ["조건", p.condition], ["대상 범위", p.scope], ["정의된 결과", p.outcome], ["처리 방식", p.enforcement]]) },
      { key: "evidence", label: "집행 근거", body: kv([["집행 주체", policyExecutor(p)],
        ["관찰 모드 처리", { protected: "관찰 모드에서도 차단 유지", eligible: "관찰 모드 전환 가능" }[p.monitor_behavior] || "—"],
        ["등록 상태", ["운영", "중지", "폐기"].includes(p.status) ? p.status : "—"],
        ["최근 24시간 판정", policyRecordLabel(p)], ["최종 판정 기록 수", p.recent?.count ?? "—"],
        ["마지막 판정 시각", when(p.recent?.last_seen_at)],
        ["평가 우선순위", p.priority ?? "—"], ["추적 ID", trace],
        ["대상 환경", Array.isArray(p.environments) ? p.environments.map(policyEnvironment).join(", ") : "—"]]) },
      { key: "mapping", label: "연결 정책", body: kv([["관련 정책", links.length ? html`<span class="row-actions">${links.map((id) => html`<button class="btn sm" type="button" data-act="organization-policy" data-id="${id}">${id}</button>`)}</span>` : "—"],
        ["연결 근거", links.length ? "정책 관리대장의 명시적 연결" : "검토된 연결 정보 없음"]]) },
      ...(gateway.length || python.length ? [{ key: "code", label: "코드", body: html`${python.length ? html`<h3 class="code-title">게이트웨이 코드 집행</h3>${python.map(codeBlock)}` : ""}${gateway.map(codeBlock)}` }] : []),
    ]);
  },
  async enforcement(el) {
    const mode = el.dataset.mode;
    const fd = await ask({ title: mode === "monitor" ? "관찰 모드로 전환" : "집행 모드로 전환", body: mode === "monitor" ? "관찰 전환 대상 정책은 기록만 하고 실행됩니다. 상시 차단 정책은 유지됩니다." : "", confirm: "전환", danger: mode === "monitor" });
    if (!fd) return;
    await gw("enforcement", { method: "PUT", body: { mode } });
    toast("전환했습니다."); reload();
  },
  "dash-range"(el) {
    const key = el.dataset.range;
    if (key === "custom") {
      const range = dashboardRange(current.query);
      dashboardGo({ range: key, since: range.since.toISOString(), until: range.until.toISOString() });
    } else dashboardGo({ range: key === "24h" ? "" : key, since: "", until: "" });
  },
  "dash-refresh": () => route(),
  "policy-view"(el) {
    const q = new URLSearchParams(current.query);
    q.set("view", el.dataset.view);
    if (el.dataset.view !== "behavior") q.delete("behavior");
    location.hash = `#/policy?${q}`;
  },
  "policy-groups"(el) {
    const open = el.dataset.open === "true";
    for (const body of document.querySelectorAll("#organization-policy-list tbody[data-group]")) {
      body.dataset.collapsed = String(!open);
      body.querySelector(".group-toggle")?.setAttribute("aria-expanded", String(open));
    }
    applyPolicyFilters();
  },
  "policy-group"(el) {
    const body = el.closest("tbody"), closed = body.dataset.collapsed !== "true";
    body.dataset.collapsed = String(closed);
    el.setAttribute("aria-expanded", String(!closed));
    applyPolicyFilters();
  },
  "open-case": (el) => { location.hash = `#/termination/${el.dataset.id}`; },
  async "open-termination"(el) {
    const grade = el.dataset.grade;
    const fd = await ask({
      title: `종료 시작 · ${el.dataset.name}`, body: `이 MCP 서버의 호출이 즉시 차단됩니다.${grade ? ` 예상 결과: ${GRADE[grade] || ""}` : ""}`,
      fields: field.area("reason", "종료 사유 (선택)", 'maxlength="1000"'),
      confirm: "차단하고 종료 시작", danger: true });
    if (!fd) return;
    const d = await gw("termination/cases", { method: "POST", body: { relationship_id: el.dataset.id, reason: fd.get("reason") } });
    toast(`차단했습니다 · 회수 대상 ${d.targets.length}개`);
    refreshBadges();
    location.hash = `#/termination/${d.case.id}`;
  },
  target: (el) => showTarget(el.dataset.id),
  async collect() {
    const kinds = { gateway: "게이트웨이 차단 확인", endpoint: "엔드포인트 설정 대조", credentials: "하위 시스템 자격 확인",
      liveness: "서버 도달 확인", session: "세션 종료 요청" };
    const fd = await ask({ title: "증거 수집",
      fields: html`<fieldset>${Object.entries(kinds).map(([k, label]) => html`<label class="check"><input type="checkbox" name="kinds" value="${k}" ${["gateway", "endpoint", "credentials"].includes(k) ? raw("checked") : ""} /> ${label}</label>`)}</fieldset>`,
      confirm: "수집" });
    if (!fd) return;
    const chosen = fd.getAll("kinds");
    if (!chosen.length) { toast("항목을 하나 이상 선택하세요.", true); return; }
    const r = await gw(`termination/cases/${currentCase.case.id}/collect`, { method: "POST", body: { kinds: chosen } });
    toast(`증거 ${r.collected.length}건을 기록했습니다.`); reload();
  },
  async assess(el) {
    const d = await gw(`termination/cases/${currentCase.case.id}/assess`, { method: "POST", body: { collect: el.dataset.collect === "true" } });
    toast(`판정 ${GRADE[d.case.grade]}`, d.case.grade === "T3", d.case.grade === "T3" ? "확인 필요" : null); reload(); refreshBadges();
  },
  async "revoke-credential"(el) {
    const fd = await ask({ title: "하위 시스템 자격 폐기", confirm: "폐기", danger: true });
    if (!fd) return;
    await gw(`termination/targets/${el.dataset.id}/revoke-credential`, { method: "POST" });
    toast("폐기를 확인했습니다."); reload();
  },
  async "target-status"(el) {
    const t = currentCase.targets.find((row) => row.id === el.dataset.id);
    const fd = await ask({ title: `상태 기록 · ${t.label}`,
      fields: html`${field.select("status", "상태", TARGET_STATUS, t.status)}${field.area("note", "메모", 'maxlength="1000"')}`, confirm: "기록" });
    if (!fd) return;
    await gw(`termination/targets/${t.id}`, { method: "PUT", body: { status: fd.get("status"), note: fd.get("note") || null } });
    toast("기록했습니다."); reload();
  },
  async "add-target"() {
    const kinds = Object.fromEntries(Object.entries(TARGET_KIND).filter(([k]) => !["gateway-route", "gateway-access"].includes(k)));
    const fd = await ask({ title: "회수 대상 추가",
      fields: html`${field.select("kind", "종류", kinds)}${field.text("label", "이름", 'required maxlength="300"')}
        ${field.select("holder", "보유 주체", HOLDER, "provider")}${field.select("discovered_by", "발견 경로", DISCOVERED, "provider-disclosure")}
        ${field.area("note", "메모", 'maxlength="1000"')}`, confirm: "추가" });
    if (!fd) return;
    await gw(`termination/cases/${currentCase.case.id}/targets`, { method: "POST",
      body: { kind: fd.get("kind"), label: fd.get("label"), holder: fd.get("holder"), discovered_by: fd.get("discovered_by"), note: fd.get("note") || null } });
    toast("대상을 추가했습니다."); reload();
  },
  async "add-evidence"(el) {
    const kinds = Object.fromEntries(Object.entries(currentCase.evidence_kinds).map(([k, m]) => [k, m.label]));
    const targets = Object.fromEntries([["", "케이스 전체"], ...currentCase.targets.map((t) => [t.id, t.label])]);
    const target = currentCase.targets.find((t) => t.id === el.dataset.target);
    const fd = await ask({ title: "증거 등록",
      fields: html`${field.select("kind", "종류", kinds, "provider-attestation")}
        ${target ? kv([["대상", target.label]]) : html`${field.select("target_id", "대상", targets)}
          <div data-evidence-subject>${field.text("subject", "케이스 전체의 증거 식별자", 'required maxlength="300"')}</div>`}
        ${field.text("source", "출처", 'required maxlength="300"')}
        ${field.area("statement", "내용", 'maxlength="1000"')}`, confirm: "등록" });
    if (!fd) return;
    await gw(`termination/cases/${currentCase.case.id}/evidence`, { method: "POST", body: {
      kind: fd.get("kind"), subject: String(fd.get("subject") || "").trim(), source: fd.get("source").trim(),
      target_id: target?.id || fd.get("target_id") || null,
      detail: fd.get("statement") ? { statement: fd.get("statement") } : {} } });
    toast("증거를 등록했습니다."); reload();
  },
  async "close-case"() {
    const { id, grade, engagement_label, criteria } = currentCase.case;
    const fd = await ask({ title: `종결 · ${GRADE[grade]}`, body: criteria?.rationale || "",
      fields: html`${kv([["이용 관계", engagement_label]])}
        ${grade === "T3" ? field.area("risk_acceptance", "위험 수용 근거", 'required maxlength="1000"') : ""}
        <details class="intake-options"><summary>종결 메모 (선택)</summary>${field.area("note", "메모", 'maxlength="1000"')}</details>`,
      confirm: "종결", danger: true });
    if (!fd) return;
    await gw(`termination/cases/${id}/close`, { method: "POST", body: {
      note: fd.get("note"), risk_acceptance: fd.get("risk_acceptance") || null, expected_grade: grade } });
    toast("종결했습니다."); reload(); refreshBadges();
  },
  async "reopen-case"() {
    const fd = await ask({ title: "케이스 재개", fields: field.area("reason", "재개 사유", 'required maxlength="1000"'), confirm: "재개" });
    if (!fd) return;
    await gw(`termination/cases/${currentCase.case.id}/reopen`, { method: "POST", body: { reason: fd.get("reason") } });
    toast("재개했습니다."); reload(); refreshBadges();
  },
  async report() {
    const r = await gw(`termination/cases/${currentCase.case.id}/report`);
    lastDocument = r;
    openDrawer("종료 판정서", html`<div class="grade-big ${r.grade}">${r.grade || "—"} · ${r.grade_label}</div>
      <div class="row-actions"><button class="btn sm" data-act="save-json" data-name="termination-report-${r.case_id}.json">JSON 저장</button></div>`, [
      { key: "verdict", label: "판정", body: html`<p>${r.rationale}</p>${kv([["이용 관계", `${r.relationship_id || ""} · ${r.engagement}`], ["제공자", r.relationship.provider],
        ["사유", r.reason], ["차단", when(r.cutover_at, { seconds: true })], ["판정", when(r.assessed_at)], ["종결", when(r.closed_at)],
        ["위험 수용", r.risk_acceptance_note ? `${r.risk_acceptance_note} (${r.risk_accepted_by})` : ""]])}` },
      { key: "criteria", label: "기준", body: html`${r.criteria.map((c) => html`<p><b>${c.criterion}</b> ${chip(c.met ? "allow" : "block", c.met ? "충족" : "미충족")} <span class="small muted">${c.label}</span></p>
        ${c.gaps.length ? html`<ul class="small">${c.gaps.map((g) => html`<li>${g}</li>`)}</ul>` : ""}`)}` },
      { key: "targets", label: "대상", n: r.targets.length, body: html`${r.targets.map((t) => html`<p class="small">${t.grade ? chip(t.grade, t.grade) : ""} ${t.label} · ${TARGET_STATUS[t.status]?.[1] || t.status}</p>`)}
        ${kv([["증거", r.evidence.length], ["차단 후 실행", r.gateway_observed.executed], ["차단 후 거부", r.gateway_observed.blocked], ["실행 미확인", r.gateway_observed.unknown]])}` },
    ]);
  },
  async disclosure() {
    const r = await gw(`termination/cases/${currentCase.case.id}/disclosure-request`);
    lastDocument = r.markdown;
    openDrawer("제공자 고지 요청서", html`<div class="row-actions">${chip(r.has_contract_basis ? "allow" : "alert", r.has_contract_basis ? "계약 근거 있음" : "계약 근거 없음")}
      ${chip("outline", `미회수 제공자 대상 ${r.outstanding_provider_targets}`)}<button class="btn sm primary" data-act="copy-doc">복사</button></div>
      <pre class="json">${r.markdown}</pre>`);
  },
  connector(el) {
    const g = connectorGroups.find((x) => x.key === el.dataset.key);
    if (!g) return;
    rememberDetail(el.dataset.key, "connector");
    openDrawer(connectorName(g), html`<div class="row-actions">${connectorState(g)}
      ${g.violation ? chip("block", "미승인 사용") : ""}${connectorButtons(g)}</div>
      ${kv([["하네스", g.harness === "claude" ? "Claude Code" : "Codex"], ["통제", connectorControlChip(connectorItems, g.key)], ["종류", g.kinds.map((k) => CONNECTOR_KIND[k] || k).join(" · ")],
        ["대상", html`<span class="mono">${connectorTarget(g)}</span>`], ["처음 보고", when(g.first_seen)],
        ["결정", g.decision ? html`${g.note || "—"}<span class="sub">${g.decided_by} · ${when(g.decided_at)}</span>` : ""]])}
      <h3>사용 엔드포인트</h3>
      <table class="data"><thead><tr><th>사용자</th><th>엔드포인트</th><th>상태</th><th>마지막 보고</th></tr></thead><tbody>
        ${g.holders.map((h) => html`<tr><td>${h.display_name || "—"}</td><td class="mono">${h.workstation}</td>
          <td>${h.active ? chip(["pending", "denied", "expired"].includes(g.state) ? "block" : "plain", harnessStatus(h.status)) : chip("outline", "보고 없음")}</td><td class="small nowrap">${ago(h.last_seen)}</td></tr>`)}
      </tbody></table>`);
  },
  async "connector-decide"(el) {
    const r = await api("/api/connectors/decision", { method: "PUT", body: { key: el.dataset.key, decision: el.dataset.decision } });
    toast(r.message); reload(); refreshBadges();
  },
  async "connector-deny"(el) {
    const fd = await ask({ title: `차단 · ${el.dataset.name}`, fields: field.area("note", "사유", 'required minlength="2" maxlength="500"'),
      confirm: "차단", danger: true });
    if (!fd) return;
    const r = await api("/api/connectors/decision", { method: "PUT", body: { key: el.dataset.key, decision: "denied", note: fd.get("note").trim() } });
    toast(r.message); reload(); refreshBadges();
  },
  async "connector-policy"() {
    lastDocument = await api("/api/connectors/policy");
    ACTIONS["save-json"]({ dataset: { name: "connector-policy.json" } });
  },
  async "copy-id"(el) {
    try { await navigator.clipboard.writeText(el.dataset.value); toast("복사했습니다."); } catch { toast("복사하지 못했습니다.", true); }
  },
  async "copy-doc"() {
    await navigator.clipboard.writeText(String(lastDocument));
    toast("복사했습니다.");
  },
  "save-json"(el) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(lastDocument, null, 2)], { type: "application/json" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: el.dataset.name });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
let lastDocument = null;

const FORMS = {
  "sbom-impact"(form) {
    const q = new URLSearchParams(new FormData(form));
    const hash = `#/servers?t=supply&${q}`;
    if (location.hash === hash) route(); else location.hash = hash;
  },
  devices(form) {
    const q = new URLSearchParams([...new FormData(form)].filter(([,v]) => String(v).trim()));
    q.set("t", "devices"); resetCoveragePaging();
    const hash = `#/endpoints?${q}`;
    if (location.hash === hash) route(); else location.hash = hash;
  },

  async pendingBlocks(form) {
    const boxes = [...form.querySelectorAll('[name="blocked_tools"]')];
    await api(`/api/mcp-requests/${form.dataset.id}/pending-blocks`, { method: "POST",
      body: { blocked_tools: new FormData(form).getAll("blocked_tools"), observed_tools: boxes.map((box) => box.value) } });
    toast("차단 목록을 저장했습니다.");
    reload();
  },
  async intake(form) {
    if (form.dataset.submitting === "true") return;
    const fd = new FormData(form);
    const target = String(fd.get("source_url") || "").trim();
    if (!target) { intakeStatus(form, "주소 입력 필요", "source_url"); form.elements.source_url.focus(); return; }
    const repository = GITHUB_REPO.test(target);
    const address = repository ? "repository_url" : "endpoint_url";
    if (!/[가-힣A-Za-z]/.test(String(fd.get("purpose") || "").replace(/https?:\/\/\S+/gi, ""))) {
      intakeStatus(form, "사용 목적에 이 MCP로 할 업무를 적어 주세요. 주소만으로는 심사할 수 없습니다.", "purpose");
      form.elements.purpose.focus();
      return;
    }
    const body = { intake_kind: repository ? "repository" : "remote-endpoint", [address]: target, purpose: String(fd.get("purpose")).trim() };
    for (const key of ["display_name", "endpoint_request_id", "requested_org_id"]) {
      const value = String(fd.get(key) || "").trim();
      if (value) body[key] = value;
    }
    intakeStatus(form, repository ? "신청 접수 중…" : "도구 조회 중");
    form.dataset.submitting = "true";
    try {
      const r = await api("/api/mcp-requests", { method: "POST", body });
      toast(r.message);
      location.hash = current.page === "my" ? "#/my?t=mine" : "#/intake?t=list";
    } catch (error) {
      intakeStatus(form, typeof error.detail === "string" ? error.detail : "신청 실패");
      form.querySelector("[data-intake-status]").setAttribute("role", "alert");
      if (Array.isArray(error.detail)) for (const issue of error.detail) {
        const field = issue.loc?.map((name) => name === address ? "source_url" : name).find((name) => form.elements.namedItem(String(name)));
        if (field) intakeStatus(form, "입력 확인 필요", String(field));
      }
      form.querySelector('[aria-invalid="true"]:not([type="hidden"])')?.focus();
    } finally { form.dataset.submitting = "false"; }
  },
};

const inboxContext = () => ({ html, raw, icon, chip, kv, when, ago, short, empty, panel, head, filterChips, chartBox, json, entityRef, charts, openDrawer, basisMini, INBOX_BASIS,
  basisPanel, ruleBasis, policyHref, policyTitle, alertTarget, alertDetail,
  get soloApproval() { return viewer?.solo_approval; },
  api, gw, ACTION, DATA_CLASS, INTAKE_STATUS, MANAGED_STATE, decisionChip, policyLabel, impactExplanation,
  approvalHistory, setApprovalLists, setLedger: (rows) => { policyLedger = rows; }, reload, refreshBadges, revisionReview });
const endpointsRoute = ROUTES.endpoints;
let endpointsTimer = null;
ROUTES.endpoints = async (arg, tab, query) => {
  const out = await endpointsRoute(arg, tab, query);
  return { ...out, after: () => {
    out.after?.();
    clearInterval(endpointsTimer);
    endpointsTimer = setInterval(() => {
      if (current.page !== "endpoints") { clearInterval(endpointsTimer); return; }
      if (document.hidden || $("#drawer").classList.contains("open") || $("#dialog").open
        || document.activeElement?.matches?.("#view input, #view textarea, #view select")) return;
      reload();
    }, 30000);
  } };
};
const myContext = () => ({ html, chip, when, ago, short, empty, panel, head, page, api, viewer, INTAKE_STATUS, MANAGED_STATE, DATA_CLASS,
  consentTabs, consentRows: () => consentRows, approvedMcpTable, approvedMcpSearch: () => approvedMcpSearch, listToolbar, intakeNewBody });

let myTimer = null;
const myParts = new Map();
const MY_PARTS = [".kpis", ...["available", "consent", "confirm", "mine"].flatMap((key) => [`#p-panel-${key}`, `#p-tab-${key}`])];
function patchMy(markup, apply = true) {
  const next = document.createElement("div");
  next.innerHTML = markup;
  for (const selector of MY_PARTS) {
    const fresh = next.querySelector(selector), old = $(`#view ${selector}`);
    if (!fresh || !old || myParts.get(selector) === fresh.innerHTML) continue;
    myParts.set(selector, fresh.innerHTML);
    if (apply) old.replaceChildren(...fresh.childNodes);
  }
}
async function refreshMy() {
  const seq = routeSeq, tab = parseHash().query.get("t") || "";
  // The PC card reads the sign-in snapshot; take the PC reports again so "최근 보고" stays current (QA-DEMO-006).
  try { viewer.managed_devices = (await api("/api/me")).managed_devices || viewer.managed_devices; } catch { }
  const out = await myRoute(myContext(), tab === "new" ? "" : tab, parseHash().query);
  if (seq === routeSeq && current.page === "my") patchMy(String(out.html));
}
ROUTES.my = async (arg, tab, query) => {
  const out = await myRoute(myContext(), tab, query);
  return { ...out, after: () => {
    if (tab === "new") $("#intake-address")?.focus();
    myParts.clear();
    patchMy(String(out.html), false);
    clearInterval(myTimer);
    myTimer = setInterval(() => {
      if (current.page !== "my") { clearInterval(myTimer); return; }
      if (document.hidden || $("#drawer").classList.contains("open") || $("#dialog").open
        || document.activeElement?.matches?.("#view input, #view textarea, #view select")) return;
      refreshMy().catch(() => {});
    }, 15000);
  } };
};
Object.assign(ACTIONS, inboxActions(inboxContext()));

document.addEventListener("click", (event) => {
  if (event.target.closest("#nav a") && matchMedia("(max-width: 900px)").matches) {
    setNavCollapsed(true);
    document.querySelector('[data-act="sidebar"]').focus();
  }
  for (const open of document.querySelectorAll("details.row-menu[open]")) {
    if (!open.contains(event.target) || event.target.closest(".menu button, .menu a")) open.open = false;
  }
});
document.addEventListener("toggle", (event) => {
  const d = event.target;
  if (!d.matches?.("details.row-menu") || !d.open) return;
  const menu = d.querySelector(".menu"), b = d.firstElementChild.getBoundingClientRect(), h = menu.offsetHeight, w = menu.offsetWidth, vh = innerHeight;
  menu.style.left = `${Math.max(8, Math.min(b.right - w, innerWidth - w - 8))}px`;
  menu.style.top = `${b.bottom + 4 + h <= vh - 8 ? b.bottom + 4 : b.top - 4 - h >= 8 ? b.top - 4 - h : Math.max(8, vh - 8 - h)}px`;
}, true);
const closeRowMenus = (event) => {
  if (event.target?.closest?.(".row-menu .menu")) return;
  for (const open of document.querySelectorAll("details.row-menu[open]")) open.open = false;
};
addEventListener("scroll", closeRowMenus, true);
addEventListener("resize", closeRowMenus);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") for (const open of document.querySelectorAll("details.row-menu[open]")) open.open = false;
});
$("#drawer").addEventListener("cancel", (event) => { event.preventDefault(); closeDrawer(); });
$("#drawer").addEventListener("click", (event) => {
  if (event.target !== event.currentTarget) return;
  const bounds = event.currentTarget.getBoundingClientRect();
  if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) closeDrawer();
});
document.addEventListener("click", (event) => {
  const link = event.target.closest('a[href^="#/servers/"]');
  if (link && current.page === "servers" && !current.arg && !event.ctrlKey && !event.metaKey) {
    event.preventDefault(); history.pushState({ detailEntry: routeHash() }, "", link.getAttribute("href")); route(); return;
  }
  const el = event.target.closest("[data-act]");
  if (!el) return;
  const inner = event.target.closest("a[href], button, summary, input, select, textarea, label");
  if (inner && inner !== el && el.contains(inner)) return;
  const fn = ACTIONS[el.dataset.act];
  if (!fn) return;
  event.preventDefault();
  const busy = el.tagName === "BUTTON" && el.dataset.act !== "tab";
  if (busy) el.disabled = true;
  Promise.resolve(fn(el)).catch((error) => toast(error.message, true)).finally(() => { if (busy && el.isConnected) el.disabled = false; });
});
document.addEventListener("submit", (event) => {
  const form = event.target.closest("form[data-form]");
  if (!form) return;
  event.preventDefault();
  const button = form.querySelector('[type="submit"]');
  if (button) button.disabled = true;
  Promise.resolve(FORMS[form.dataset.form]?.(form)).catch((error) => toast(error.message, true)).finally(() => { if (button?.isConnected) button.disabled = false; });
});
document.addEventListener("toggle", (event) => {
  if (event.target.matches("details[open]")) charts.mountVisible(event.target);
}, true);
document.addEventListener("change", (event) => {
  if (event.target.matches("[data-nav-select]")) { location.hash = event.target.value; return; }
  if (event.target.matches('#dialog-form [name="target_id"]')) {
    const subject = $("[data-evidence-subject]", event.target.form);
    if (subject) {
      subject.hidden = Boolean(event.target.value);
      subject.querySelector("input").disabled = subject.hidden;
    }
  }
  if (event.target.matches("[data-registry-export]")) {
    const select = event.target, format = select.value;
    if (!["csv", "json"].includes(format)) return;
    select.disabled = true;
    ACTIONS["registry-export"]({ dataset: { format } }).catch((error) => toast(error.message, true))
      .finally(() => { select.value = ""; select.disabled = false; });
    return;
  }
  if (event.target.name === "blocked_tools" && event.target.form) {
    const count = new FormData(event.target.form).getAll("blocked_tools").length;
    const label = $("[data-block-count]");
    if (label) label.textContent = `차단 ${count}개`;
  }
  if (event.target.matches("[data-audience]")) {
    const users = event.target.form.querySelector("[data-audience-users]");
    users.hidden = event.target.value !== "selected";
    if (users.hidden) users.querySelector("input").value = "";
    const departments = event.target.form.querySelector("[data-audience-departments]");
    if (departments) departments.hidden = event.target.value !== "departments";
  }
  if (event.target.form?.id === "intake-approve") {
    const { name, value, form } = event.target;
    if (name === "audience" || name === "valid_days") {
      $("[data-intake-approval-scope]").textContent = `${AUDIENCE[form.elements.audience.value]} · ${VALIDITY[form.elements.valid_days.value]}`;
    } else if (name.startsWith("action_")) {
      $("[data-intake-action]", event.target.closest(".intake-tool")).textContent = ACTION[value];
    } else if (name.startsWith("destinations_")) {
      $("[data-intake-hosts]", event.target.closest(".intake-tool")).textContent = destinationText(hostList(value));
    }
    return;
  }
  if (event.target.closest("[data-policy-filter]")) { applyPolicyFilters(true); return; }
  const coverageFilter = event.target.closest("[data-coverage-filter]");
  if (coverageFilter) {
    ACTIONS["coverage-filter"]({ dataset: { key: coverageFilter.dataset.coverageFilter, value: coverageFilter.value } });
    return;
  }
  if (event.target.matches('[data-act-change="feed-route"]')) {
    const q = new URLSearchParams(current.query);
    q.set("t", "live");
    if (event.target.value === "endpoint") q.set("route", "endpoint"); else q.delete("route");
    current.query = q;
    history.replaceState(history.state, "", routeHash(q));
    reload();
    return;
  }
  const filter = event.target.closest("[data-filter]");
  if (filter) {
    feed.filters[filter.dataset.filter] = filter.dataset.ko ? (parseKoStamp(filter.value)?.toISOString() || "") : filter.value.trim();
    if (filter.dataset.filter === "policy") feed.filters.policy_exact = "";  // typed text searches inside policy ids
    if (filter.dataset.filter === "execution" && filter.value === "connection-denied") feed.filters.event_kind = "mcp-connection";
    if (filter.dataset.filter === "event_kind" && filter.value === "tools/call" && feed.filters.execution === "connection-denied") feed.filters.execution = "";
    feed.page = 1;
    rememberFeed();
    reload();
    return;
  }
  if (event.target.matches('[data-act-change="provisional-toggle"]')) {
    gw("provisional/settings", { method: "PUT", body: { enabled: event.target.value === "on" } })
      .then(() => toast(event.target.value === "on" ? "선허용을 켰습니다." : "선허용을 껐습니다."))
      .catch((error) => { toast(error.message, true); reload(); });
    return;
  }
});
document.addEventListener("invalid", (event) => {
  const field = event.target;
  if (field.form?.dataset.form === "intake") {
    intakeStatus(field.form, field.name === "source_url" ? "전체 주소를 입력하십시오." : "사용 목적을 10자 이상 입력하십시오.", field.name);
  }
}, true);
document.addEventListener("input", (event) => {
  const intake = event.target.form;
  if (intake?.dataset.form === "intake") {
    event.target.setAttribute("aria-invalid", "false");
    const error = intake.querySelector(`[data-field-error="${event.target.name}"]`);
    if (error) error.textContent = "";
    if (event.target.name === "source_url" && intake.elements.display_name) intake.elements.display_name.remove();
    if (intake.dataset.submitting !== "true") intakeStatus(intake, "");
  }
  if (event.target.matches("[data-feed-search]")) {
    const input = event.target;
    clearTimeout(input.searchTimer);
    input.searchTimer = setTimeout(() => {
      feed.query = input.value.trim();
      feed.page = 1;
      rememberFeed();
      reload();
    }, 300);
    return;
  }
  const input = event.target.closest("[data-list-search]");
  if (input) {
    if (input.dataset.listSearch === "available-mcp") approvedMcpSearch = input.value;
    const rows = [...(document.getElementById(input.dataset.listSearch)?.children || [])];
    const term = input.value.trim().toLocaleLowerCase();
    let shown = 0;
    for (const row of rows) {
      row.hidden = !(row.dataset.search ?? row.textContent).toLocaleLowerCase().includes(term);
      if (!row.hidden) shown += 1;
    }
    const count = document.querySelector(`[data-list-count="${input.dataset.listSearch}"]`);
    if (count) count.textContent = `${shown}/${rows.length}건`;
    const note = document.querySelector(`[data-list-empty="${input.dataset.listSearch}"]`);
    if (note) note.hidden = shown > 0;
    return;
  }
  if (event.target.matches("[data-catalog-search]")) {
    const input = event.target;
    clearTimeout(input.searchTimer);
    input.searchTimer = setTimeout(async () => {
      const query = input.value.trim();
      try {
        const data = await api(`/api/mcp-catalog/search?q=${encodeURIComponent(query)}`);
        if (input.isConnected && input.value.trim() === data.query) $("#catalog-results").innerHTML = String(catalogResults(data));
      } catch (error) { if (input.isConnected && input.value.trim() === query) $("#catalog-results").innerHTML = String(empty("", { failed: true })); }
    }, 250);
    return;
  }
  if (event.target.matches("[data-coverage-search]")) {
    const input = event.target;
    clearTimeout(input.searchTimer);
    input.searchTimer = setTimeout(() => {
      const q = new URLSearchParams(current.query);
      if (input.value.trim()) q.set("q", input.value.trim()); else q.delete("q");
      q.set("t", "items");
      history.replaceState(null, "", `#/connections?${q}`);
      route().then(() => { const again = $("[data-coverage-search]"); again?.focus(); again?.setSelectionRange(again.value.length, again.value.length); });
    }, 400);
    return;
  }
  if (!event.target.matches("[data-feed-search]")) return;
  feed.query = event.target.value;
  renderFeed();
});
document.addEventListener("keydown", (event) => {
  if ($("#dialog").open) return;
  if (event.key === "Escape" && !$("#drawer").open && matchMedia("(max-width: 900px)").matches && !document.documentElement.classList.contains("nav-collapsed")) {
    setNavCollapsed(true);
    $('[data-act="sidebar"]').focus();
    return;
  }
  if (!event.isComposing && !event.altKey && !event.ctrlKey && !event.metaKey && ["j", "k", "J", "K"].includes(event.key)) {
    const row = event.target.closest(".intake-review tr[data-href]");
    if (row && event.target.matches("tr, a")) {
      event.preventDefault();
      (event.key.toLowerCase() === "j" ? row.nextElementSibling : row.previousElementSibling)?.focus();
    }
  }
  if ($("#drawer").open && event.key === "Escape") { event.preventDefault(); closeDrawer(); }
  if (["Enter", " "].includes(event.key) && !event.isComposing && event.target.matches("tr[data-act]")) { event.preventDefault(); event.target.click(); }
  if (event.target.matches('[role="tab"]') && ["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) {
    const tabs = [...event.target.closest(".tabs").querySelectorAll('[role="tab"]')];
    const i = tabs.indexOf(event.target);
    const next = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: tabs.length - 1 }[event.key];
    const target = tabs[(next + tabs.length) % tabs.length];
    event.preventDefault();
    target.focus();
    target.click();
  }
});

function startAdminSessionGuard() {
  const warning = $("#session-warning");
  const message = $("#session-warning-text");
  const keepUsing = $("#session-continue");
  const dismiss = $("#session-dismiss");
  const activityKey = `mcp-console-admin-activity-${viewer.user_id}`;
  const { issuedAt, expiresAt: tokenExpiresAt } = tokenTimes(token);
  const maximumAt = (issuedAt || Date.now()) + ADMIN_MAX_MS;
  let lastActivity = Date.now();
  let lastServerTouch = 0;
  let touching = false;
  let ending = false;
  let warningDismissed = false;
  let currentWarningReason = "";

  const touchServerSession = async () => {
    if (touching || Date.now() - lastServerTouch < 60000) return;
    touching = true;
    try {
      await api("/auth/session/activity", { method: "POST" });
      lastServerTouch = Date.now();
    } catch {  }
    finally { touching = false; }
  };

  const recordActivity = (event) => {
    if (!event.isTrusted) return;
    lastActivity = Date.now();
    if (currentWarningReason === "idle") warningDismissed = false;
    localStorage.setItem(activityKey, String(lastActivity));
    touchServerSession();
  };
  for (const name of ["pointerdown", "keydown", "wheel"]) {
    document.addEventListener(name, recordActivity, { passive: true });
  }
  window.addEventListener("storage", (event) => {
    if (event.key === activityKey) {
      lastActivity = Math.max(lastActivity, Number(event.newValue) || 0);
      touchServerSession();
    }
  });
  localStorage.setItem(activityKey, String(lastActivity));
  touchServerSession();

  keepUsing.addEventListener("click", () => {
    lastActivity = Date.now();
    warningDismissed = false;
    localStorage.setItem(activityKey, String(lastActivity));
    touchServerSession();
  });
  dismiss.addEventListener("click", () => {
    warningDismissed = true;
    warning.close();
  });

  const endSession = async (reason) => {
    if (ending) return;
    ending = true;
    await fetch("/auth/logout", { method: "POST", headers: { authorization: `Bearer ${token}` } }).catch(() => {});
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(activityKey);
    location.replace(`/login?session=${reason}`);
  };

  setInterval(() => {
    if (ending) return;
    const now = Date.now();
    if (!document.hidden && now - lastActivity < 60000) touchServerSession();
    const idleAt = lastActivity + ADMIN_IDLE_MS;
    const deadline = Math.min(idleAt, maximumAt, tokenExpiresAt);
    const reason = idleAt <= maximumAt && idleAt <= tokenExpiresAt ? "idle"
      : maximumAt <= tokenExpiresAt ? "maximum" : "authentication";
    const remaining = deadline - now;
    if (remaining <= 0) { endSession(reason); return; }
    if (remaining > SESSION_WARNING_MS) {
      if (warning.open) warning.close();
      warningDismissed = false;
      return;
    }
    if (warningDismissed) return;
    const seconds = Math.ceil(remaining / 1000);
    const minutes = Math.floor(seconds / 60);
    const rest = seconds % 60;
    message.innerHTML = String(kv([["만료 시각", when(new Date(deadline).toISOString(), { seconds: true })], ["상태", `${minutes}분 ${rest}초`], ["만료 사유", reason === "idle" ? "유휴 시간" : reason === "maximum" ? "최대 로그인 시간" : "인증 세션"], ["재로그인", html`<a href="/login">로그인</a>`]]));
    keepUsing.hidden = reason !== "idle";
    currentWarningReason = reason;
    if (!warning.open) warning.showModal();
  }, 1000);
}

(function applyTheme() {
  const saved = localStorage.getItem(THEME_KEY);
  document.documentElement.dataset.theme = saved || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
})();

async function boot() {
  viewer = await api("/auth/me");
  viewer.admin = viewer.roles.includes("admin");
  if (viewer.admin) startAdminSessionGuard();
  const mobile = matchMedia("(max-width: 900px)");
  setNavCollapsed(mobile.matches || localStorage.getItem(NAV_KEY) === "true");
  mobile.addEventListener("change", () => setNavCollapsed(mobile.matches || localStorage.getItem(NAV_KEY) === "true"));
  window.addEventListener("hashchange", route);
  await route();
  if (viewer.kit && viewer.managed_required && !(viewer.managed_devices || []).some((d) => d.status === "active")) {
    ACTIONS["pc-kit"]();
  }
  refreshBadges(); setInterval(refreshBadges, 30000);
  refreshAlertBell(); setInterval(refreshAlertBell, 60000);
}
boot().catch((error) => { $("#view").innerHTML = String(html`<div class="note bad">${error.message}</div>`); });
