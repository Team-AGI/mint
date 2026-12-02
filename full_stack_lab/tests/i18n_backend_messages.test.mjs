import test from "node:test";
import assert from "node:assert/strict";
import { makeTranslator } from "../gateway/app/agent_static/i18n.mjs";
import { EN } from "../gateway/app/agent_static/i18n-en.mjs";

const tr = makeTranslator(EN);
const HANGUL = /[가-힣]/;

const CASES = [
  ["로그인이 필요합니다.", "Sign-in required."],
  ["인증이 만료되었거나 유효하지 않습니다.", "The credential has expired or is not valid."],
  ["kim 계정을 승인했습니다.", "Approved the kim account."],
  ["kim 계정을 일시정지 상태로 변경했습니다.", "Changed the kim account to Paused."],
  ["kim 계정의 아이디를 lee(으)로 바꿨습니다.", "Changed the ID of the kim account to lee."],
  ["관리자 계정이 필요합니다.", "An administrator account is required."],
  ["승인할 수 없습니다: 도구 없음", "Cannot approve: No tools"],
  ["이미 접수된 아이디입니다.", "This ID has already been submitted."],
  ["게이트웨이에 등록했습니다 · /mcp/docs/ · 2026-12-30까지", "Registered on the gateway · /mcp/docs/ · until 2026-12-30"],
  ["등록되지 않은 서버입니다: docs", "Server not registered: docs"],
  ["서버가 제공하지 않는 도구: read_file", "Tool not provided by the server: read_file"],
  ["이 서버에 등록된 도구가 아닙니다: write_file", "This tool is not registered on this server: write_file"],
  ["사유를 10자 이상 적으세요.", "Enter a reason of at least 10 characters."],
  ["원격 MCP 서비스는 HTTPS 주소만 등록할 수 있습니다. 암호화되지 않은 http 주소는 쓸 수 없습니다.", "A remote MCP service can only be registered with an HTTPS address. An unencrypted http address cannot be used."],
  ["관리자만 승인을 번복할 수 있습니다.", "Only administrators can reverse an approval."],
  ["승인 요청의 10분 유효시간이 지났습니다.", "The 10-minute validity of the approval request has passed."],
  ["이미 중지된 서버입니다.", "This server is already suspended."],
  ["이 장치에는 telemetry 권한이 없습니다.", "This device has no telemetry permission."],
  ["내부 대역만 지정할 수 있습니다: 8.8.8.0/24", "Only internal ranges can be specified: 8.8.8.0/24"],
  ["도구 결과가 1048576 byte 상한을 넘었습니다.", "The tool result exceeds the 1048576 byte limit."],
  ["관찰 모드입니다. 집행 모드였다면 차단(POL-E-17)로 처리됐습니다.", "Observe mode. In enforce mode it would have been handled as Block (POL-E-17)."],
  ["자동 중지된 서버입니다.", "This server is auto-suspended."],
  ["웹훅 주소가 연결을 거부했습니다.", "The webhook address refused the connection."],
  ["수신 서버가 HTTP 502로 응답했습니다.", "The receiving server responded with HTTP 502."],
  ["새 도구 발견", "New tool found"],
  ["승인되지 않은 서버 간 전달입니다(출발 서버: docs). 관리자에게 서버 간 전달 승인을 요청하세요.", "This is a server-to-server transfer that is not approved (source server: docs). Ask an administrator to approve the server-to-server transfer."],
  ["본인 확인이 필요합니다. MINT 직원 화면의 확인 요청에서 작업 내용을 확인한 뒤 다시 요청하세요.", "Identity confirmation is required. Check the action in Confirmation requests on the MINT employee screen, then request again."],
  ["도구 이용 기한이 지났습니다. 범위 재심사·재승인 전에는 실행할 수 없습니다.", "The tool usage period has passed. It cannot run until the scope is reviewed and approved again."],
  ["신청했습니다.", "Request submitted."],
  ["신청했습니다. 공급자 평판이 ‘높음’이 아니어서 관리자 승인을 기다립니다.", "Request submitted. Waiting for administrator approval because the supplier reputation is not \"High\"."],
  ["3 (4일 전)", "3 (4 days ago)"],
  ["더보기", "More"],
  ["[상위 전달] 1차 담당자에게 전달하지 못해 전달합니다.", "[Escalation] Forwarded because the primary contact could not be reached."],
  ["보류: x / y", "On hold: x / y"],
  ["출처 정보 누락: a, b", "Missing provenance: a, b"],
  ["위험 등급 입력 누락: a, b", "Missing risk tier inputs: a, b"],
  ["허용한 이미지 저장소가 아닙니다: a, b", "Not an allowed image repository: a, b"],
  ["관리 계정은 엔드포인트에서 차단 · a", "Managed account is blocked on the endpoint · a"],
  ["운영자 3건 · 직원 2건 · 점검 필요 1건", "Operator 3 · Employee 2 · 1 to review"],
  ["설정에서 변경", "Change in settings"],
];

test("backend messages translate to English", () => {
  for (const [ko, en] of CASES) assert.equal(tr.translate(ko), en, ko);
});

test("English output of the sample messages has no Hangul left", () => {
  for (const [ko] of CASES) {
    const out = tr.translate(ko);
    assert.ok(!HANGUL.test(out), `${ko} => ${out}`);
  }
});

test("every placeholder in a translated value refers to a placeholder of its key", () => {
  for (const [key, value] of Object.entries(EN)) {
    const slots = (key.match(/\{n?\}/g) || []).length;
    for (const m of value.matchAll(/\{(\d+)\}/g)) assert.ok(Number(m[1]) >= 1 && Number(m[1]) <= slots, `${key} => ${value}`);
  }
});
