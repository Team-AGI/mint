const MODES = { overlay: "기본 규칙 일부 수정", replace: "조직 규칙만 사용" };
const FIELDS = { "tool.server": "서버 ID", "tool.name": "도구 이름", "tool.action": "도구 동작",
  "principal.role": "사용자 역할", "principal.department": "부서", "resource.data_class": "자료 등급" };
const VALUES = { "tool.action": { r: "읽기", w: "쓰기", x: "외부 전송" },
  "resource.data_class": { public: "공개", nonimportant: "일반", important: "중요" } };
const EFFECTS = { Block: "차단", Alert: "경보 후 허용", Allow: "허용" };
const CASES = { "first-rule": "첫 규칙의 조건을 넣은 호출", normal: "기본 호출", "new-tool": "미등록 도구",
  "unapproved-connection": "미승인 연결", "unapproved-listener": "미승인 수신 대기",
  "call-burst": "호출 급증", "repeated-denials": "반복 차단" };
const SUCCESS = { save: "초안을 저장했습니다. 현재 판정은 그대로입니다.", validate: "검증이 끝났습니다. 현재 판정은 그대로입니다.",
  apply: "검증한 규칙을 적용했습니다.", rollback: "직전 적용본으로 되돌렸습니다.", restore: "서버 배포본을 사용합니다." };

export function mountPolicyEditor(root, badge, initial, ledger, { html, raw, gw, t, decisionChip, detailText, enforcement }) {
  if (!initial) {
    badge.textContent = t("조회 실패");
    root.innerHTML = String(html`<p role="alert">편집기를 불러오지 못했습니다. 새로 고침 후 다시 시도하세요.</p>`);
    return;
  }
  const targets = ledger.filter((entry) => entry.editable);
  const drafts = { overlay: [], replace: [] };
  let state = initial, mode = state.draft?.mode || state.active?.mode || "overlay";
  for (const source of [state.active, state.draft]) if (source) drafts[source.mode] = structuredClone(source.rules);
  let samples = [], busy = false;
  const summary = (doc) => doc ? `${t(MODES[doc.mode])} · v${doc.revision} · ${t(`${doc.rules.length}개 규칙`)}` : t("서버 배포본");
  const choices = (opts, selected) => Object.entries(opts).map(([key, value]) =>
    html`<option value="${key}" ${key === selected ? raw("selected") : ""}>${value}</option>`);
  const button = (action, label, disabled = false, style = "") => html`<button class="btn ${style}" type="button"
    data-edit="${action}" ${disabled ? raw("disabled") : ""}>${label}</button>`;
  const fieldInput = ({ field, value }) => VALUES[field]
    ? html`<select data-prop="value">${choices(VALUES[field], value)}</select>`
    : html`<input data-prop="value" required maxlength="200" value="${value}" placeholder="정확한 값 입력" />`;
  function ruleCard(rule, index) {
    const current = targets.find((p) => p.policy_id === rule.base);
    return html`<section class="edit-rule" data-rule="${index}">
      <div class="edit-row"><b>규칙 ${index + 1}</b>
        ${mode === "replace" ? html`${button("up", "위로", !index, "sm")}${button("down", "아래로", index === drafts[mode].length - 1, "sm")}` : ""}
        ${button("delete", "규칙 삭제", false, "sm")}</div>
      ${mode === "overlay" ? html`<label>수정할 기본 규칙
        <select data-prop="base" required>
          <option value="">기본 규칙 선택</option>
          ${targets.map((p) => html`<option value="${p.policy_id}" ${rule.base === p.policy_id ? raw("selected") : ""}
            ${drafts.overlay.some((r) => r !== rule && r.base === p.policy_id) ? raw("disabled") : ""}>${p.policy_id} · ${t(p.name)} · ${p.outcome}</option>`)}
        </select></label>
        ${current ? html`<p class="muted">${current.purpose}</p>` : rule.base ? html`<p role="alert">현재 변경할 수 없는 규칙입니다. ${rule.base}</p>` : ""}` : ""}
      <div class="edit-fields"><label>규칙 이름 및 판정 사유<input required maxlength="140" data-prop="name"
        placeholder="예) 외부 저장소 쓰기 차단" value="${rule.name}" /></label>
        <label>일치할 때<select data-prop="action">${choices(EFFECTS, rule.action)}</select></label></div>
      <div class="edit-row"><strong>${rule.when.length ? "모든 조건이 일치할 때" : mode === "overlay" ? "기본 규칙이 일치할 때마다" : "모든 호출에 적용"}</strong>
        ${button("condition", "조건 추가", rule.when.length >= Object.keys(FIELDS).length, "sm")}</div>
      ${rule.when.map((cond, j) => html`<div class="edit-condition" data-cond="${j}">
        <label>조건<select data-prop="field">${choices(Object.fromEntries(Object.entries(FIELDS)
          .filter(([key]) => !rule.when.some((other) => other !== cond && other.field === key))), cond.field)}</select></label>
        <label>일치하는 값${fieldInput(cond)}</label>${button("remove", "조건 삭제", false, "sm")}
      </div>`)}
    </section>`;
  }

  function render(message = "", error = false) {
    const rules = drafts[mode];
    const changed = (rules.length || state.draft) && (mode !== state.draft?.mode ||
      JSON.stringify(rules) !== JSON.stringify(state.draft?.rules));
    badge.textContent = summary(state.active);
    root.innerHTML = String(html`<section class="panel edit-panel">
      <div class="edit-row"><h2>현재 적용 중</h2><strong>${summary(state.active)}</strong>
        ${button("rollback", "직전 적용본으로 원복", !state.rollback_ready)}
        ${button("restore", "서버 배포본으로 복원", !state.active)}</div>
      ${state.rollback_ready ? html`<p class="muted">원복 대상 · ${summary(state.previous)}</p>` : ""}
      ${state.active ? html`<details><summary>적용한 규칙 보기</summary>
        <ol>${state.active.rules.map((r) => html`<li>${r.base} ${r.name} · ${r.when.map((c) => `${t(FIELDS[c.field])} = ${c.value}`).join(" / ")} ${decisionChip(r.action)}</li>`)}</ol>
        ${button("load", "적용본을 초안에 불러오기")}</details>` : ""}
      ${enforcement === "monitor" ? html`<p>관찰 모드에서는 일부 차단이 기록으로만 남습니다.</p>` : ""}
    </section>
    <form class="panel edit-panel" aria-label="정책 초안">
      <div class="edit-row"><h2>정책 초안</h2><span class="muted" data-dirty>${changed ? "저장하지 않은 변경 사항" : state.draft ? html`저장된 초안 · ${MODES[state.draft.mode]}` : "저장된 초안 없음"}</span></div>
      <div class="edit-modes" role="group" aria-label="편집 방식">
        ${Object.entries(MODES).map(([key, label]) => html`<button type="button" data-edit="${key}" aria-pressed="${String(mode === key)}">
          <b>${label}</b><span>${key === "overlay" ? "선택한 규칙의 동작만 바꿉니다. 나머지 규칙과 우선순위는 유지됩니다."
            : "빈 초안에서 시작합니다. 위에서 처음 일치한 규칙을 사용하고 나머지 호출은 차단합니다."}</span></button>`)}
      </div>
      <p class="muted">이 화면에서는 도구 호출을 판정합니다. 사용자 인증과 도입 승인, PC 관리는 그대로 유지됩니다.</p>
      ${rules.map(ruleCard)}
      ${mode === "overlay" && !targets.length ? html`<p role="alert">수정 가능한 기본 규칙이 없습니다. 엔진 관리대장을 확인하세요.</p>` : ""}
      ${mode === "replace" && !rules.length ? html`<p class="edit-warning">규칙이 비어 있습니다. 이대로 적용하면 모든 호출이 차단됩니다.</p>` : ""}
      <div class="edit-row">
        ${button("add", mode === "overlay" ? "기본 규칙 선택" : "규칙 추가", rules.length >= 64 || (mode === "overlay" && rules.length >= targets.length))}
        ${rules.length ? button("clear", "빈 초안으로 시작") : ""}
      </div>
      <div class="edit-row edit-actions">
        <span class="muted">현재 선택한 방식의 초안만 저장됩니다.</span>
        ${button("save", "초안 저장")}${button("validate", "판정 미리 보기")}${button("apply", "검증 후 적용", false, "primary")}
      </div>
    </form>
    <p data-feedback tabindex="-1" role="${error ? "alert" : "status"}">${message}</p>
    ${samples.length ? html`<section class="panel edit-panel" data-results><h2>정책 엔진 판정 예시</h2>
       <p class="muted">합성 입력으로 검사했습니다. 실제 도구는 호출하지 않았습니다.</p>
       ${samples.map((s) => html`<div class="edit-result"><b>${CASES[s.case]}</b>${decisionChip(s.decision)}
         <span>${s.reason}<span class="sub mono">${s.policy_id}</span></span></div>`)}
    </section>` : ""}`);
    if (message) root.querySelector("[data-feedback]").focus();
  }

  function dirty() {
    samples = [];
    root.querySelector("[data-results]")?.remove();
    root.querySelector("[data-feedback]").textContent = "";
    root.querySelector("[data-dirty]").textContent = t("저장하지 않은 변경 사항");
  }
  function readChange(target) {
    const prop = target.dataset.prop;
    if (!prop) return;
    const rule = drafts[mode][Number(target.closest("[data-rule]").dataset.rule)];
    const cond = target.closest("[data-cond]");
    const item = cond ? rule.when[Number(cond.dataset.cond)] : rule;
    item[prop] = target.value;
    if (prop === "field") item.value = Object.keys(VALUES[target.value] || {})[0] || "";
    if (prop === "base" || prop === "field") {
      const index = [...root.querySelectorAll("[data-prop]")].indexOf(target);
      render();
      root.querySelectorAll("[data-prop]")[index]?.focus();
    }
    dirty();
  }
  root.oninput = ({ target }) => { if (target.tagName === "INPUT") readChange(target); };
  root.onchange = ({ target }) => { if (target.tagName === "SELECT") readChange(target); };
  root.onsubmit = (event) => event.preventDefault();
  root.onclick = async (event) => {
    const el = event.target.closest("[data-edit]");
    if (!el || busy) return;
    const action = el.dataset.edit;
    const rules = drafts[mode];
    const index = Number(el.closest("[data-rule]")?.dataset.rule);
    const rule = rules[index];
    const clean = ["restore", "rollback"].includes(action);
    if (action in SUCCESS) {
      if (!clean && !root.querySelector("form").reportValidity()) return;
      busy = true;
      root.setAttribute("aria-busy", "true");
      root.querySelectorAll("button,select,input").forEach((field) => field.disabled = true);
      root.querySelector("[data-feedback]").textContent = t("처리 중…");
      try {
        const body = { revision: state.revision };
        if (!clean) body.draft = { mode, rules };
        const response = await gw(`policy/editor/${action}`, { method: "POST", body });
        state = response.state;
        if (action === "save" || action === "apply") drafts[mode] = structuredClone(state.draft.rules);
        samples = response.samples;
        render(SUCCESS[action]);
      } catch (err) {
        samples = [];
        render(detailText(err.detail) || err.message, true);
      } finally {
        busy = false;
        root.removeAttribute("aria-busy");
      }
      return;
    }
    let focus = index;
    if (action in MODES) mode = action;
    else if (action === "clear") drafts[mode] = [];
    else if (action === "load") {
      mode = state.active.mode;
      drafts[mode] = structuredClone(state.active.rules);
    } else if (action === "add") {
      focus = rules.length;
      rules.push({ base: "", name: "", action: "Block", when: mode === "replace" ? [{ field: "tool.server", value: "" }] : [] });
    } else if (action === "condition") {
      const field = Object.keys(FIELDS).find((f) => !rule.when.some((c) => c.field === f));
      rule.when.push({ field, value: Object.keys(VALUES[field] || {})[0] || "" });
    } else if (action === "remove") rule.when.splice(Number(el.closest("[data-cond]").dataset.cond), 1);
    else if (action === "delete") rules.splice(index, 1);
    else {
      focus += action === "up" ? -1 : 1;
      [rules[index], rules[focus]] = [rules[focus], rules[index]];
    }
    render();
    dirty();
    const card = root.querySelector(`[data-rule="${focus}"]`);
    if (action in MODES) root.querySelector(`[data-edit="${action}"]`).focus();
    else if (action === "condition") card?.querySelector("[data-cond]:last-child select")?.focus();
    else (card?.querySelector("[data-prop]") || root.querySelector('[data-edit="add"]')).focus();
  };
  render();
}
