import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { mountPolicyEditor } from "../gateway/app/agent_static/policy-editor.mjs";

const source = readFileSync(new URL("../gateway/app/agent_static/console.js", import.meta.url), "utf8");
const templates = new Function(source.slice(source.indexOf("class Raw "), source.indexOf("const short =")) +
  "return {html, raw};")();
const rule = { base: "P-AUTHZ-ALLOW-001", name: "<name>", action: "Block",
  when: [{ field: "tool.name", value: '"><img src=x>' }] };

function render(state) {
  const root = {}, badge = {};
  mountPolicyEditor(root, badge, state, [
    { editable: true, policy_id: rule.base, name: "기본 규칙", outcome: "허용" },
    { editable: false, policy_id: "EXCLUDED" },
  ], { ...templates, t: value => value, decisionChip: value => value, enforcement: "enforce" });
  return { body: root.innerHTML, badge: badge.textContent };
}

test("the policy route exposes a directly linkable editor tab", () => {
  const start = new Function(source.slice(source.indexOf("function policyStartTab"), source.indexOf("function policySourcePanel")) +
    "return policyStartTab;")();
  assert.equal(start({ configured_mode: "default" }, "editor", new URLSearchParams()), "editor");
  assert.match(source, /href="#\/policy\?t=editor"/);
});

test("overlay only offers editable rules and escapes user-provided names and values", () => {
  const { body } = render({ draft: { mode: "overlay", rules: [rule] } });
  assert.match(body, /P-AUTHZ-ALLOW-001/);
  assert.doesNotMatch(body, /EXCLUDED|<img|<name>/);
  assert.match(body, /&lt;name&gt;/);
  assert.match(body, /&quot;&gt;&lt;img/);
  for (const action of ["save", "apply", "validate", "rollback", "restore", "condition", "delete"])
    assert.ok(body.includes(`data-edit="${action}"`));
});

test("a saved blank organisation draft stays empty even with an active overlay", () => {
  const { body, badge } = render({ active: { mode: "overlay", rules: [rule], revision: 4 },
    draft: { mode: "replace", rules: [] }, rollback_ready: true });
  assert.match(badge, /v4/);
  assert.match(body, /모든 호출이 차단됩니다/);
  assert.doesNotMatch(body, /data-rule=|data-prop="base"/);
  assert.match(body, /data-edit="add"/);
});

test("an unavailable read cannot turn into a blank editable draft", () => {
  const { body } = render(null);
  assert.match(body, /role="alert"/);
  assert.doesNotMatch(body, /data-edit=/);
});
