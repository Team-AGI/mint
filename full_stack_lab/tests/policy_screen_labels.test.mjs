import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("../gateway/app/agent_static/console.js", import.meta.url), "utf8");
const line = (name) => source.split("\n").find((row) => row.startsWith(`const ${name} =`));
const { POLICY_TARGET, policyGroupCount } = new Function(`${line("POLICY_TARGET")}\n${line("policyGroupCount")}\nreturn { POLICY_TARGET, policyGroupCount };`)();

test("the group header shows shown and total only while filtering", () => {
  assert.equal(policyGroupCount(5, 5, 0, 0, false), "정책 5");
  assert.equal(policyGroupCount(3, 5, 0, 0, true), "정책 3 / 5");
  assert.equal(policyGroupCount(5, 5, 0, 0, true), "정책 5");
  assert.equal(policyGroupCount(2, 5, 1, 4, true), "정책 2 / 5 · 수동 1 · 조정 가능한 값 4");
});

test("every policy target in the catalog has a Korean label", () => {
  const catalog = JSON.parse(readFileSync(new URL("../gateway/app/organization_policies.json", import.meta.url), "utf8"));
  const names = new Set((catalog.policies || catalog).map((p) => p.name));
  for (const name of names) if (!/[가-힣]/.test(name)) assert.ok(POLICY_TARGET[name], name);
});
