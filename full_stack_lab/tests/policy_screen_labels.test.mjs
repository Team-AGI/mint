import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("../gateway/app/agent_static/console.js", import.meta.url), "utf8");
const line = (name) => source.split("\n").find((row) => row.startsWith(`const ${name} =`));
const { POLICY_TARGET, policyGroupCount } = new Function(`${line("POLICY_TARGET")}\n${line("policyGroupCount")}\nreturn { POLICY_TARGET, policyGroupCount };`)();

test("the group header shows shown and total only while filtering", () => {
  assert.equal(policyGroupCount(5, 5, false), "");
  assert.equal(policyGroupCount(3, 5, true), "3 / 5");
  assert.equal(policyGroupCount(5, 5, true), "");
});

test("every policy target in the catalog has a Korean label", () => {
  const catalog = JSON.parse(readFileSync(new URL("../gateway/app/organization_policies.json", import.meta.url), "utf8"));
  const names = new Set((catalog.policies || catalog).map((p) => p.name));
  for (const name of names) if (!/[가-힣]/.test(name)) assert.ok(POLICY_TARGET[name], name);
});

const methods = source.slice(source.indexOf("const POLICY_SOURCES ="), source.indexOf("ROUTES.policy = async"));
const view = new Function(source.slice(source.indexOf("class Raw "), source.indexOf("const short =")) +
  'const panel = (title, body) => String(body), engineChip = () => "engine";\n' +
  methods + "\nreturn {policyStartTab,policySourcePanel};")();

test("custom and unknown sources open the engine ledger without hiding explicit tabs", () => {
  for (const mode of ["replace", "overlay", undefined]) {
    const ledger = { configured_mode: mode };
    assert.equal(view.policyStartTab(ledger, "", new URLSearchParams()), "ledger");
    assert.equal(view.policyStartTab(ledger, "organization", new URLSearchParams()), "organization");
    assert.equal(view.policyStartTab(ledger, "", new URLSearchParams("stage=run")), "organization");
  }
  assert.equal(view.policyStartTab({configured_mode:"default"}, "", new URLSearchParams()), "organization");
});

test("the engine name is escaped, and a failed read cannot claim an active distribution policy", () => {
  const body = view.policySourcePanel({configured_mode:"replace", source_state:"loaded",
    policy_set:{name:"<Org>"}, policies:[{}]});
  assert.match(body, /&lt;Org&gt;/);
  assert.match(body, /조직 정책만/);
  assert.match(body, /check --mode replace/);
  const unknown = view.policySourcePanel({source_state:"unavailable"});
  assert.match(unknown, /확인 불가/);
  assert.match(unknown, /조회 실패/);
  assert.doesNotMatch(unknown, /배포판 기본/);
});
