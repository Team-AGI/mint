import test from "node:test";
import assert from "node:assert/strict";
import { intakeLights } from "../gateway/app/agent_static/screens.mjs";

const tones = (r) => Object.fromEntries(intakeLights(r).map(([key, , tone]) => [key, tone]));

test("remote request: supplier grade drives reputation, code is not applicable", () => {
  const r = { intake_kind: "remote-endpoint", evidence: { supplier_reputation: { grade: "trusted" }, intake_contract: { tools: [{ name: "a", warnings: [] }] } } };
  assert.deepEqual(tones(r), { reputation: "allow", code: "na", description: "allow" });
});

test("tool description warning turns the light to caution, missing contract is unchecked", () => {
  const warned = { intake_kind: "remote-endpoint", evidence: { supplier_reputation: { grade: "trusted" }, intake_contract: { tools: [{ name: "a", warnings: ["x"] }] } } };
  assert.equal(tones(warned).description, "alert");
  assert.equal(tones({ intake_kind: "remote-endpoint", evidence: {} }).description, "outline");
});

test("source request: worst of supplier and package grade, scanner counts decide the code light", () => {
  const base = { intake_kind: "repository", evidence: { supplier_reputation: { grade: "trusted" }, reputation_summary: { grade: "failed" }, scanners: { trivy: { status: "DONE" } }, critical: 0, high: 0 } };
  assert.deepEqual(tones(base), { reputation: "block", code: "allow", description: "outline" });
  assert.equal(tones({ ...base, evidence: { ...base.evidence, high: 2 } }).code, "alert");
  assert.equal(tones({ ...base, evidence: { ...base.evidence, critical: 1 } }).code, "block");
  assert.equal(tones({ ...base, evidence: { ...base.evidence, scanners: {} } }).code, "outline");
});
