import test from "node:test";
import assert from "node:assert/strict";
import { confirmPanel } from "../gateway/app/agent_static/my.mjs";

const esc = (v) => String(v).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
const html = (strings, ...values) => new Raw(strings.reduce((out, s, i) => out + s + (i < values.length
  ? [].concat(values[i]).map((v) => (v instanceof Raw ? v.s : esc(v ?? ""))).join("") : ""), ""));
const c = { html, chip: (t, l) => html`<i>${l}</i>`, panel: (t, b) => html`<section>${t}${b}</section>`, empty: (l) => html`<p>${l}</p>`,
  when: (v) => v, short: (s, n) => String(s).slice(0, n) };
const row = (id, status, extra = {}) => ({ id, status, operation: "delete", server_id: "files", tool_name: "delete_note", target: "/a.txt",
  recipient: "", display: { arguments: [{ name: "path", value: "/a.txt" }, { name: "body", value: "x".repeat(200) }] }, created_at: "t", ...extra });

test("pending requests show target, arguments and both buttons; long values fold", () => {
  const { n, body } = confirmPanel(c, [row("1", "PENDING"), row("2", "USED")]);
  const out = String(body);
  assert.equal(n, 1);
  assert.match(out, /data-act="self-confirm" data-id="1" data-decision="confirm"/);
  assert.match(out, /data-decision="reject"/);
  assert.doesNotMatch(out, /data-id="2" data-decision/);
  assert.match(out, /\/a\.txt/);
  assert.match(out, /<details>/);
});

test("values are escaped", () => {
  const { body } = confirmPanel(c, [row("1", "PENDING", { target: '"><img src=x>' })]);
  assert.doesNotMatch(String(body), /<img/);
});
