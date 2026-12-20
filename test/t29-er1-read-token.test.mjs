/* T29 ER1 r3 (P2's VERDICT T29-P2-C1536 high 1): core counted a detail page as read when it sent it, so a reply this
 * inspector never passed on (a stream cut, a cancel, a timeout) still let an ok with second_look through. Core now
 * puts a read token on each record line a detail read sends (`read`), and an ok or not_applicable on a record that
 * needs a look must send every page's token back in the answer's `read` list. Here: the model sees the token, the
 * answer tool takes the list and sends it as given, and core's request schema and this tool agree on its shape. */
import { test } from "node:test";
import assert from "node:assert/strict";
import AjvModule from "ajv";
import { findingsText, toolsListResult } from "../lib/inspector/server.mjs";
import { ANSWER_NAME, READ_NAME, findingsArgs } from "../lib/inspector/tool.mjs";
import { validateResponse } from "../lib/inspector/schema.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const TOKEN = "0-1." + "0123456789abcdef".repeat(2);
const LEDGER = { records: 3, answered: 0, unanswered: 3, problems: 0, ok: 0, not_applicable: 0, nothing_found: 0, open: 3, done: false };
const BASE = { goal: "check", session: "ps_" + "a".repeat(22), ledger: LEDGER, charged_units: 0,
  next_step: "3 of 3 records have no answer.", correlation_id: "corr_12345678" };
const FINDING = { object_id: "rls-enabled@public.patients", state: "needs_review", grade: "E2", reason: "collector_failed",
  objects: ["public.patients"], evidence: [{ source: "rule", id: "rls-enabled.sql", location: "db/schema.sql:4" }], how_id: 0 };
const detail = (line) => ({ ...BASE, op: "read", is_fetch_only: true, records: "1 of 3", hows: { 0: "A person checks it." },
  practices: [{ practice_id: "rls-enabled", title: "RLS on patient tables", guidance: null, reference: null,
    answer_codes: { problem: ["control_missing"], ok: ["control_at"], not_applicable: ["not_used"] },
    records: [{ id: "rls-enabled@public.patients", place: "public.patients", state: "needs_review", severity: "critical",
      finding_ids: ["rls-enabled@public.patients"], findings: [FINDING], ...line }] }],
  unanswered_ids: ["rls-enabled@public.patients"] });
const answerTool = () => toolsListResult().tools.find((t) => t.name === ANSWER_NAME);

test("a detail reply's record line carries its read token, and the model sees it", () => {
  const reply = detail({ read: TOKEN });
  assert.equal(validateResponse(reply), null, JSON.stringify(validateResponse(reply)));
  assert.match(findingsText(reply), new RegExp(`"read":"${TOKEN}"`));
  assert.notEqual(validateResponse(detail({ read: "0-1.not-a-token" })), null, "a token out of shape is refused");
});

test("answer_findings takes a read list, entry and group, and sends it as given", () => {
  const valid = new Ajv({ strict: true }).compile(answerTool().inputSchema);
  const one = { id: "rls-enabled@public.patients", outcome: "ok", reason_code: "control_at", refs: ["public.patients"],
    read: [TOKEN, "1-3." + "f".repeat(32)], second_look: { agree: true, reason: "RLS is on with a policy per role." } };
  const group = { ids: ["rls-enabled@public.a", "rls-enabled@public.b"], outcome: "ok", reason_code: "control_at",
    refs: ["public.a"], read: [TOKEN] };
  for (const a of [one, group]) {
    const args = { session: BASE.session, answers: [a] };
    assert.ok(valid(args), JSON.stringify(valid.errors));
    assert.deepEqual(findingsArgs(ANSWER_NAME, args).answer[0].read, a.read);
  }
  for (const bad of [[], ["0-1.x"], [TOKEN, TOKEN], "0-1", Array.from({ length: 101 }, (_, i) => `0-${i + 1}.${"a".repeat(32)}`)]) {
    assert.equal(valid({ session: BASE.session, answers: [{ ...one, read: bad }] }), false, JSON.stringify(bad).slice(0, 80));
  }
});

// core's request.schema.json answer read, field for field but the description (GA1's core-contract test sends one too)
test("the tool's read list is core's request shape", () => {
  const { description, ...mine } = answerTool().inputSchema.properties.answers.items.properties.read;
  assert.equal(typeof description, "string");
  assert.deepEqual(mine, { type: "array", minItems: 1, maxItems: 100, uniqueItems: true,
    items: { type: "string", maxLength: 49, pattern: "^(0|[1-9][0-9]{0,6})-([1-9][0-9]{0,6})\\.([0-9a-f]{32})$" } });
});

test("the tools say to send every page's read value back", () => {
  const tools = toolsListResult().tools;
  assert.match(tools.find((t) => t.name === ANSWER_NAME).description, /\bread\b.*every page/);
  assert.match(tools.find((t) => t.name === READ_NAME).description, /\bread\b value/);
});
