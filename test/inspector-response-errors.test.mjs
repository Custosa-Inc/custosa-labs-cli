/* T29 ER1 r2 (T29-P1-C1003): where validateResponse says a reply went wrong. The response schema's top level is a
 * oneOf of every reply kind, so ajv's first error came from the first branch (evaluate_response) and every nested
 * failure in a findings reply read as at "" (rule: required). P5's break sweep saw exactly that on detail reads
 * (C101, C106 item 2). The reply's own discriminator now picks the branch the error is reported from: `op` means a
 * findings reply, `error` an error reply. Whether a reply is valid is unchanged: the whole schema is still the gate. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { validateResponse } from "../lib/inspector/schema.mjs";

const LEDGER = { records: 3, answered: 0, unanswered: 3, problems: 0, ok: 0, not_applicable: 0, nothing_found: 0, open: 3, done: false };
const BASE = { goal: "check", session: "ps_" + "a".repeat(22), ledger: LEDGER, charged_units: 0,
  next_step: "3 of 3 records have no answer.", correlation_id: "corr_12345678" };

const finding = (fields) => ({
  object_id: `write-fields-allowlisted@${"ab12cd34".repeat(8)}`, state: "needs_review", grade: "E2", reason: "needs_dataflow",
  objects: ["src/a.ts"], evidence: [{ source: "rule", id: "write-fields-allowlisted.typescript-express.write", location: "src/a.ts:4" }],
  how_id: 0, facts_needed: [{ rule: "write_fields", candidate: "src/a.ts:4", fields }] });

const detail = (fields) => ({ ...BASE, op: "read", is_fetch_only: true, records: "1 of 3", hows: { 0: "A person checks it." },
  practices: [{ practice_id: "write-fields-allowlisted", title: "Writes take listed fields", guidance: null, reference: null,
    answer_codes: { problem: ["control_missing"], ok: ["control_at"], not_applicable: ["not_used"] },
    records: [{ id: "write-fields-allowlisted@src/a.ts", place: "src/a.ts", state: "needs_review", severity: "high",
      finding_ids: [`write-fields-allowlisted@${"ab12cd34".repeat(8)}`], findings: [finding(fields)] }] }],
  unanswered_ids: ["write-fields-allowlisted@src/a.ts"] });

const FIVE = ["data_shape", "parser", "owner_source", "server_fields_source", "linked_ids_source"];

test("a whole detail read is a lawful answer", () => {
  assert.equal(validateResponse(detail(FIVE)), null, JSON.stringify(validateResponse(detail(FIVE))));
});

test("a findings reply that breaks deep inside a finding names that place, not the top", () => {
  for (const fields of [[...FIVE, "handler"], ["data_shape", "not_a_field"]]) {
    const got = validateResponse(detail(fields));
    assert.notEqual(got, null);
    assert.ok(got.at.startsWith("/practices/0/records/0"), JSON.stringify(got));
  }
});

/* T29 ER1 r3 (P2's VERDICT T29-P2-C1536 low 1): a record is an anyOf of the short line and the record line, and the
 * short line's branch came first, so a bad field deep in a record line read as "/practices/0/records/0" (required:
 * the short line's evidence), a missing field that was never the cause. A record with a findings list is a record
 * line, and its error is reported from that branch, at the field. */
const AT = "/practices/0/records/0/findings/0/facts_needed/0/fields";
test("a bad field in a detail record line is named at the field, from the record line's branch", () => {
  assert.deepEqual(validateResponse(detail([...FIVE, "handler"])), { at: AT, keyword: "maxItems" });
  assert.deepEqual(validateResponse(detail(["data_shape", "not_a_field"])), { at: `${AT}/1`, keyword: "enum" });
  const short = detail(FIVE);
  short.practices[0].records = [{ id: "write-fields-allowlisted@src/a.ts", place: "src/a.ts", state: "needs_review",
    findings: 2, evidence: 7 }];
  assert.deepEqual(validateResponse(short), { at: "/practices/0/records/0/evidence", keyword: "type" },
    "a short line's error still comes from the short line");
});

test("an error reply that breaks names its own place in the error shape", () => {
  const got = validateResponse({ error: "rate_limited", next_step: "Wait.", correlation_id: "corr_12345678", retry_after_seconds: "soon" });
  assert.notEqual(got, null);
  assert.equal(got.at, "/retry_after_seconds", JSON.stringify(got));
  assert.equal(validateResponse({ error: "rate_limited", next_step: "Wait.", correlation_id: "corr_12345678", retry_after_seconds: 60 }), null);
});

test("a reply with neither op nor error keeps the old report, and the gate is the whole schema", () => {
  const got = validateResponse({ goal: "check" });
  assert.notEqual(got, null);
  assert.equal(typeof got.at, "string");
  assert.equal(typeof got.keyword, "string");
  // valid against its own branch only is not enough: a findings reply with an extra top-level key is still refused
  assert.notEqual(validateResponse({ ...detail(FIVE), stray: 1 }), null);
});
