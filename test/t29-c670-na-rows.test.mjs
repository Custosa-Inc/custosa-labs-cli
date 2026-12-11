/* T29-P1-C670 item 2 (tracker EV27): a row can say not_applicable with a reason code. The CLI sends the reason code
 * with it, and refuses before send, as core does (bad_reason), a not_applicable row without a code it takes or any
 * other row with one. Core decides whether the place is one its facts name (unbound_place). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { REASON_CODES, ROW_NA_CODES, ROW_OUTCOMES, rowsForSend } from "../lib/inspector/tool.mjs";

test("a not_applicable row goes with its reason code and nothing else of the row's own", () => {
  const out = rowsForSend([
    { practice_id: "ai-log-retention", at: "package.json:1", outcome: "not_applicable", reason_code: "no_model_use",
      note: "no AI SDK in the manifest" },
    { practice_id: "rls-forced", object: "public.visits", outcome: "not_applicable", reason_code: "not_used" },
  ]);
  assert.deepEqual(out.refused, []);
  assert.deepEqual(out.rows, [
    { practice_id: "ai-log-retention", at: "package.json:1", outcome: "not_applicable", reason_code: "no_model_use" },
    { practice_id: "rls-forced", object: "public.visits", outcome: "not_applicable", reason_code: "not_used" },
  ]);
});

test("a not_applicable row names a reason it takes, and no other row names one (bad_reason)", () => {
  const out = rowsForSend([
    { practice_id: "p-one", at: "a.ts:1", outcome: "not_applicable" },
    { practice_id: "p-one", at: "a.ts:2", outcome: "problem", reason_code: "not_used" },
    { practice_id: "p-one", at: "a.ts:3", outcome: "not_applicable", reason_code: "control_at" },
    { practice_id: "p-one", at: "a.ts:4", outcome: "not_applicable", reason_code: "sk_live_0123456789abcdef" },
  ]);
  assert.deepEqual(out.rows, []);
  assert.deepEqual(out.refused, [0, 1, 2, 3].map((i) => ({ i, reason: "bad_reason" })));
});

test("the not_applicable codes are reason codes core knows, and the outcome is one core takes", () => {
  assert.ok(ROW_OUTCOMES.includes("not_applicable"));
  assert.ok(ROW_NA_CODES.every((c) => REASON_CODES.includes(c)));
  assert.ok(!ROW_NA_CODES.some((c) => ["control_at", "control_missing", "control_partial", "handled_by_platform",
    "retrieval_filtered_at", "tools_scoped_at"].includes(c)));
});
