/* T29 Line B, B1b (T29-P1-C1090, T29-P2-C1743): core's check reply names each practice once. index.practices is one
 * line per practice, by id ("failed; high; fail 32; records 32, unanswered 32; row owed"), and index.show_person,
 * records.by_practice and rows_missing are gone. The text the assistant reads takes the owed rows and each practice's
 * fail count from those lines. T29-P5-C218 low 1: the sent-earlier line starts with core's key, texts_earlier. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { textFor, findingsText } from "../lib/inspector/server.mjs";
import { INSTRUCTIONS, RECORD_DESCRIPTION } from "../lib/inspector/tool.mjs";
import { EVALUATE_OK } from "./stub-evaluator.mjs";

const flat = (s) => s.replace(/\s+/g, " ");
const LINES = {
  "audit-log": "failed; high; fail 13; records 13, unanswered 13",
  "phi-responses-not-cached": "failed; high; fail 32; records 32, unanswered 32; row owed",
  "rls-enabled": "failed; high; fail 5; records 5, unanswered 5; row owed",
  "framework-auth-bypass-versions": "passed; critical; pass 1; records 0, unanswered 0",
};
const COUNTS = (extra = {}) => ({
  by_state: { pass: 1, fail: 50, not_applicable: 0, needs_review: 0, unknown: 0, error: 0 }, by_severity: { high: 50, critical: 1 },
  by_state_and_severity: [{ state: "fail", severity: "high", count: 50 }, { state: "pass", severity: "critical", count: 1 }], ...extra });
const INDEX = (counts, practices = LINES) => ({ result_counts: counts, practice_line: "index.practices has one line per practice",
  practices, questions: [], concerns: [], fixes: [], lists: [] });
const NAMED = [{ practice_id: "phi-responses-not-cached", count: 32 }, { practice_id: "rls-enabled", count: 5 }];

test("each named verdict's count is checked against its practice's one line, so the counted-once total stands", () => {
  const text = textFor({ ...EVALUATE_OK, index: INDEX(COUNTS({ fail_by_practice_verdict: NAMED,
    fail_counting_verdicts_once: 15 })) }, { full: false });
  assert.match(text, /15 failing \(50 lines\)/);
  assert.match(text, /32 lines are one verdict on phi-responses-not-cached, 5 one verdict on rls-enabled/);
});

test("a named count that isn't its practice's fail count on its line drops the counted-once total (fail closed)", () => {
  const lines = { ...LINES, "rls-enabled": "failed; high; fail 6; records 6, unanswered 6" };
  const text = textFor({ ...EVALUATE_OK, index: INDEX(COUNTS({ fail_by_practice_verdict: NAMED,
    fail_counting_verdicts_once: 15 }), lines) }, { full: false });
  assert.doesNotMatch(text, /15 failing/);
  assert.match(text, /50 failing/);
});

test("the owed rows are counted from the lines that say row owed, with no rows_missing", () => {
  const text = textFor({ ...EVALUATE_OK, status: "in_progress", index: INDEX(COUNTS()) }, { full: false });
  assert.match(text, /^2 practices still have no row \(row owed in index\.practices\): the run isn't done\.$/m);
  const none = textFor({ ...EVALUATE_OK, index: INDEX(COUNTS(), { "audit-log": LINES["audit-log"] }) }, { full: false });
  assert.doesNotMatch(none, /no row/);
});

test("the sent-earlier line starts with core's key, texts_earlier (P5 C218 low 1)", () => {
  const earlier = { practices: ["no-trackers-on-signed-in"], decision_evidence: [25, 26], hows: [10] };
  const text = findingsText({ op: "read", records: 1, practices: [], texts_earlier: earlier });
  assert.match(text, /^texts_earlier \(sent earlier this session, not repeated here; read_findings texts sends any again\): \{/m);
});

test("the tool texts name index.practices, never show_person or rows_missing", () => {
  assert.doesNotMatch(INSTRUCTIONS + RECORD_DESCRIPTION, /show_person|rows_missing/);
  assert.match(flat(INSTRUCTIONS), /Show the person index\.practices lines as is; only passed means passed\./);
  assert.match(RECORD_DESCRIPTION, /The run is done when no line in index\.practices says row owed\./);
});
