// T29 tracker H4 slice 3a (P3 C1115): core refuses a bad decision alone, in decisions_refused, and takes the rest.
// The summary names each one by index, field and reason, and a refused decision never gets the decider_ref note
// (it was not taken, so its line staying open says nothing about a missing role).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, DECISION_NOTES } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

test("the summary names each decision refused alone, by index, field and reason", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  const text = textFor({ ...EVALUATE_OK, decisions_refused: [{ i: 0, reason: "decision_taken", at: "/decisions/0/object_id" },
    { i: 2, reason: "bad_option", at: "/decisions/2/option" }] }, { full: false });
  assert.match(text, /Decisions: 2 refused alone \(decisions_refused\), the others were taken: decisions\[0\]\.object_id \(decision_taken\), decisions\[2\]\.option \(bad_option\)\. Fix those and send only them again\./);
  assert.doesNotMatch(textFor({ ...EVALUATE_OK }, { full: false }), /refused alone/);
});

const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const TOKEN = `phisc_${"t".repeat(43)}`;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
const OPTIONS = [
  { id: "not_applicable", label: "This doesn't apply", settles_as: "not_applicable", readiness: "decided by a person" },
  { id: "pass", label: "It is in place", settles_as: "pass", readiness: "decided by a person" },
  { id: "fail", label: "It isn't in place", settles_as: "fail", readiness: "blocks (fail)" },
  { id: "unsure", label: "Not sure", settles_as: null, readiness: "stays open" },
];
const INDEX = { result_counts: { by_state: { pass: 0, fail: 0, not_applicable: 0, needs_review: 2, unknown: 0, error: 0 },
  by_severity: {}, by_state_and_severity: [] }, practices: {}, questions: [], concerns: [], fixes: [], lists: [] };
const line = (object_id) => ({ object_id, practice_id: object_id.split("@")[0], title: "t", severity: "medium", area: "access",
  state: "needs_review", grade: "E5", reason: "no_rule_for_stack", objects: [], evidence: [], how: "h",
  decision: { object_id, question: "q?", why_asked: "assistant_could_not_decide", scope: "s", evidence: [], options: OPTIONS,
    saw: { matched: "nothing", stack_count: 1, files_covered: 3 } } });
const lineRead = (body, detail) => ({ goal: body.goal, session: body.session, select: body.select, part: "detail", matched: 1,
  results: [{ finding: detail.object_id, practice_id: detail.practice_id, object: detail.object_id, state: detail.state,
    severity: detail.severity, detail }], is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" });

test("a decision core refused alone gets no decider_ref note; a taken one still does", async () => {
  const root = temp("h4-decisions-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  const configDir = join(temp("h4-decisions-cfg-"), "custosa");
  const s = await stub((call) => ({ status: 200, json: call.body.select ? lineRead(call.body, line(call.body.select.finding))
    : { ...EVALUATE_OK, index: INDEX, decisions_refused: [{ i: 0, reason: "bad_option", at: "/decisions/0/option" }] } }));
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false, buildOptions: quiet,
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck({ goal: "check", session: EVALUATE_OK.session, decisions: [{ object_id: "a-b", option: "pass" },
      { object_id: "c-d", option: "pass" }] }, { roots: [root] });
    assert.deepEqual(out.local_notes, [DECISION_NOTES.decider_ref_needed.replace("{ids}", "c-d")]);
  } finally { await s.close(); }
});

// CLI slice 4: the CLI's own checks of one decision (decided_by sent, an option with no person at the machine in CI,
// the item schema) refuse that decision alone, never sent; the rest go on, and core's indexes map back to the call's.
test("splitItems takes out each decision the CLI refuses, by index, field and reason, and maps core's back", async () => {
  const { splitItems } = await import("../lib/inspector/server.mjs");
  const { TOOLS, withItemsRefused } = await import("../lib/inspector/tool.mjs");
  const good = { object_id: "rls-enabled", decision: "declined" };
  const decisions = [{ object_id: "a-b", decision: "accepted", decided_by: "person" }, good, { object_id: "c-d", decision: "maybe" },
    "not a decision", { object_id: "e-f", option: "pass" }, { object_id: "g-h", decision: "accepted" }];
  const ci = process.env.CI;
  process.env.CI = "true";
  let split;
  try { split = splitItems(TOOLS[0].name, { goal: "check", session: EVALUATE_OK.session, decisions }); } finally {
    if (ci === undefined) delete process.env.CI; else process.env.CI = ci;
  }
  assert.deepEqual(split.args.decisions, [good, { object_id: "g-h", decision: "accepted" }]);
  assert.deepEqual(split.refused.decisions, [{ i: 0, reason: "bad_decided_by", at: "/decisions/0/decided_by" },
    { i: 2, reason: "bad_decision", at: "/decisions/2/decision" }, { i: 3, reason: "bad_item", at: "/decisions/3" },
    { i: 4, reason: "no_person_in_ci", at: "/decisions/4/option" }]);
  const answer = withItemsRefused({ ...EVALUATE_OK, decisions_refused: [{ i: 1, reason: "unknown_object", at: "/decisions/1/object_id" }] }, split);
  assert.deepEqual(answer.decisions_refused.map((r) => [r.i, r.reason, r.at]), [[0, "bad_decided_by", "/decisions/0/decided_by"],
    [2, "bad_decision", "/decisions/2/decision"], [3, "bad_item", "/decisions/3"], [4, "no_person_in_ci", "/decisions/4/option"],
    [5, "unknown_object", "/decisions/5/object_id"]]);
});

test("the summary says how to send a decision the CLI refused for decided_by or for CI", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  const text = textFor({ ...EVALUATE_OK, decisions_refused: [{ i: 0, reason: "bad_decided_by", at: "/decisions/0/decided_by" },
    { i: 1, reason: "no_person_in_ci", at: "/decisions/1/option" }] }, { full: false });
  assert.match(text, /Never send decided_by/);
  assert.match(text, /not taken while a CI variable is set/);
});

// P2 C1072 low 1: when core refuses the whole call, the items the CLI refused itself are still named in the error, so
// a second bad item doesn't wait for the next try.
test("an error answer still names the items the CLI refused itself", async () => {
  const { splitItems, errorResult } = await import("../lib/inspector/server.mjs");
  const { TOOLS } = await import("../lib/inspector/tool.mjs");
  const split = splitItems(TOOLS[0].name, { goal: "check", session: EVALUATE_OK.session,
    verdicts: [{ practice_id: "rls-enabled", state: "maybe", reason_code: "control_at" }],
    decisions: [{ object_id: "a-b", decision: "accepted", decided_by: "person" }] });
  const out = errorResult({ error: "invalid_fact_document", next_step: "Fix it.", at: "/fact_document" }, split);
  assert.equal(out.isError, true);
  assert.match(out.content[0].text, /Also refused on this computer, never sent: decisions\[0\]\.decided_by \(bad_decided_by\), verdicts\[0\]\.state \(bad_state\)\./);
  assert.doesNotMatch(errorResult({ error: "x", next_step: "Fix it." }, splitItems(TOOLS[0].name, { goal: "check" })).content[0].text, /Also refused/);
});
