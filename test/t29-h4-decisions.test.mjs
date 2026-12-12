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
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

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
  by_severity: {}, by_state_and_severity: [] }, practices: [], fails: [], open: [], questions: [], concerns: [], fixes: [], lists: [] };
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
  const runCheck = makeRunCheck({ configDir, localOnly: false, buildOptions: quiet,
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck({ goal: "check", session: EVALUATE_OK.session, decisions: [{ object_id: "a-b", option: "pass" },
      { object_id: "c-d", option: "pass" }] }, { roots: [root] });
    assert.deepEqual(out.local_notes, [DECISION_NOTES.decider_ref_needed.replace("{ids}", "c-d")]);
  } finally { await s.close(); }
});
