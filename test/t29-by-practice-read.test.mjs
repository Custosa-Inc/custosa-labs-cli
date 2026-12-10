/* T29 build 3 (T29-P1-C590): a get_result read of the named list readiness.by_practice (T29-P1-C255 (a)) comes back
 * as each practice's line, {practice_id, state, grade, severity}, and the inspector takes it. Before, its response
 * schema had no such entry, so every read of the list was refused as evaluator_response_invalid. The lines are
 * core's own (test/fixtures/report/check-done.json). Stub evaluator and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { stub } from "./stub-evaluator.mjs";

const SESSION = "ps_abcdefghijklmnopqrstuv";
const LINES = [
  { practice_id: "access-audit-log", state: "open", grade: null, severity: "high" },
  { practice_id: "rls-enabled", state: "pass", grade: "custosa", severity: "critical" },
  { practice_id: "session-timeouts", state: "fail", grade: null, severity: "medium" },
  { practice_id: "mfa", state: "unread", grade: null, severity: "high" },
  { practice_id: "baa-vendors", state: "not_applicable", grade: "assistant_decided", severity: "low" },
];

test("a get_result read of readiness.by_practice is taken, every line as core sends it", async () => {
  const s = await stub((call) => ({ status: 200, json: { goal: "check", session: SESSION, select: call.body.select,
    part: "detail", matched: LINES.length, results: LINES, is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } }));
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-bp-"))), "custosa");
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck({ goal: "check", session: SESSION, select: { list: "readiness.by_practice" } }, { roots: [] });
    assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 300));
    assert.deepEqual(out.results, LINES);
  } finally {
    await s.close();
  }
});
