/* T29 CN7 (P5 cold check T29-P5-C73, finding 8): an argument error on get_result (or schema_guidance) is the
 * assistant's to fix, so its words name the argument and what fits, and never ask the user to run setup or reinstall
 * (npx custosa@latest setup installs npm's old custosa and downgrades the entry). The reinstall words stay only for a
 * real install fault. The stub answers as core 114bedf0 does: result_store.query raises BadSelect for a list with a
 * part other than detail, and api.get_result answers it as invalid_fact_document at /select with core's
 * NEXT["invalid_fact_document"] words. Stub evaluator and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const TOKEN = `phisc_${"t".repeat(43)}`;
const SESSION = EVALUATE_OK.session;
// core 114bedf0 api.py NEXT, byte for byte
const CORE_SETUP = "npx custosa@latest setup";
const CORE_INVALID = "The evaluator refused this request: the inspector sent something it can't read (the field is named "
  + "in at). Nothing was evaluated and nothing was charged. A document only the inspector writes can't be fixed by "
  + `hand: ask the user to run ${CORE_SETUP} to update or reinstall the inspector, then call the same inspector tool again.`;
const refused = (at) => ({ status: 400, json: { error: "invalid_fact_document", next_step: CORE_INVALID, at, correlation_id: "corr_12345678" } });
const INSTALL_WORDS = /setup|reinstall|custosa@latest|npm i |npx /i;

/* core's own answers: a list or advice takes part detail only (BadSelect -> /select); every practice_id is refused
 * here at /practice_id; `whole` refuses the body itself (at ""), which only the inspector writes. */
function core({ whole = false } = {}) {
  return (call) => {
    const b = call.body;
    if (whole) return refused("");
    if (b.practice_id !== undefined) return refused("/practice_id");
    if (b.select?.file !== undefined) return refused("/select/file");
    if (b.select?.list !== undefined && (b.part ?? "detail") !== "detail") return refused("/select");
    return { status: 200, json: { goal: b.goal, session: SESSION, select: b.select, part: b.part ?? "detail", matched: 0,
      results: [], is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } };
  };
}

async function withTool(handler, fn) {
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-cn7-cfg-"))), "custosa");
  const s = await stub(handler);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try { return await fn(runCheck, s); } finally { await s.close(); }
}

test("CN7: the C73 pair (list readiness.by_practice, part guidance) names the part and the list, with no setup or reinstall words", async () => {
  await withTool(core(), async (runCheck) => {
    const out = await runCheck({ goal: "check", session: SESSION, select: { list: "readiness.by_practice" }, part: "guidance" }, { roots: [] });
    assert.equal(typeof out.error, "string", JSON.stringify(out));
    assert.doesNotMatch(JSON.stringify(out), INSTALL_WORDS);
    assert.match(out.next_step, /part guidance does not fit list readiness\.by_practice/);
    assert.match(out.next_step, /takes parts?: detail\b/);
    assert.match(out.next_step, /get_result/);
  });
});

test("CN7: a select core refuses (at /select/file) gets argument words, never setup or reinstall", async () => {
  await withTool(core(), async (runCheck) => {
    const out = await runCheck({ goal: "check", session: SESSION, select: { file: "src/a.ts" } }, { roots: [] });
    assert.equal(out.error, "invalid_fact_document", JSON.stringify(out));
    assert.doesNotMatch(JSON.stringify(out), INSTALL_WORDS);
    assert.match(out.next_step, /select/);
    assert.match(out.next_step, /get_result again/);
  });
});

test("CN7: schema_guidance's practice_id refused by core gets argument words, never setup or reinstall", async () => {
  await withTool(core(), async (runCheck) => {
    const out = await runCheck({ goal: "explain", practice_id: "rls-enabled" }, { roots: [] });
    assert.equal(out.error, "invalid_fact_document", JSON.stringify(out));
    assert.doesNotMatch(JSON.stringify(out), INSTALL_WORDS);
    assert.match(out.next_step, /practice_id/);
    assert.match(out.next_step, /schema_guidance again/);
  });
});

test("CN7: a real install fault (core refuses the body the inspector wrote, at \"\") keeps the update advice", async () => {
  await withTool(core({ whole: true }), async (runCheck) => {
    const out = await runCheck({ goal: "check", session: SESSION, select: { list: "readiness.by_practice" } }, { roots: [] });
    assert.equal(out.error, "invalid_fact_document", JSON.stringify(out));
    assert.equal(out.next_step, CORE_INVALID);
  });
});
