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

test("CN7: the C73 pair is refused before sending, in words built from the one table RESULT_SELECTORS", async () => {
  const { RESULT_SELECTORS, resultArgsProblem } = await import("../lib/inspector/tool.mjs");
  assert.deepEqual([...RESULT_SELECTORS.list.parts], ["detail"]);
  assert.deepEqual([...RESULT_SELECTORS.advice.parts], ["detail"]);
  assert.deepEqual([...RESULT_SELECTORS.practice.parts], ["detail", "guidance", "fix", "proof", "reference"]);
  await withTool(core(), async (runCheck, s) => {
    const out = await runCheck({ goal: "check", session: SESSION, select: { list: "readiness.by_practice" }, part: "guidance" }, { roots: [] });
    assert.equal(s.calls.length, 0);
    assert.equal(out.local, true);
    assert.equal(out.next_step, resultArgsProblem({ goal: "check", select: { list: "readiness.by_practice" }, part: "guidance" }));
    assert.match(out.next_step, new RegExp(`takes parts: ${RESULT_SELECTORS.list.parts.join(", ")}\\.`));
    // a list with part detail (or none) still goes out; a practice takes guidance
    for (const args of [{ select: { list: "readiness.by_practice" } }, { select: { list: "readiness.by_practice#2" }, part: "detail" },
      { select: { practice: "rls-enabled" }, part: "guidance" }]) {
      const ok = await runCheck({ goal: "check", session: SESSION, ...args }, { roots: [] });
      assert.equal(ok.error, undefined, JSON.stringify(ok));
    }
    assert.equal(s.calls.length, 3);
  });
});

test("CN7: an advice selector with an evaluation goal, or a list with an advice goal, is refused before sending", async () => {
  await withTool(core(), async (runCheck, s) => {
    const a = await runCheck({ session: SESSION, select: { advice: "steps" } }, { roots: [] });
    assert.match(a.next_step, /^select advice reads the result of a plan, pattern or explain call, not goal check/);
    const b = await runCheck({ goal: "plan", session: SESSION, select: { list: "fixes.own" } }, { roots: [] });
    assert.match(b.next_step, /^select list reads the result of a check, fix or verify call, not goal plan/);
    const c = await runCheck({ goal: "plan", session: SESSION, select: { advice: "steps" }, part: "fix" }, { roots: [] });
    assert.match(c.next_step, /^part fix does not fit advice steps; advice takes parts: detail\./);
    for (const out of [a, b, c]) assert.doesNotMatch(JSON.stringify(out), INSTALL_WORDS);
    assert.equal(s.calls.length, 0);
  });
});

test("CN7: core refusing part (at /part) names the parts each selector takes, from the table", async () => {
  await withTool(() => refused("/part"), async (runCheck) => {
    const out = await runCheck({ goal: "check", session: SESSION, select: { practice: "rls-enabled" }, part: "proof" }, { roots: [] });
    assert.doesNotMatch(JSON.stringify(out), INSTALL_WORDS);
    assert.match(out.next_step, /^The evaluator refused this call's part \(at \/part\)\. Nothing was charged\./);
    assert.match(out.next_step, /list and advice take detail; any other selector takes detail, guidance, fix, proof or reference/);
    assert.equal(out.at, "/part");
    assert.equal(out.correlation_id, "corr_12345678");
  });
});

test("CN7: schema_guidance entities refused by core keep core's words (the inspector writes the names it sends)", async () => {
  await withTool(() => refused("/entities/0"), async (runCheck) => {
    const out = await runCheck({ goal: "plan", entities: [{ name: "notes", columns: [{ name: "body" }] }] }, { roots: [] });
    assert.equal(out.next_step, CORE_INVALID);
  });
});
