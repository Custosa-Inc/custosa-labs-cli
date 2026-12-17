/* T29 CN7 restack on the findings database (T29-P1-C943): query_findings, read_findings and answer_findings go
 * through the same request path as get_result, so core's refusal of their goal or session gets CN7's argument words.
 * Those words must name the findings tool that was called, never get_result or schema_guidance. Stub evaluator and
 * temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ANSWER_NAME, QUERY_NAME, READ_NAME, findingsArgs, makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const TOKEN = `phisc_${"t".repeat(43)}`;
const SESSION = EVALUATE_OK.session;
const CORE_INVALID = "The evaluator refused this request: the inspector sent something it can't read (the field is named "
  + "in at). Nothing was evaluated and nothing was charged. A document only the inspector writes can't be fixed by "
  + "hand: ask the user to run npx custosa@latest setup to update or reinstall the inspector, then call the same inspector tool again.";
const INSTALL_WORDS = /setup|reinstall|custosa@latest|npm i |npx /i;

const refusing = (at) => () => ({ status: 400, json: { error: "invalid_fact_document", next_step: CORE_INVALID, at, correlation_id: "corr_12345678" } });

async function withTool(handler, fn) {
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-cn7f-cfg-"))), "custosa");
  const s = await stub(handler);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try { return await fn(runCheck, s); } finally { await s.close(); }
}

const CALLS = [
  [QUERY_NAME, { session: SESSION, state: "fail" }],
  [READ_NAME, { session: SESSION, unanswered: 5 }],
  [ANSWER_NAME, { session: SESSION, answers: [{ id: "rls-enabled@public.notes", outcome: "problem" }] }],
];

for (const [tool, given] of CALLS) {
  for (const at of ["/session", "/goal"]) {
    test(`CN7 on findings: core refusing ${tool}'s ${at.slice(1)} names ${tool}, never another tool or setup`, async () => {
      await withTool(refusing(at), async (runCheck, s) => {
        const out = await runCheck(findingsArgs(tool, given), { roots: [] });
        assert.equal(s.calls.length, 1, "the call reached the stub");
        assert.equal(out.error, "invalid_fact_document", JSON.stringify(out));
        assert.doesNotMatch(JSON.stringify(out), INSTALL_WORDS);
        assert.match(out.next_step, new RegExp(`then call ${tool} again\\.$`));
        assert.doesNotMatch(out.next_step, /get_result|schema_guidance/);
      });
    });
  }
}
