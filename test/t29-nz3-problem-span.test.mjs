/* T29 NZ3 (T29-P1-C939, owner D8): a location answer whose outcome reports a problem may span more than 30 lines.
 * That is question location, answer here, with code control_missing or control_partial (the fact schema takes code only
 * on here, and spans only on here and no_subject). Every other answer keeps the limit (m - n < 30). Both the tool's
 * pre-send check (locationProblem) and the fact document's span confirm (factdoc) follow it; a range must still run
 * forward. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AjvModule from "ajv";
import { INPUT_SCHEMA, locationProblem } from "../lib/inspector/tool.mjs";
import { buildFactDocuments } from "../lib/inspector/factdoc.mjs";

const call = (a) => ({ goal: "check", session: "ps_abcdefghijklmnopqrstuv",
  answers: [{ object_id: "a-b@one", question_id: "location", ...a }] });
const WIDE = "src/a.ts:1-60";

test("a here answer with code control_missing or control_partial may span more than 30 lines", () => {
  for (const code of ["control_missing", "control_partial"]) {
    assert.equal(locationProblem(call({ answer: "here", location: WIDE, code })), null, code);
    assert.equal(locationProblem(call({ answer: "here", location: "src/a.ts:1", code, at: [WIDE] })), null, code);
  }
  const validate = new (AjvModule.default ?? AjvModule)({ strict: true }).compile(INPUT_SCHEMA);
  assert.equal(validate(call({ answer: "here", location: WIDE, code: "control_partial", at: ["src/b.ts:5-100"] })), true);
});

test("every other answer keeps the 30-line limit, and a problem range still runs forward", () => {
  const refused = [
    call({ answer: "here", location: WIDE }),
    ...["control_at", "handled_by_platform", "retrieval_filtered_at", "tool_scoped_at"].flatMap((code) => [
      call({ answer: "here", location: WIDE, code }), call({ answer: "here", location: "src/a.ts:1", code, at: [WIDE] })]),
    call({ answer: "here", location: "src/a.ts:1", at: [WIDE] }),
    call({ answer: "no_subject", location: null, at: [WIDE] }),
    // not_present and not_found carry no code or spans in the schema; if sent anyway, they keep the limit
    call({ answer: "not_present", location: null, at: [WIDE] }),
    call({ answer: "not_found", location: null, code: "control_missing", at: [WIDE] }),
    { ...call({}), answers: [{ object_id: "a-b@one", question_id: "purpose", answer: "here", location: WIDE, code: "control_missing" }] },
    call({ answer: "here", location: "src/a.ts:60-1", code: "control_missing" }),
    call({ answer: "here", location: "src/a.ts:1", code: "control_partial", at: ["src/a.ts:60-1"] }),
  ];
  for (const args of refused) assert.match(locationProblem(args) ?? "", /a line range must run forward/, JSON.stringify(args));
  assert.match(locationProblem(call({ answer: "here", location: WIDE })), /span at most 30 lines/);
  assert.equal(locationProblem(call({ answer: "here", location: "src/a.ts:1-30" })), null);
});

test("the fact document sends a wide problem location and confirms no other wide span", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nz3-span-")));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src/a.ts"), Array.from({ length: 80 }, (_, i) => `f${i}();`).join("\n") + "\n");
  const runRules = async () => ({ matches: [], links: [], notAnalyzed: [], analyzed: 1,
    analyzedPaths: ["src/a.ts"], languages: ["typescript"], status: "ok", count: 0 });
  const build = async (answer) => (await buildFactDocuments([root], { configDir: mkdtempSync(join(tmpdir(), "nz3-cfg-")), runRules,
    ruleset: { id: "2026-10-20.0123abcd", rules: [], queries: [] }, session: "ps_abcdefghijklmnopqrstuv",
    answers: [{ object_id: "ai-tools@t1", question_id: "location", ...answer }],
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) })).documents[0].document.answers[0];
  for (const code of ["control_missing", "control_partial"]) {
    const sent = await build({ answer: "here", location: WIDE, code, at: ["src/a.ts:10-75"] });
    assert.equal(sent.location, WIDE, code);
    assert.deepEqual(sent.at, ["src/a.ts:10-75"], code);
    assert.equal(sent.code, code);
  }
  const plain = await build({ answer: "here", location: WIDE });
  assert.equal(plain.location, null);
  assert.equal(plain.location_kind, "not_found");
  const otherCode = await build({ answer: "here", location: "src/a.ts:1", code: "tool_scoped_at", at: [WIDE] });
  assert.equal(otherCode.location, null);
  const noSubject = await build({ answer: "no_subject", at: [WIDE] });
  assert.equal(noSubject.at, undefined);
  // a problem answer's span must still lie in the file
  const past = await build({ answer: "here", location: "src/a.ts:1-90", code: "control_missing" });
  assert.equal(past.location, null);
});
