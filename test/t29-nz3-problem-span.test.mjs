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
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { buildFactDocuments, checkDocument } from "../lib/inspector/factdoc.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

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
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) })).documents[0];
  for (const code of ["control_missing", "control_partial"]) {
    const entry = await build({ answer: "here", location: WIDE, code, at: ["src/a.ts:10-75"] });
    // T29-P3-C1525 med 1: the built document passes the local strict check too, or the call is refused before sending
    assert.equal(entry.problem, null, code);
    const sent = entry.document.answers[0];
    assert.equal(sent.location, WIDE, code);
    assert.deepEqual(sent.at, ["src/a.ts:10-75"], code);
    assert.equal(sent.code, code);
  }
  const plain = (await build({ answer: "here", location: WIDE })).document.answers[0];
  assert.equal(plain.location, null);
  assert.equal(plain.location_kind, "not_found");
  const otherCode = (await build({ answer: "here", location: "src/a.ts:1", code: "tool_scoped_at", at: [WIDE] })).document.answers[0];
  assert.equal(otherCode.location, null);
  const noSubject = (await build({ answer: "no_subject", at: [WIDE] })).document.answers[0];
  assert.equal(noSubject.at, undefined);
  // a problem answer's span must still lie in the file
  const past = (await build({ answer: "here", location: "src/a.ts:1-90", code: "control_missing" })).document.answers[0];
  assert.equal(past.location, null);
});

/* T29-P3-C1525 med 1: checkDocument, the strict check on the built document, follows the same rule. Before, it held
 * every answer's location to 30 lines, so a wide problem answer passed the pre-send check, then the built document came
 * back with problem {at: /answers/0/location, keyword: strict} and the whole check was refused as document_invalid. */
const RUN_RULES = async () => ({ matches: [], links: [], notAnalyzed: [], analyzed: 1,
  analyzedPaths: ["src/a.ts"], languages: ["typescript"], status: "ok", count: 0 });
const STUB_COLLECTORS = { runRules: RUN_RULES, ruleset: { id: "2026-10-20.0123abcd", rules: [], queries: [] },
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) };
const eightyLines = () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nz3-c1525-")));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src/a.ts"), Array.from({ length: 80 }, (_, i) => `f${i}();`).join("\n") + "\n");
  return root;
};

test("checkDocument takes a wide problem location and still refuses a wide clearing one", async () => {
  const root = eightyLines();
  const { document } = (await buildFactDocuments([root], { ...STUB_COLLECTORS, configDir: mkdtempSync(join(tmpdir(), "nz3-cfg-")),
    session: "ps_abcdefghijklmnopqrstuv", answers: [{ object_id: "ai-tools@t1", question_id: "location", answer: "here", location: "src/a.ts:1-10" }] })).documents[0];
  assert.equal(document.answers[0].location, "src/a.ts:1-10");
  assert.equal(checkDocument(document), null, "the narrow document is clean");
  const withAnswer = (a) => ({ ...document, answers: [{ ...document.answers[0], ...a }] });
  for (const code of ["control_missing", "control_partial"]) {
    assert.equal(checkDocument(withAnswer({ location: WIDE, code })), null, code);
  }
  const strict = { at: "/answers/0/location", keyword: "strict" };
  assert.deepEqual(checkDocument(withAnswer({ location: WIDE })), strict, "no code keeps the limit");
  for (const code of ["control_at", "handled_by_platform"]) assert.deepEqual(checkDocument(withAnswer({ location: WIDE, code })), strict, code);
  assert.deepEqual(checkDocument(withAnswer({ location: "src/a.ts:60-1", code: "control_missing" })), strict, "a problem range still runs forward");
});

test("a check with a wide problem answer is sent, not refused as document_invalid (real build and checkDocument, stub core)", async () => {
  const root = eightyLines();
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "nz3-run-cfg-"))), "custosa");
  const s = await stub(() => ({ status: 200, json: { ...EVALUATE_OK } }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  // the check sends EVALUATE_OK.session by name: the root takes it as its own (T29 CL8, knownSessions)
  const runCheck = makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
    environmentFor: () => ({ environment: { value: "unknown", source: "setup" }, note: null }),
    build: (roots, opts) => buildFactDocuments(roots, { ...opts, ...STUB_COLLECTORS }) });
  const ask = (answer) => runCheck({ goal: "check", session: EVALUATE_OK.session,
    answers: [{ object_id: "ai-tools@t1", question_id: "location", ...answer }] }, { roots: [root] });
  try {
    for (const code of ["control_missing", "control_partial"]) {
      const before = s.calls.length;
      const out = await ask({ answer: "here", location: WIDE, code });
      assert.notEqual(out.error, "document_invalid", `${code}: ${JSON.stringify(out).slice(0, 300)}`);
      assert.equal(s.calls.length, before + 1, `${code}: the check is sent`);
      const sent = s.calls.at(-1).body.fact_document.answers[0];
      assert.equal(sent.location, WIDE, code);
      assert.equal(sent.code, code);
    }
    // a wide clearing answer is still not sent wide: the confirm drops it to not_found before the strict check
    const before = s.calls.length;
    const out = await ask({ answer: "here", location: WIDE, code: "control_at" });
    assert.notEqual(out.error, "document_invalid");
    assert.equal(s.calls.length, before + 1);
    assert.equal(s.calls.at(-1).body.fact_document.answers[0].location, null);
  } finally { await s.close(); }
});
