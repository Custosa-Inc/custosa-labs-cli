/* T29-P1-C1209 (T29-P3-C2170 high 1): what a findings tool's arguments make is what leaves this computer. Every form of
 * query_findings, read_findings and answer_findings goes through runCheck to a stub evaluator, and the whole request
 * body is compared: slice and fan_out were built by findingsArgs and then left out, so a helper's call reached core as
 * the session's own, and a fan_out ran a whole new check. Stub evaluator and temp folders only. */
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AjvModule from "ajv";
import Ajv2020Module from "ajv/dist/2020.js";
import { writeToken } from "../lib/inspector/auth.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
const { ANSWER_NAME, FINDINGS_NAMES, QUERY_NAME, READ_NAME, findingsArgs } = tool;
const session = EVALUATE_OK.session;
const nonce = "abcdefghijklmnopqrstuvwx";
const SLICE = { id: "s004", nonce }, BATCH = { id: "l000", nonce };
const A = "rls-enabled@public.a", B = "rls-enabled@public.b", CODE = "audit-log@code";
const read = ["0-2." + "a".repeat(32)];
const LOOK = { agree: true, reason: "The file the ref names backs the answer." };
const SENT_LOOK = { agree: true, reason: tool.SECOND_LOOK_SENT_REASON };
const OK = { id: A, outcome: "ok", reason_code: "control_at", refs: ["public.a"], read };

/* [what it is, the tool, its arguments, the request they make past goal and session] */
const FORMS = [
  ["query, every filter", QUERY_NAME, { practice: "rls-enabled", area: "access", state: "fail", severity: "high", unanswered: true, place: "public.a", text: "policy", offset: 25 },
    { query: { practice: "rls-enabled", area: "access", state: "fail", severity: "high", unanswered: true, place: "public.a", text: "policy" }, offset: 25 }],
  ["query, no filter", QUERY_NAME, {}, { query: {} }],
  ["read ids", READ_NAME, { ids: [A, B] }, { read: { ids: [A, B] } }],
  ["read ids in a slice", READ_NAME, { ids: [A, B], slice: SLICE }, { read: { ids: [A, B] }, slice: SLICE }],
  ["read unanswered", READ_NAME, { unanswered: 25 }, { read: { unanswered: 25 } }],
  ["read unanswered in a slice", READ_NAME, { unanswered: 25, slice: SLICE }, { read: { unanswered: 25 }, slice: SLICE }],
  ["read one detail", READ_NAME, { detail: A }, { read: { detail: A } }],
  ["read one detail's next page", READ_NAME, { detail: A, offset: 4 }, { read: { detail: A }, offset: 4 }],
  ["read one detail's next page in a slice", READ_NAME, { detail: A, offset: 4, slice: SLICE }, { read: { detail: A }, offset: 4, slice: SLICE }],
  ["read a list of details", READ_NAME, { detail: [A, B] }, { read: { detail: [A, B] } }],
  ["read a list of details in a look batch", READ_NAME, { detail: [A, B], slice: BATCH }, { read: { detail: [A, B] }, slice: BATCH }],
  ["read texts", READ_NAME, { texts: { practices: ["rls-enabled"], decision_evidence: [1], hows: [2] } },
    { read: { texts: { practices: ["rls-enabled"], decision_evidence: [1], hows: [2] } } }],
  ["answers", ANSWER_NAME, { answers: [OK, { id: CODE, outcome: "nothing_found" }] }, { answer: [OK, { id: CODE, outcome: "nothing_found" }] }],
  ["a group's answer", ANSWER_NAME, { answers: [{ ids: [A, B], outcome: "problem", refs: ["public.a"], note: "Both have no policy." }] },
    { answer: [{ ids: [A, B], outcome: "problem", refs: ["public.a"], note: tool.SECOND_LOOK_SENT_REASON }] }],
  ["a practice's answer", ANSWER_NAME, { answers: [{ practice: "rls-enabled", outcome: "problem", ids: [A] }] },
    { answer: [{ practice: "rls-enabled", outcome: "problem", ids: [A] }] }],
  ["answers in a slice", ANSWER_NAME, { answers: [OK], slice: SLICE }, { answer: [OK], slice: SLICE }],
  ["looks in a slice", ANSWER_NAME, { answers: [{ ...OK, second_look: LOOK }], slice: SLICE }, { answer: [{ ...OK, second_look: SENT_LOOK }], slice: SLICE }],
  ["looks in a look batch", ANSWER_NAME, { answers: [{ ...OK, second_look: LOOK }], slice: BATCH }, { answer: [{ ...OK, second_look: SENT_LOOK }], slice: BATCH }],
  ["fan_out plan", ANSWER_NAME, { fan_out: "plan" }, { fan_out: "plan" }],
  ["fan_out plan's next page", ANSWER_NAME, { fan_out: "plan", offset: 20 }, { fan_out: "plan", offset: 20 }],
  ["fan_out status", ANSWER_NAME, { fan_out: "status" }, { fan_out: "status" }],
  ["fan_out status's next page", ANSWER_NAME, { fan_out: "status", offset: 20 }, { fan_out: "status", offset: 20 }],
  ["fan_out look at a slice", ANSWER_NAME, { fan_out: { look: "s004" } }, { fan_out: { look: "s004" } }],
  ["fan_out look session", ANSWER_NAME, { fan_out: { look: "session" } }, { fan_out: { look: "session" } }],
  ["fan_out look session, again", ANSWER_NAME, { fan_out: { look: "session", again: "l000" } }, { fan_out: { look: "session", again: "l000" } }],
  ["fan_out merge", ANSWER_NAME, { fan_out: "merge" }, { fan_out: "merge" }],
];

let s, runCheck, collected = 0, reply;
before(async () => {
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-freq-"))), "custosa");
  s = await stub(() => reply);
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  runCheck = tool.makeRunCheck({ configDir, localOnly: false, stateEnv: {},
    build: async () => { collected += 1; throw new Error("a findings call reads no project"); },
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
});
after(() => s.close());
const GENERAL = "Ask the user to run npx custosa@latest setup to update or reinstall the inspector, then call the same inspector tool again.";
const refused = (at, next_step = GENERAL) => ({ status: 400, json: { error: "invalid_fact_document", next_step, at, correlation_id: "corr_12345678" } });

for (const [label, name, given, wants] of FORMS) {
  for (const goal of [undefined, "verify"]) {
    test(`${label}${goal ? `, goal ${goal}` : ""}: the whole request leaves, and no project is read`, async () => {
      const args = { session, ...(goal ? { goal } : {}), ...given };
      const valid = new Ajv({ strict: true }).compile(tool.TOOLS.find((t) => t.name === name).inputSchema);
      assert.ok(valid(args), JSON.stringify(valid.errors));
      assert.equal(tool.wrongToolProblem(name, args) ?? tool.findingsProblem(name, args), null);
      reply = refused("/session");
      const [sent, read0] = [s.calls.length, collected];
      const built = findingsArgs(name, args);
      await runCheck(built, { roots: [] });
      assert.equal(s.calls.length, sent + 1, "one request");
      assert.deepEqual(s.calls.at(-1).body, { goal: goal ?? "check", session, ...wants });
      assert.deepEqual(s.calls.at(-1).body, built, "the request is what findingsArgs returned");
      assert.equal(collected, read0);
    });
  }
}

test("the forms above use every argument each findings tool takes", () => {
  for (const name of FINDINGS_NAMES) {
    const takes = Object.keys(tool.TOOLS.find((t) => t.name === name).inputSchema.properties);
    const used = new Set(["goal", "session", ...FORMS.filter((f) => f[1] === name).flatMap((f) => Object.keys(f[2]))]);
    assert.deepEqual(takes.filter((k) => !used.has(k)), [], name);
  }
});

test("a call with no session is refused here for every form, and nothing is sent", async () => {
  for (const [label, name, given] of FORMS) {
    const sent = s.calls.length;
    const out = await runCheck(findingsArgs(name, given), { roots: [] });
    assert.ok(out.error, label);
    assert.equal(s.calls.length, sent, label);
  }
});

test("core's refusal of a slice, a fan_out or a read says which argument, never setup or reinstall", async () => {
  for (const [name, given, at] of [[ANSWER_NAME, { fan_out: { look: "session" } }, "/fan_out/look"],
    [ANSWER_NAME, { fan_out: { look: "session", again: "l000" } }, "/fan_out/again"], [READ_NAME, { detail: A, slice: SLICE }, "/slice/nonce"],
    [ANSWER_NAME, { answers: [OK], slice: SLICE }, "/slice/id"],
    [READ_NAME, { detail: A, slice: BATCH }, "/read/detail"]]) {
    reply = refused(at);
    const out = await runCheck(findingsArgs(name, { session, ...given }), { roots: [] });
    assert.match(out.next_step, new RegExp(`refused this call's ${at.split("/")[1]} \\(at ${at}\\)`), at);
    assert.match(out.next_step, new RegExp(`then call ${name} again\\.`), at);
    assert.doesNotMatch(out.next_step, /reinstall|setup/i, at);
  }
});

test("a refusal of a slice that has words of its own keeps them", async () => {
  const own = "This check's slices are merged, so give none of them out.";
  reply = refused("/slice", own);
  assert.equal((await runCheck(findingsArgs(ANSWER_NAME, { session, answers: [OK], slice: SLICE }), { roots: [] })).next_step, own);
});

const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = CORE_DIR && join(CORE_DIR, "request.schema.json");   // unset: "", never a file in the working folder
test("each form's request fits core's request.schema.json",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    for (const [label, name, given] of FORMS) {
      assert.ok(fits(findingsArgs(name, { session, ...given })), `${label}: ${ajv.errorsText(fits.errors)}`);
    }
  });

test("a ref that is a record id of the answer's own practice leaves, as core's refusals ask for it; an address does not", () => {
  /* Found by core's tests/core_bypass/test_findings_cli.py: core answers a nothing_found on a practice the tool fails with
   * "Answer rls-enabled@code problem with refs ["rls-enabled@public.appointments"], the fail", and practice@table was
   * read as an email address here. */
  const P = "rls-enabled", problem = { outcome: "problem" };
  const says = (item) => tool.findingsProblem(ANSWER_NAME, { session, answers: [item] });
  for (const ref of [`${P}@public.appointments`, `${P}@public.care_messages`, `${P}@app/api/route.ts`, `${P}@${"a1".repeat(32)}`]) {
    assert.equal(says({ id: `${P}@code`, ...problem, refs: [ref] }), null, ref);
    assert.equal(says({ ids: [`${P}@public.a`, `${P}@public.b`], ...problem, refs: [ref] }), null, ref);
    assert.equal(says({ practice: P, ids: [`${P}@public.a`], ...problem, refs: [ref] }), null, ref);
  }
  for (const ref of ["jane-doe@example.com", "rls-forced@public.appointments", `${P}@jane.doe@example.com`, `${P}@415-555-0123`, `x${P}@public.appointments`]) {
    assert.match(says({ id: `${P}@code`, ...problem, refs: [ref] }), /^answers\[0\]\.refs\[0\] holds something shaped like/, ref);
  }
});

/* T29-P3-C2179 medium 2: the part before the @ was trusted as a practice whatever it said, so jane@example.com left when
 * the answer named a practice jane, and as a record id at any time. It is trusted only when Custosa has that practice. */
test("an address never leaves behind a practice Custosa doesn't have, as a ref or as a record id", () => {
  const answer = (item) => tool.findingsProblem(ANSWER_NAME, { session, answers: [item] });
  for (const item of [{ practice: "jane", refs: ["jane@example.com"] }, { id: "jane@public.t", refs: ["jane@example.com"] },
    { ids: ["jane@public.a", "jane@public.b"], refs: ["jane@example.com"] }, { id: "jane@example.com" },
    { ids: ["jane-doe@example.com"] }, { id: "constructor@example.com" }]) {
    assert.match(answer({ outcome: "ok", ...item }) ?? "sent", /holds something shaped like/, JSON.stringify(item));
  }
  const read = (given) => tool.findingsProblem(READ_NAME, { session, ...given });
  for (const given of [{ ids: ["jane@example.com"] }, { detail: "jane@example.com" }, { detail: ["jane@example.com"] }]) {
    assert.match(read(given) ?? "sent", /holds something shaped like/, JSON.stringify(given));
  }
  // every real practice's record ids still go, the ones with no rule folder here (rls-forced) included
  for (const id of ["rls-forced@public.care_messages", "rls-enabled@public.appointments", "audit-log-reviewed@code", `rls-forced@${"a1".repeat(32)}`]) {
    assert.equal(answer({ id, outcome: "problem", refs: [id] }), null, id);
    assert.equal(read({ ids: [id] }), null, id);
    assert.equal(read({ detail: id }), null, id);
  }
});

const PRACTICES = CORE_DIR && join(CORE_DIR, "..", "knowledge", "practices");
test("the practice ids here are core's, all of them and no other",
  { skip: coreSkip(existsSync(PRACTICES), "no core practices folder (set CUSTOSA_CORE_CONTRACTS)") }, () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(PRACTICES));
    const core = readdirSync(PRACTICES).filter((f) => /^[a-z].*\.yaml$/.test(f)).map((f) => f.slice(0, -5)).sort();
    assert.deepEqual([...tool.PRACTICE_IDS].sort(), core);
  });

/* T29-P3-C2184: a ref ending in @<64 hex> skipped the screen whatever came before the @, so 123-45-6789 left that way. */
test("a ref before a handler's hash leaves only behind a practice Custosa has", () => {
  const hex = "a1".repeat(32);
  const says = (ref) => tool.findingsProblem(ANSWER_NAME, { session, answers: [{ id: "rls-enabled@public.t", outcome: "problem", refs: [ref] }] });
  const verdict = (ref) => tool.verdictsProblem({ verdicts: [{ practice_id: "rls-enabled", state: "fail", refs: [ref] }] });
  const concern = (ref) => tool.concernsProblem({ concerns: [{ note: "The route reads every row.", refs: [ref] }] });
  for (const value of ["123-45-6789", "555-123-4567", "4111111111111111", "jane-doe-19850302", "jane"]) {
    for (const send of [says, verdict, concern]) assert.match(send(`${value}@${hex}`) ?? "sent", /holds something shaped like/, `${value} ${send.name}`);
  }
  for (const ref of [hex, `rls-enabled@${hex}`, `authz-every-handler@${hex}`]) {
    for (const send of [says, verdict, concern]) assert.equal(send(ref), null, `${ref} ${send.name}`);
  }
});
