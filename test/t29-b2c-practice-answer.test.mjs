/* T29 Line B, B2c (T29-P1-C1092): the CLI half of B2a and B2b. answer_findings takes core's practice answer,
 * {practice, outcome ok | not_applicable | problem, ids with problem, reason_code with not_applicable}, and refuses here
 * every shape core refuses on shape. Done means every practice answered (B2b): an index.practices line that says
 * "question owed" is a practice still owing its answer, so the text never reads the run as done while one does. And the
 * tool text says that a practice ok covers only records that need no look, and that split advice entries of one name
 * join in order (B1c). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import AjvModule from "ajv";
import Ajv2020Module from "ajv/dist/2020.js";
import { startServer, textFor, toolsListResult } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";

const { ANSWER_NAME, findingsArgs, makeRunCheck } = tool;
const Ajv = AjvModule.default ?? AjvModule;
const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
const SESSION = "ps_" + "a".repeat(22);
const NONCE = "n".repeat(24);
const LEDGER = { records: 4, answered: 0, unanswered: 4, problems: 2, ok: 0, not_applicable: 0, nothing_found: 0, open: 2, done: false };
const BASE = { goal: "check", session: SESSION, ledger: LEDGER, charged_units: 0, next_step: "2 of 2 practices with records have no answer.",
  correlation_id: "corr_12345678" };
const P = "rls-enabled";
const A = `${P}@public.a`, B = `${P}@public.b`;
const OK = { practice: P, outcome: "ok" };
const NA = { practice: P, outcome: "not_applicable", reason_code: "not_used" };
const PROBLEM = { practice: P, outcome: "problem", ids: [A] };
const flat = (s) => s.replace(/\s+/g, " ");

function serve(runCheck) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-b2c-")));
  mkdirSync(join(root, ".git"));
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root, runCheck });
  let buffer = "", nextId = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.method === "roots/list") stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { roots: [] } })}\n`);
      else if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => {
    const id = nextId++;
    const p = new Promise((ok) => pending.set(id, ok));
    stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return p;
  };
  return {
    async start() {
      await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
      stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
    },
    call: async (name, args) => (await request("tools/call", { name, arguments: args })).result,
    end: () => { stdin.end(); return done; },
  };
}

/* Each call through the server: what runCheck got (null: refused here, nothing sent) and the result. */
async function through(calls) {
  const sent = [];
  const answer = { ...BASE, op: "answer", is_fetch_only: false, answered: 1, refused: [] };
  const s = serve(async (args) => { sent.push(args); return answer; });
  await s.start();
  const out = [];
  try {
    for (const args of calls) {
      const before = sent.length;
      const res = await s.call(ANSWER_NAME, { session: SESSION, ...args });
      out.push({ res, sent: sent.length > before ? sent.at(-1) : null });
    }
  } finally { await s.end(); }
  return out;
}

// --- the input schema and what is sent ------------------------------------------------------------------------------
test("B2c: answer_findings' input schema takes core's practice answer in its three outcomes", () => {
  const schema = toolsListResult().tools.find((t) => t.name === ANSWER_NAME).inputSchema;
  const valid = new Ajv({ strict: true }).compile(schema);
  for (const item of [OK, NA, PROBLEM, { ...PROBLEM, ids: [A, B], refs: ["public.a"] }, { ...OK, refs: ["public.a"] }]) {
    assert.ok(valid({ session: SESSION, answers: [item] }), `${JSON.stringify(item)}: ${JSON.stringify(valid.errors)}`);
  }
  assert.equal(schema.properties.answers.items.properties.practice.pattern, "^[a-z0-9][a-z0-9-]{0,63}$");
});

test("B2c: a practice answer is sent as core's item, beside record and group answers", async () => {
  assert.deepEqual(findingsArgs(ANSWER_NAME, { session: SESSION, answers: [OK, NA, PROBLEM, { id: B, outcome: "problem" }] }).answer,
    [OK, NA, PROBLEM, { id: B, outcome: "problem" }]);
  const [one] = await through([{ answers: [OK, PROBLEM] }]);
  assert.notEqual(one.sent, null, JSON.stringify(one.res).slice(0, 300));
  assert.deepEqual(one.sent.answer, [OK, PROBLEM]);
});

// --- refused here, nothing sent: each shape core's request schema or intake refuses ---------------------------------
const PROBES = [
  ["practice and id both", { ...OK, id: A }, /answers(?:\[0\]|\.0)/],
  ["practice and a group's two ids with ok", { ...OK, ids: [A, B] }, /answers\[0\]\.ids: .*problem/],
  ["problem with no ids", { practice: P, outcome: "problem" }, /answers\[0\]\.ids: .*problem/],
  ["nothing_found on a practice", { practice: P, outcome: "nothing_found" }, /answers\[0\]\.outcome: .*ok, not_applicable or problem/],
  ["not_applicable with no reason_code", { practice: P, outcome: "not_applicable" }, /answers\[0\]\.reason_code: .*not_applicable/],
  ["a reason_code with ok", { ...OK, reason_code: "control_at" }, /answers\[0\]\.reason_code: .*not_applicable/],
  ["an id of another practice", { ...PROBLEM, ids: [A, "least-grants@public.a"] }, /answers\[0\]\.ids\[1\]: .*rls-enabled/],
  ["a practice answer with read", { ...OK, read: ["0-1." + "ab".repeat(16)] }, /answers\[0\]\.read: .*practice answer/],
  ["a practice answer with second_look", { ...OK, second_look: { agree: true, reason: "x" } }, /answers\[0\]\.second_look: .*practice answer/],
  ["a practice answer with a note", { ...PROBLEM, ids: [A, B], note: "one line" }, /answers\[0\]\.note: .*practice answer/],
  ["a practice id not in form", { ...OK, practice: "Not A Practice" }, /answers(?:\[0\]|\.0)\.practice/],
  ["a practice id with a place", { ...OK, practice: A }, /answers(?:\[0\]|\.0)\.practice/],
  ["a practice answer's id place shaped like a value", { ...PROBLEM, ids: [`${P}@jdoe@example.com`] }, /answers\[0\]\.ids\[0\] holds/],
];

test("B2c: every practice-answer shape core refuses is refused here, and nothing is sent", async () => {
  const out = await through(PROBES.map(([, item]) => ({ answers: [item] })));
  for (const [i, [label, , words]] of PROBES.entries()) {
    const { res, sent } = out[i];
    assert.equal(sent, null, `${label}: sent ${JSON.stringify(sent)?.slice(0, 200)}`);
    assert.equal(res.isError, true, `${label}: ${JSON.stringify(res).slice(0, 200)}`);
    assert.match(res.content[0].text, words, `${label}: ${res.content[0].text}`);
    assert.match(res.content[0].text, /call answer_findings again\./, label);
  }
});

test("B2c: a practice answer is the coordinator's, never a slice's (core refuses it in a slice)", async () => {
  const [inSlice, record] = await through([{ answers: [OK], slice: { id: "s001", nonce: NONCE } },
    { answers: [{ id: A, outcome: "problem" }], slice: { id: "s001", nonce: NONCE } }]);
  assert.equal(inSlice.sent, null);
  assert.match(inSlice.res.content[0].text, /answers\[0\]\.practice: .*slice/);
  assert.notEqual(record.sent, null, JSON.stringify(record.res).slice(0, 300));
});

test("B2c: a practice answer counts toward the 200 answers a call carries, its ids each, ok as one", async () => {
  const ids = (n) => Array.from({ length: n }, (_, j) => `${P}@public.t${j}`);
  const [over, at] = await through([{ answers: [{ ...PROBLEM, ids: ids(200) }, { ...OK, practice: "least-grants" }] },
    { answers: [{ ...PROBLEM, ids: ids(199) }, { ...OK, practice: "least-grants" }] }]);
  assert.equal(over.sent, null);
  assert.match(over.res.content[0].text, /answers: .*201 records.*200/);
  assert.notEqual(at.sent, null, JSON.stringify(at.res).slice(0, 300));
});

// --- done means every practice answered -----------------------------------------------------------------------------
const LINE = (extra = "") => `failed; high; fail 2; records 2${extra}`;
const INDEX = (practices) => ({ ...EVALUATE_OK.index, practices });

test("B2c: a practice whose index.practices line says question owed still owes its answer: the run isn't done", () => {
  const text = textFor({ ...EVALUATE_OK, status: "in_progress", index: INDEX({ [P]: LINE("; question owed"), "least-grants": LINE("; question owed; row owed"),
    "audit-log": LINE() }) }, { full: false });
  assert.match(text, /^2 practices still owe an answer \(question owed in index\.practices\): the run isn't done\.$/m);
  assert.match(text, /^1 practice still has no row \(row owed in index\.practices\): the run isn't done\.$/m);
  const one = textFor({ ...EVALUATE_OK, index: INDEX({ [P]: LINE("; question owed") }) }, { full: false });
  assert.match(one, /^1 practice still owes an answer \(question owed in index\.practices\): the run isn't done\.$/m);
  const none = textFor({ ...EVALUATE_OK, index: INDEX({ [P]: LINE(), "audit-log": "passed; high; pass 1; records 0" }) }, { full: false });
  assert.doesNotMatch(none, /owes? an answer/);
  // a part that only starts with the words is not the part
  const near = textFor({ ...EVALUATE_OK, index: INDEX({ [P]: LINE("; question owed later") }) }, { full: false });
  assert.doesNotMatch(near, /owes? an answer/);
});

test("B2c: the ledger's done reads every practice answered, never every record (records may stay unanswered)", () => {
  const records = { records: 4, answered: 1, unanswered: 3, problems: 1, ok: 0, not_applicable: 0, nothing_found: 0, open: 2 };
  const done = textFor({ ...EVALUATE_OK, records: { ...records, done: true }, index: INDEX({}) }, { full: false });
  assert.match(done, /3 unanswered, .*Every practice has an answer\./);
  assert.doesNotMatch(done, /Every record has an answer/);
  const left = textFor({ ...EVALUATE_OK, records: { ...records, done: false }, index: INDEX({}) }, { full: false });
  assert.match(left, /Done only when every practice has an answer: one for the practice, or one on each of its records\./);
});

// --- the tool text --------------------------------------------------------------------------------------------------
test("B2c: answer_findings' text gives the practice form, what a practice ok covers, and when the run is done", () => {
  const t = flat(tool.ANSWER_DESCRIPTION);
  assert.match(t, /A practice answer, practice in place of id, answers a whole practice: ok; not_applicable with a reason_code; or problem with ids, its records the problem is in\./);
  assert.match(t, /It covers only records that need no look; each fail, unknown, critical or high record, or one with a line that asks, needs its own answer\./);
  assert.match(t, /The check is done when every practice is answered/);
  assert.doesNotMatch(t, /done only when every record has an answer/);
  assert.ok(tool.ANSWER_DESCRIPTION.length <= 1100, `${tool.ANSWER_DESCRIPTION.length} characters`);
  assert.doesNotMatch(t, /\u2014/);
});

test("B2c: the instructions say done waits for every practice answered and a row, and split advice entries join in order", () => {
  const t = flat(tool.INSTRUCTIONS);
  assert.match(t, /"done" waits for an answer and a row per practice\./);
  assert.match(t, /Advice entries of one name are parts of one text or list: join in order\./);
});

// --- core's request schema ------------------------------------------------------------------------------------------
const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = CORE_DIR && join(CORE_DIR, "request.schema.json"); // unset: "", never a file in the working folder

test("B2c: each practice answer the tool sends fits core's request.schema.json, and each shape probe refused here core refuses too",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, async () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-b2c-cfg-"))), "custosa");
    const s = await stub(() => ({ status: 200, json: { ...BASE, op: "answer", is_fetch_only: false, answered: 0, refused: [] } }));
    writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
    const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
      evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
    try {
      for (const answers of [[OK], [NA], [PROBLEM], [{ ...PROBLEM, ids: [A, B], refs: ["public.a"] }, { id: B, outcome: "problem" }]]) {
        await runCheck(findingsArgs(ANSWER_NAME, { session: SESSION, answers }), { roots: [] });
        const body = s.calls.at(-1).body;
        assert.ok(fits(body), `${JSON.stringify(answers)}: ${ajv.errorsText(fits.errors)}`);
      }
    } finally { await s.close(); }
    // core refuses these in its intake (api._practice_answer), not its schema
    const intakeOnly = new Set(["an id of another practice", "a practice answer's id place shaped like a value",
      "problem with no ids", "not_applicable with no reason_code", "a reason_code with ok", "practice and a group's two ids with ok"]);
    for (const [label, item] of PROBES) {
      if (intakeOnly.has(label)) continue;
      assert.equal(fits({ goal: "check", session: SESSION, answer: [item] }), false, label);
    }
  });

// --- what a practice answer covered (B2b r2, T29-P5-C232 med 1) -----------------------------------------------------
test("B2c: an answer reply says how many records each practice answer covered, and that the rest need their own answer", async () => {
  const { findingsText } = await import("../lib/inspector/server.mjs");
  const text = findingsText({ ...BASE, op: "answer", is_fetch_only: false, answered: 0, refused: [],
    practice_cover: [{ practice: P, covered: 1, records: 3 }, { practice: "least-grants", covered: 2, records: 2 }] });
  assert.match(text, /^practice rls-enabled: this answer covers 1 of its 3 records; the other 2 need a look, and each needs its own answer by id\.$/m);
  assert.match(text, /^practice least-grants: this answer covers all 2 of its records\.$/m);
  // an entry not in shape is not shown, never read as covered
  const odd = findingsText({ ...BASE, op: "answer", answered: 0, refused: [], practice_cover: [{ practice: P, covered: "3", records: 3 }] });
  assert.doesNotMatch(odd, /covers/);
});

test("B2c: core's answer reply with practice_cover passes this inspector's response schema (the synced contract)", async () => {
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-b2c-cover-"))), "custosa");
  const reply = { ...BASE, op: "answer", is_fetch_only: false, answered: 0, refused: [],
    practice_cover: [{ practice: P, covered: 1, records: 3 }] };
  const s = await stub(() => ({ status: 200, json: reply }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck(findingsArgs(ANSWER_NAME, { session: SESSION, answers: [OK] }), { roots: [] });
    assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 300));
    assert.deepEqual(out.practice_cover, reply.practice_cover);
  } finally { await s.close(); }
});
