/* T29 GA1 (T29-P1-C964): Claude may answer findings by group. answer_findings takes a group item {ids, outcome,
 * reason_code, refs, note, second_look}: one answer for listed records of one practice, each member checked by core as
 * if answered alone. read_findings' detail takes a list of up to 40 ids (no offset), each record served whole or listed
 * in not_read. The tool refuses here, before anything is sent, every group shape core refuses on shape alone; a
 * group's note stays on this computer, as a second look's reason does. Members count toward the 200 answers a call
 * carries, as core counts them. Stub evaluator, stub runCheck and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import AjvModule from "ajv";
import Ajv2020Module from "ajv/dist/2020.js";
import { findingsText, startServer, toolsListResult } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { validateResponse } from "../lib/inspector/schema.mjs";
import { stub } from "./stub-evaluator.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";

const { ANSWER_NAME, READ_NAME, SECOND_LOOK_SENT_REASON, findingsArgs, makeRunCheck } = tool;
const Ajv = AjvModule.default ?? AjvModule;
const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
const SESSION = "ps_" + "a".repeat(22);
const LEDGER = { records: 4, answered: 2, unanswered: 2, problems: 2, ok: 0, not_applicable: 0, nothing_found: 0, open: 0, done: false };
const BASE = { goal: "check", session: SESSION, ledger: LEDGER, charged_units: 0, next_step: "2 of 4 records have no answer.",
  correlation_id: "corr_12345678" };
const A = "rls-enabled@public.a", B = "rls-enabled@public.b", C = "rls-enabled@public.c";
const GROUP = { ids: [A, B], outcome: "ok", reason_code: "control_at", refs: ["public.a"],
  second_look: { agree: true, reason: "`public.a` and `public.b` have RLS on." }, note: "Both tables share one policy file." };
const many = (n, pid = "rls-enabled") => Array.from({ length: n }, (_, j) => `${pid}@public.t${j}`);

function serve(runCheck) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-ga1-")));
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

/* Each call through the server; what runCheck got (null: refused here, nothing sent) and the result. */
async function through(calls) {
  const sent = [];
  const answer = { ...BASE, op: "answer", is_fetch_only: false, answered: 2, refused: [], covered: [A, B] };
  const read = { ...BASE, op: "read", is_fetch_only: true, records: "0 of 4", practices: [], unanswered_ids: [] };
  const s = serve(async (args) => { sent.push(args); return args.answer ? answer : read; });
  await s.start();
  const out = [];
  try {
    for (const [name, args] of calls) {
      const before = sent.length;
      const res = await s.call(name, { session: SESSION, ...args });
      out.push({ res, sent: sent.length > before ? sent.at(-1) : null });
    }
  } finally { await s.end(); }
  return out;
}

// --- the tool's input schemas -------------------------------------------------------------------------------------
test("GA1: answer_findings' input schema takes a group item, read_findings' detail a list of up to 40 ids", () => {
  const tools = toolsListResult().tools;
  const valid = (name) => new Ajv({ strict: true }).compile(tools.find((t) => t.name === name).inputSchema);
  const answer = valid(ANSWER_NAME), read = valid(READ_NAME);
  assert.ok(answer({ session: SESSION, answers: [GROUP, { id: C, outcome: "problem" }] }), JSON.stringify(answer.errors));
  assert.ok(read({ session: SESSION, detail: [A, B] }), JSON.stringify(read.errors));
  assert.ok(read({ session: SESSION, detail: many(40) }), JSON.stringify(read.errors));
  assert.ok(read({ session: SESSION, detail: A, offset: 4 }), JSON.stringify(read.errors));
  for (const bad of [{ ...GROUP, ids: [A] }, { ...GROUP, ids: [A, A] }, { ...GROUP, note: "one\ntwo" }, { ...GROUP, id: C },
    { id: C, outcome: "problem", note: "a note" }, { outcome: "problem" }, { ...GROUP, ids: many(201) }]) {
    assert.equal(answer({ session: SESSION, answers: [bad] }), false, JSON.stringify(bad).slice(0, 120));
  }
  for (const bad of [[], many(41), [A, A], [7], ["Not An Id"]]) {
    assert.equal(read({ session: SESSION, detail: bad }), false, JSON.stringify(bad).slice(0, 120));
  }
  const items = tools.find((t) => t.name === ANSWER_NAME).inputSchema.properties.answers.items;
  // T29 Line B, B2c: a practice problem's ids take 1 or more; a group's (no practice) still 2 or more
  assert.equal(items.properties.ids.minItems, 1);
  assert.equal(items.else.properties.ids.minItems, 2);
  assert.equal(items.properties.ids.maxItems, 200);
  assert.deepEqual(items.properties.outcome.enum, ["problem", "ok", "not_applicable", "nothing_found"]);
});

test("GA1: each tool's text says it in one plain sentence, as core's HOW does", () => {
  const flat = (t) => t.replace(/\s+/g, " ");
  assert.match(flat(tool.ANSWER_DESCRIPTION), /A group answer, ids in place of id, gives one answer to listed records of one practice; each is checked as if answered alone\./);
  assert.match(flat(tool.READ_DESCRIPTION), /detail also takes a list of up to 40 ids: each record comes whole, or in not_read to read alone; no offset\./);
  for (const t of [tool.ANSWER_DESCRIPTION, tool.READ_DESCRIPTION]) assert.doesNotMatch(t, /\u2014/);
});

// --- what is sent ---------------------------------------------------------------------------------------------------
test("GA1: a group answer is sent as core's group item; its note and second look's reason never leave this computer", () => {
  const sent = findingsArgs(ANSWER_NAME, { session: SESSION, answers: [GROUP, { id: C, outcome: "problem" }] });
  assert.deepEqual(sent.answer, [
    { ids: [A, B], outcome: "ok", reason_code: "control_at", refs: ["public.a"],
      second_look: { agree: true, reason: SECOND_LOOK_SENT_REASON }, note: SECOND_LOOK_SENT_REASON },
    { id: C, outcome: "problem" }]);
  assert.doesNotMatch(JSON.stringify(sent), /share one policy|have RLS on/);
  assert.deepEqual(findingsArgs(ANSWER_NAME, { session: SESSION, answers: [{ ids: [A, B], outcome: "problem" }] }).answer,
    [{ ids: [A, B], outcome: "problem" }]);
});

test("GA1: a detail list is sent as core's list, never with an offset", () => {
  assert.deepEqual(findingsArgs(READ_NAME, { session: SESSION, detail: [A, B] }), { goal: "check", session: SESSION, read: { detail: [A, B] } });
});

// --- refused here, nothing sent ---------------------------------------------------------------------------------------
// a schema error names the path as answers.0.ids, the tool's own checks as answers[0].ids
const ANSWER_PROBES = [
  ["ids with one id", { ...GROUP, ids: [A] }, /answers(?:\[0\]|\.0)\.ids/],
  ["ids empty", { ...GROUP, ids: [] }, /answers(?:\[0\]|\.0)\.ids/],
  ["a repeated id", { ...GROUP, ids: [A, B, A] }, /answers(?:\[0\]|\.0)\.ids/],
  ["ids not a list", { ...GROUP, ids: A }, /answers(?:\[0\]|\.0)\.ids/],
  ["an id not a string", { ...GROUP, ids: [A, 7] }, /answers(?:\[0\]|\.0)\.ids/],
  ["an id not in record form", { ...GROUP, ids: [A, "Not An Id"] }, /answers(?:\[0\]|\.0)\.ids/],
  ["an id over 600 characters", { ...GROUP, ids: [A, `rls-enabled@${"a".repeat(600)}`] }, /answers(?:\[0\]|\.0)\.ids/],
  ["over 200 ids", { ...GROUP, ids: many(201) }, /answers(?:\[0\]|\.0)\.ids/],
  ["a group across practices", { ...GROUP, ids: [A, "least-grants@public.a"] }, /answers(?:\[0\]|\.0)\.ids: .*one practice/],
  ["a note with a newline", { ...GROUP, note: "one\ntwo" }, /answers(?:\[0\]|\.0)\.note/],
  ["a note with a carriage return", { ...GROUP, note: "one\rtwo" }, /answers(?:\[0\]|\.0)\.note/],
  ["a note with a line separator", { ...GROUP, note: "one\u2028two" }, /answers(?:\[0\]|\.0)\.note/],
  ["a note with a paragraph separator", { ...GROUP, note: "one\u2029two" }, /answers(?:\[0\]|\.0)\.note/],
  ["a blank note", { ...GROUP, note: "   " }, /answers(?:\[0\]|\.0)\.note/],
  ["an empty note", { ...GROUP, note: "" }, /answers(?:\[0\]|\.0)\.note/],
  ["a note over 500 characters", { ...GROUP, note: "a".repeat(501) }, /answers(?:\[0\]|\.0)\.note/],
  ["a note not a string", { ...GROUP, note: 5 }, /answers(?:\[0\]|\.0)\.note/],
  ["a note on a one-record answer", { id: C, outcome: "problem", note: "a note" }, /answers(?:\[0\]|\.0)/],
  ["id and ids both", { ...GROUP, id: C }, /answers(?:\[0\]|\.0)/],
  ["neither id nor ids", { outcome: "problem" }, /answers(?:\[0\]|\.0)/],
  ["a group's outcome not one of the four", { ...GROUP, outcome: "pass" }, /answers(?:\[0\]|\.0)\.outcome/],
  ["a group's reason code unknown", { ...GROUP, reason_code: "trust_me" }, /answers(?:\[0\]|\.0)\.reason_code/],
  ["a group's second look without agree", { ...GROUP, second_look: { reason: "x" } }, /answers(?:\[0\]|\.0)\.second_look/],
  ["a group key core doesn't take", { ...GROUP, why: "x" }, /answers(?:\[0\]|\.0)/],
  ["a group id place shaped like a value", { ...GROUP, ids: [A, "rls-enabled@jdoe@example.com"] }, /answers(?:\[0\]|\.0)\.ids\[1\] holds/],
  ["a group ref shaped like a value", { ...GROUP, refs: ["jdoe@example.com"] }, /answers(?:\[0\]|\.0)\.refs\[0\] holds/],
];

test("GA1: every group shape core refuses on shape is refused here, and nothing is sent", async () => {
  const out = await through(ANSWER_PROBES.map(([, item]) => [ANSWER_NAME, { answers: [item] }]));
  for (const [i, [label, , words]] of ANSWER_PROBES.entries()) {
    const { res, sent } = out[i];
    assert.equal(sent, null, `${label}: sent ${JSON.stringify(sent)?.slice(0, 200)}`);
    assert.equal(res.isError, true, `${label}: ${JSON.stringify(res).slice(0, 200)}`);
    assert.match(res.content[0].text, words, label);
    assert.match(res.content[0].text, /call answer_findings again\./, label);
  }
});

test("GA1: members count toward the 200 answers a call carries, as core counts them", async () => {
  const [over, at] = await through([
    [ANSWER_NAME, { answers: [{ ids: many(150), outcome: "problem" }, { ids: many(51, "least-grants"), outcome: "problem" }] }],
    [ANSWER_NAME, { answers: [{ ids: many(150), outcome: "problem" }, { ids: many(49, "least-grants"), outcome: "problem" }, { id: C, outcome: "problem" }] }],
  ]);
  assert.equal(over.sent, null);
  assert.match(over.res.content[0].text, /answers: .*201 records.*200/);
  assert.notEqual(at.sent, null, JSON.stringify(at.res).slice(0, 300));
});

const READ_PROBES = [
  ["an empty list", { detail: [] }, /detail/],
  ["41 ids", { detail: many(41) }, /detail/],
  ["a repeated id", { detail: [A, B, A] }, /detail/],
  ["an id not a string", { detail: [A, 7] }, /detail/],
  ["an id not in record form", { detail: [A, "Not An Id"] }, /detail/],
  ["an id over 600 characters", { detail: [A, `rls-enabled@${"a".repeat(600)}`] }, /detail/],
  ["a list with an offset", { detail: [A, B], offset: 3 }, /offset/],
  ["an id place shaped like a value", { detail: [A, "rls-enabled@jdoe@example.com"] }, /detail\[1\] holds/],
];

test("GA1: every detail list core refuses on shape is refused here, and nothing is sent", async () => {
  const out = await through(READ_PROBES.map(([, args]) => [READ_NAME, args]));
  for (const [i, [label, , words]] of READ_PROBES.entries()) {
    const { res, sent } = out[i];
    assert.equal(sent, null, `${label}: sent ${JSON.stringify(sent)?.slice(0, 200)}`);
    assert.equal(res.isError, true, `${label}: ${JSON.stringify(res).slice(0, 200)}`);
    assert.match(res.content[0].text, words, label);
  }
});

test("GA1: a good group answer and a good detail list are sent, and the reply names the members kept", async () => {
  const [answer, read] = await through([[ANSWER_NAME, { answers: [GROUP, { id: C, outcome: "problem" }] }], [READ_NAME, { detail: many(40) }]]);
  assert.deepEqual(answer.sent.answer[0].ids, [A, B]);
  assert.equal(answer.sent.answer[0].note, SECOND_LOOK_SENT_REASON);
  assert.match(answer.res.content[0].text, new RegExp(`covered: ${JSON.stringify([A, B]).replace(/[[\]]/g, "\\$&")}`));
  assert.deepEqual(read.sent.read, { detail: many(40) });
});

// --- the reply ------------------------------------------------------------------------------------------------------
test("GA1: a refused member is named by index and id, and covered lists the members kept", () => {
  const answer = { ...BASE, op: "answer", is_fetch_only: false, answered: 1, covered: [A],
    refused: [{ i: 0, id: B, reason: "detail_not_read", do: `Call read_findings with {"detail": "${B}"}, then answer again.` }] };
  assert.equal(validateResponse(answer), null, JSON.stringify(validateResponse(answer)));
  const lines = findingsText(answer).split("\n");
  assert.ok(lines.includes(`refused answers[0] ${B}: detail_not_read. Call read_findings with {"detail": "${B}"}, then answer again.`), lines.join("\n"));
  assert.ok(lines.includes(`covered: ${JSON.stringify([A])}`), lines.join("\n"));
  const single = findingsText({ ...answer, covered: undefined, refused: [{ i: 2, reason: "unknown_record" }] }).split("\n");
  assert.ok(single.includes("refused answers[2]: unknown_record"), single.join("\n"));
  assert.ok(!single.some((l) => l.startsWith("covered:")));
});

// --- core's request schema ------------------------------------------------------------------------------------------
const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = CORE_DIR && join(CORE_DIR, "request.schema.json"); // unset: "", never a file in the working folder

test("GA1: each group answer and detail list the tool sends fits core's request.schema.json, and each probe refused here core's schema refuses too",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, async () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-ga1-cfg-"))), "custosa");
    const s = await stub(() => ({ status: 200, json: { ...BASE, op: "answer", is_fetch_only: false, answered: 0, refused: [] } }));
    writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
    const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {},
      evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
    try {
      for (const [name, given] of [[ANSWER_NAME, { session: SESSION, answers: [GROUP, { id: C, outcome: "problem" }] }],
        [ANSWER_NAME, { session: SESSION, answers: [{ ids: many(200), outcome: "problem" }] }],
        // T29 ER1 r3: an answer's read list, each page's read token sent back
        [ANSWER_NAME, { session: SESSION, answers: [{ ...GROUP, read: ["0-1." + "ab".repeat(16), "1-4." + "cd".repeat(16)] }] }],
        [READ_NAME, { session: SESSION, detail: [A, B] }], [READ_NAME, { session: SESSION, detail: many(40) }]]) {
        await runCheck(findingsArgs(name, given), { roots: [] });
        const body = s.calls.at(-1).body;
        assert.ok(fits(body), `${name}: ${ajv.errorsText(fits.errors)}`);
      }
    } finally { await s.close(); }
    // the shape probes: core's schema refuses each (a group across practices and the member count core refuses in its
    // intake, not its schema)
    const intakeOnly = new Set(["a group across practices", "a group id place shaped like a value", "a group ref shaped like a value"]);
    for (const [label, item] of ANSWER_PROBES) {
      if (intakeOnly.has(label)) continue;
      assert.equal(fits({ goal: "check", session: SESSION, answer: [item] }), false, label);
    }
    for (const [label, args] of READ_PROBES) {
      if (["an id place shaped like a value", "a list with an offset"].includes(label)) continue;   // core's intake
      const { offset, ...read } = args;
      assert.equal(fits({ goal: "check", session: SESSION, read, ...(offset === undefined ? {} : { offset }) }), false, label);
    }
  });
