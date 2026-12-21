/* T29-P1-C641, the CLI half (PHI Schema Check redesign, phase 1): the record tool takes the assistant's rows, one per
 * place (row shape T29-P3-C1025), and sends them on a check with the session. A row's note never leaves this computer.
 * A session's first check sends rows: [], so core keeps it as a session that records rows and says done only once every
 * applicable practice has a row (T29-P1-C670 item 3). The CLI never turns a row into a verdict, and never reads an
 * in_progress answer with rows_missing as done. Stub evaluator and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import AjvModule from "ajv";
import { makeRunCheck, MAX_ROWS, RECORD_INPUT_SCHEMA, RECORD_NAME, RECORD_TOOL, rowsForSend, TOOL_ERRORS, TOOLS,
  withRowsRefused } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET = { id: "2026-10-20.0123abcd", rules: RULES, queries: [] };
const TOKEN = `phisc_${"t".repeat(43)}`;
const SESSION = EVALUATE_OK.session;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
function repo() {
  const root = temp("c641-rows-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
async function setup(handler) {
  const configDir = join(temp("c641-rows-cfg-"), "custosa");
  const s = await stub(handler);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false, buildOptions: quiet, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  return { s, runCheck };
}
const evaluations = (s) => s.calls.filter((c) => c.body && c.body.fact_document);
const NOTE = "The `visits` handler reads the row with no owner check.";
const ROWS = [
  { practice_id: "authz-every-handler", at: "src/db.ts:1", outcome: "problem", note: NOTE },
  { practice_id: "tls-in-transit", object: "public.visits", outcome: "ok" },
  { practice_id: "audit-log-reads", at: "src/db.ts:1-1", outcome: "nothing_found", note: "No read path here." },
];

test("record is a fourth tool: its input is the session and the rows, both required, and the rows go unchecked per row", () => {
  assert.deepEqual(TOOLS.map((t) => t.name).slice(0, 4), ["check_schema", "schema_guidance", "get_result", RECORD_NAME]);  // T29 findings DB: the three findings tools follow
  assert.equal(RECORD_TOOL.annotations.readOnlyHint, false);
  const validate = new Ajv({ strict: true }).compile(RECORD_INPUT_SCHEMA);
  assert.ok(validate({ session: SESSION, rows: ROWS }), JSON.stringify(validate.errors));
  // one odd row never fails the call's own schema: rowsForSend and core refuse it by its index (C641: never the batch)
  assert.ok(validate({ session: SESSION, rows: [...ROWS, { practice_id: "x", outcome: "maybe", extra: 1 }] }));
  assert.ok(validate({ rows: ROWS }), "T29 CL8: session is optional, the root's last session");
  assert.ok(!validate({ session: SESSION }));
  assert.ok(!validate({ session: SESSION, rows: Array(MAX_ROWS + 1).fill(ROWS[0]) }));
  assert.ok(!validate({ session: SESSION, rows: ROWS, goal: "check" }), "record takes no goal");
});

test("rowsForSend keeps practice, place and outcome only: never a note, and a value-shaped place never leaves", () => {
  const out = rowsForSend([
    ROWS[0],
    { practice_id: "authz-every-handler", at: "src/db.ts:1", outcome: "ok", why: "extra key" },     // not closed
    "a string",                                                                                       // not an object
    { practice_id: "audit-log-reads", object: "rls-policy@jane.doe@example.com", outcome: "problem" }, // a value
    ROWS[1],
  ]);
  assert.deepEqual(out.rows, [{ practice_id: "authz-every-handler", at: "src/db.ts:1", outcome: "problem" },
    { practice_id: "tls-in-transit", object: "public.visits", outcome: "ok" }]);
  assert.deepEqual(out.index, [0, 4]);
  assert.deepEqual(out.refused, [{ i: 1, reason: "bad_row" }, { i: 2, reason: "bad_row" }, { i: 3, reason: "values_in_place" }]);
  assert.ok(!JSON.stringify(out.rows).includes(NOTE));
});

// T29-P3-C1037: every field that leaves is of a closed form, refused here on core's _row_refusal reasons, so a secret or
// a patient value in any field never leaves before core refuses it.
const KEY = `sk_live_${"4eC39HqLyjWDarjtT1zdp7dc".repeat(2)}`;
const LEAKS = [
  [{ practice_id: "authz-every-handler", at: "src/db.ts:1", object: KEY, outcome: "ok" }, "bad_place"],
  [{ practice_id: KEY, at: "src/db.ts:1", outcome: "ok" }, "unknown_practice"],
  [{ practice_id: "authz-every-handler", at: "src/db.ts:1", outcome: KEY }, "bad_outcome"],
  [{ practice_id: "authz-every-handler", at: "src/db.ts:1", object: "jane.doe@example.com", outcome: "ok" }, "bad_place"],
  [{ practice_id: "authz-every-handler", object: "jane.doe@example.com", outcome: "ok" }, "bad_place"],
  [{ practice_id: "authz-every-handler", object: KEY, outcome: "ok" }, "values_in_place"],
  [{ practice_id: "authz-every-handler", at: `src/${KEY}.ts:3`, outcome: "ok" }, "values_in_place"],
  [{ practice_id: "authz-every-handler", at: "notes/jane.doe@example.com.md:3", outcome: "ok" }, "values_in_place"],
  [{ practice_id: "authz-every-handler", at: KEY, outcome: "ok" }, "bad_place"],
  [{ practice_id: "authz-every-handler", at: "src/db.ts:9-3", outcome: "ok" }, "bad_place"],
  [{ practice_id: "authz-every-handler", outcome: "ok" }, "bad_place"],
  [{ practice_id: "authz-every-handler", object: 7, outcome: "ok" }, "bad_place"],
  [{ practice_id: "Authz", at: "src/db.ts:1", outcome: "ok" }, "unknown_practice"],
  [{ practice_id: "a".repeat(65), at: "src/db.ts:1", outcome: "ok" }, "unknown_practice"],
  [{ at: "src/db.ts:1", outcome: "ok" }, "bad_row"],
];
test("rowsForSend refuses a row on core's shape reasons before send: no secret or value in any field leaves", () => {
  const out = rowsForSend(LEAKS.map(([row]) => row));
  assert.deepEqual(out.rows, []);
  assert.deepEqual(out.refused, LEAKS.map(([, reason], i) => ({ i, reason })));
});

test("record sends none of a leaking row's fields, end to end: the sent body holds only the good rows", async () => {
  const root = repo();
  const answer = { ...EVALUATE_OK, rows_recorded: 1, rows_refused: [], rows_total: 1 };
  const { s, runCheck } = await setup(() => ({ status: 200, json: answer }));
  try {
    const out = await runCheck({ goal: "check", session: SESSION, rows: [...LEAKS.map(([row]) => row), ROWS[0]] }, { roots: [root] });
    const [call] = evaluations(s);
    assert.deepEqual(call.body.rows, [{ practice_id: "authz-every-handler", at: "src/db.ts:1", outcome: "problem" }]);
    const sent = JSON.stringify(s.calls.map((c) => c.body));
    assert.ok(!sent.includes("sk_live_") && !sent.includes("jane.doe"), "no secret or value leaves");
    assert.deepEqual(out.rows_refused, LEAKS.map(([, reason], i) => ({ i, reason })));
  } finally { await s.close(); }
});

test("core's rows_refused indexes map back to the call's own rows, with the CLI's refusals, in order", () => {
  const sent = { rows: [{}, {}], index: [0, 4], refused: [{ i: 1, reason: "bad_row" }, { i: 3, reason: "values_in_place" }] };
  const answer = { ...EVALUATE_OK, rows_recorded: 1, rows_refused: [{ i: 1, reason: "unknown_practice" }], rows_total: 1 };
  assert.deepEqual(withRowsRefused(answer, sent).rows_refused, [{ i: 1, reason: "bad_row" }, { i: 3, reason: "values_in_place" },
    { i: 4, reason: "unknown_practice" }]);
  const error = { error: "invalid_fact_document", next_step: "x" };
  assert.equal(withRowsRefused(error, sent), error);
});

test("a session's first check sends rows: [], so core keeps it as one that records rows; a later plain check sends none", async () => {
  const root = repo();
  const { s, runCheck } = await setup(() => ({ status: 200, json: EVALUATE_OK }));
  try {
    await runCheck({ goal: "check" }, { roots: [root] });
    await runCheck({ goal: "check", session: SESSION }, { roots: [root] });
    const [first, second] = evaluations(s);
    assert.deepEqual(first.body.rows, []);
    assert.equal(first.body.session, undefined);
    assert.equal(second.body.session, SESSION);
    assert.equal("rows" in second.body, false);
  } finally { await s.close(); }
});

test("record's rows go out on a check with the session, never with a note or as a verdict", async () => {
  const root = repo();
  const answer = { ...EVALUATE_OK, rows_recorded: 3, rows_refused: [], rows_total: 3 };
  const { s, runCheck } = await setup(() => ({ status: 200, json: answer }));
  try {
    const out = await runCheck({ goal: "check", session: SESSION, rows: ROWS }, { roots: [root] });
    const [call] = evaluations(s);
    assert.equal(call.body.goal, "check");
    assert.equal(call.body.session, SESSION);
    assert.deepEqual(call.body.rows, ROWS.map(({ note, ...r }) => r));
    assert.equal("verdicts" in call.body, false, "a row is never sent as a verdict");
    const sent = JSON.stringify(s.calls.map((c) => c.body));
    assert.ok(!sent.includes(NOTE) && !sent.includes("No read path here."), "no note leaves this computer");
    assert.equal(out.rows_recorded, 3);
  } finally { await s.close(); }
});

test("rows with no session, or on a fix, are refused here and nothing is sent", async () => {
  const root = repo();
  const { s, runCheck } = await setup(() => ({ status: 200, json: EVALUATE_OK }));
  try {
    assert.equal((await runCheck({ goal: "check", rows: ROWS }, { roots: [root] })).next_step, TOOL_ERRORS.rows_need_session);
    assert.equal((await runCheck({ goal: "fix", session: SESSION, rows: ROWS }, { roots: [root] })).next_step, TOOL_ERRORS.verdicts_need_check);
    assert.equal(s.calls.length, 0);
  } finally { await s.close(); }
});

test("a partial row set never reads as done: the answer stays in_progress with row owed lines, and no report is written", async () => {
  const root = repo();
  // T29 Line B, B1b: each owed practice's index.practices line says row owed (core's rows_missing is gone)
  const owe = "not passed: needs review; high; needs_review 1; records 0, unanswered 0; row owed";
  const lines = { "audit-log-reads": owe, "rls-enabled": owe };
  const index = { result_counts: { by_state: { pass: 0, fail: 0, not_applicable: 0, needs_review: 2, unknown: 0, error: 0 },
    by_severity: { high: 2 }, by_state_and_severity: [{ state: "needs_review", severity: "high", count: 2 }] },
    practices: lines, questions: [], concerns: [], fixes: [], lists: [] };
  const answer = { ...EVALUATE_OK, status: "in_progress", index, rows_recorded: 1, rows_refused: [], rows_total: 1,
    next_step: "2 applicable practices still have no row: check each in the code. Answer the questions." };
  const { s, runCheck } = await setup(() => ({ status: 200, json: answer }));
  try {
    const out = await runCheck({ goal: "check", session: SESSION, rows: [ROWS[1]] }, { roots: [root] });
    assert.equal(out.status, "in_progress");
    assert.deepEqual(out.index.practices, lines);
    assert.ok(!(out.local_notes ?? []).some((n) => /report/i.test(n)), "no dated report for a run that isn't done");
  } finally { await s.close(); }
});

test("the server sends a record call to the check as {goal check, session, rows}, with the project's roots", async () => {
  const { PassThrough } = await import("node:stream");
  const { startServer } = await import("../lib/inspector/server.mjs");
  const stdin = new PassThrough(), stdout = new PassThrough();
  const seen = [];
  const root = repo();
  const done = startServer({ stdin, stdout, root, runCheck: async (args, ctx) => { seen.push({ args, roots: ctx.roots }); return { ...EVALUATE_OK }; } });
  let buffer = "", id = 0;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    for (let nl; (nl = buffer.indexOf("\n")) >= 0;) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => new Promise((ok) => { const n = ++id; pending.set(n, ok); stdin.write(JSON.stringify({ jsonrpc: "2.0", id: n, method, params }) + "\n"); });
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
  stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  const out = await request("tools/call", { name: RECORD_NAME, arguments: { session: SESSION, rows: ROWS } });
  assert.equal(out.result.isError, undefined, JSON.stringify(out.result));
  assert.deepEqual(seen.map((x) => x.args), [{ goal: "check", session: SESSION, rows: ROWS }]);
  assert.equal(seen[0].roots.length, 1);
  // T29 CL8: no session reaches the check, which takes the root's last session or refuses (rows_need_session)
  const bare = await request("tools/call", { name: RECORD_NAME, arguments: { rows: ROWS } });
  assert.equal(bare.result.isError, undefined, JSON.stringify(bare.result));
  assert.deepEqual(seen.map((x) => x.args), [{ goal: "check", session: SESSION, rows: ROWS }, { goal: "check", rows: ROWS }]);
  assert.equal(seen[1].roots.length, 1);
  stdin.end();
  await done;
});

// T29 findings DB: the checklist is the named list checklist (its next step names it), never inline, so the summary
// no longer counts an inline checklist; it gives the records' ledger instead
test("the summary names the records' ledger, the rows recorded and refused, and the practices still owed a row", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  // the stub adds up as core's ledger does: 1 answered (nothing_found), 2 unanswered (a fail, counted a problem, and
  // an open item); problems + ok + not_applicable + nothing_found + open = records
  const records = { records: 3, answered: 1, unanswered: 2, problems: 1, ok: 0, not_applicable: 0, nothing_found: 1, open: 1, done: false };
  const text = textFor({ ...EVALUATE_OK, records, rows_recorded: 2, rows_refused: [{ i: 1, reason: "bad_place" }],
    rows_total: 5, index: { ...EVALUATE_OK.index, practices: { b: "not passed: needs review; high; needs_review 1; records 0, unanswered 0; row owed" } } }, { full: false });
  assert.doesNotMatch(text, /Checklist:/);
  assert.match(text, /Records: 3 \(fails and open items\), 2 unanswered, 1 problems, 0 ok, 0 not applicable, 1 nothing found, 1 open\. Done only when every practice has an answer/);
  assert.match(text, /Rows: 2 recorded, 1 refused \(rows_refused, by index and reason\), 5 in the session\./);
  assert.match(text, /1 practice still has no row \(row owed in index\.practices\): the run isn't done\./);
});

test("the first answer's owed rows are counted from the index.practices lines that say row owed, as on every later answer (tracker EV10; T29 Line B, B1b)", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  const owe = "not passed: needs review; high; needs_review 1; records 0, unanswered 0; row owed";
  const owing = textFor({ ...EVALUATE_OK, status: "in_progress", index: { ...EVALUATE_OK.index, practices: { a: owe, b: "passed; high; pass 1; records 0, unanswered 0", c: owe } } }, { full: false });
  assert.match(owing, /2 practices still have no row \(row owed in index\.practices\): the run isn't done\./);
  assert.doesNotMatch(owing, /no_row_needed/);
  const none = textFor({ ...EVALUATE_OK }, { full: false });
  assert.doesNotMatch(none, /no row/);
});

// T29 RO1 slice 2 (T29-P1-C1003 item 3): records.reopened, the records whose ok or not_applicable no longer stands,
// gets one line after the ledger; reopened_more counts the ones past the list. No line when there is none.
test("the summary names the reopened records after the ledger, with was, now and why, and how many more", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  const records = { records: 3, answered: 1, unanswered: 2, problems: 1, ok: 0, not_applicable: 0, nothing_found: 1, open: 1, done: false };
  const reopened = [{ id: "p@src/a.ts", was: "ok", now: "fail", why: "new_fail" },
    { id: "q@public.t", was: "not_applicable", now: "needs_review", why: "lines_changed" }];
  const text = textFor({ ...EVALUATE_OK, records: { ...records, reopened, reopened_more: 4 } }, { full: false });
  assert.match(text, /\nReopened: p@src\/a\.ts \(ok -> fail, new_fail\), q@public\.t \(not_applicable -> needs_review, lines_changed\) and 4 more\.\n/);
  assert.ok(text.indexOf("Records: ") < text.indexOf("Reopened: "));
  const one = textFor({ ...EVALUATE_OK, records: { ...records, reopened: reopened.slice(0, 1) } }, { full: false });
  assert.match(one, /\nReopened: p@src\/a\.ts \(ok -> fail, new_fail\)\.\n/);
  for (const none of [records, { ...records, reopened: [] }]) {
    assert.doesNotMatch(textFor({ ...EVALUATE_OK, records: none }, { full: false }), /Reopened/);
  }
});
