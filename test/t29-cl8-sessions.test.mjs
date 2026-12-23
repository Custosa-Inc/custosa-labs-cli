/* T29 CL8 (T29-P1-C845): session is optional on every tool and defaults to the root's last session; the small
 * per-session maps (fix proofs, handlers, issued questions, learning) are kept in sessions.json in the project's state
 * folder on this computer (localDirOf, T29 CL9), never in the repository, so a
 * server restart keeps the proofs verify needs; a stale or unknown session id is refused with the id to use, never
 * swapped silently for another root's session. Stub evaluator and temp folders only. stateEnv is {} wherever the file
 * is written (runners set CI=true, and nothing is written in CI). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import AjvModule from "ajv";
import { FINDINGS_NAMES, makeRunCheck, PROOF_NOTES, TOOLS, TOOL_ERRORS } from "../lib/inspector/tool.mjs";
import * as S from "../lib/inspector/sessions.mjs";
import { loadInstallKey } from "../lib/inspector/secrets.mjs";
import { startServer } from "../lib/inspector/server.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";
import { localDirOf } from "../lib/inspector/localstate.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const TOKEN = `phisc_${"t".repeat(43)}`;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
function repo() {
  const root = temp("cl8-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
// the project's state folder (T29 CL9: under XDG_STATE_HOME, which test/tmp-sandbox.mjs points at the sandbox)
const stateDir = (root) => localDirOf(root);
const sessionFile = (root) => join(stateDir(root), "sessions.json");
const ses = (n) => `ps_s${n}x`.padEnd(25, "q");
const INDEX = (fixes = []) => ({ result_counts: { by_state: { pass: 0, fail: 1, not_applicable: 0, needs_review: 0, unknown: 0, error: 0 },
  by_severity: {}, by_state_and_severity: [] }, practices: {}, questions: [], concerns: [], fixes, lists: [] });
const SQL = "SET search_path = pg_catalog, pg_temp;\nSELECT 1;\nRESET search_path;";
const FIX = { finding: "rls-enabled@public.patients", practice_id: "rls-enabled", object: "public.patients", kind: "migration", cut: [] };

/* The stub evaluator: an evaluation without a session starts a new one (ps_..1, ps_..2, ...); with one, it keeps it. */
function evaluator() {
  let next = 0;
  return (call) => {
    const b = call.body;
    if (b.select) {
      const results = b.part === "proof" ? [{ finding: FIX.finding, practice_id: FIX.practice_id, object: FIX.object, state: "fail",
        severity: "high", proof: { test_sql: SQL, proof_id: "0123456789abcdef" } }] : [];
      return { status: 200, json: { goal: b.goal, session: b.session, select: b.select, part: b.part ?? "detail", matched: results.length,
        results, is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } };
    }
    const session = b.session ?? ses(++next);
    return { status: 200, json: { ...EVALUATE_OK, goal: b.goal, session, index: INDEX(b.goal === "fix" ? [FIX] : []) } };
  };
}

async function setup({ handler = evaluator(), configDir = join(temp("cl8-cfg-"), "custosa"), s = null, stateEnv = {} } = {}) {
  s ??= await stub(handler);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const ran = [];
  const make = () => makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, stateEnv,
    environmentFor: () => ({ environment: { value: "development", source: "setup" }, note: null }),
    runProofs: async (proofs) => { ran.push(proofs); return proofs.map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, result: "pass" })); },
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  return { s, make, ran, configDir, runCheck: make() };
}
const evaluations = (s) => s.calls.filter((c) => !c.body.select).map((c) => c.body);

test("CL8: session is optional in the input schema of every tool but the three findings tools, which require it", () => {
  const ajv = new Ajv({ strict: false });
  // The findings tools came with the findings DB after CL8 and keep their session required (CL8 r3 restack).
  for (const tool of TOOLS.filter((t) => !FINDINGS_NAMES.includes(t.name))) {
    assert.ok(!(tool.inputSchema.required ?? []).includes("session"), `${tool.name} requires session`);
    assert.ok(tool.inputSchema.properties.session, `${tool.name} takes a session`);
  }
  const byName = Object.fromEntries(TOOLS.map((t) => [t.name, ajv.compile(t.inputSchema)]));
  assert.equal(byName.get_result({ select: { state: "fail" } }), true);
  assert.equal(byName.record({ rows: [] }), true);
});

test("CL8: get_result, record and a verify without a session use the root's last session", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const first = await runCheck({ goal: "check" }, { roots: [root] });
    assert.equal(first.session, ses(1));
    await runCheck({ goal: "check", select: { state: "fail" } }, { roots: [root] });
    assert.equal(s.calls.at(-1).body.session, ses(1), "get_result reads the root's last session");
    await runCheck({ goal: "check", rows: [] }, { roots: [root] });
    assert.equal(evaluations(s).at(-1).session, ses(1), "record goes on in the root's last session");
    await runCheck({ goal: "verify" }, { roots: [root] });
    assert.equal(evaluations(s).at(-1).session, ses(1), "verify goes on in the root's last session");
  } finally { await s.close(); }
});

test("CL8: a restart keeps the fix proofs: verify in a new process, with no session, sends their results", async () => {
  const root = repo();
  const { s, make, ran } = await setup();
  try {
    const before = make();
    await before({ goal: "fix", finding_ids: [FIX.finding] }, { roots: [root] });
    const file = sessionFile(root);
    assert.ok(existsSync(file), "sessions.json is written");
    assert.equal(lstatSync(file).mode & 0o777, 0o600);
    // T29 CL8 r7: nothing of the sessions is in the repository (CL9 r2 took local/ out of .custosa/.gitignore)
    assert.equal(existsSync(join(root, ".custosa/local")), false, "nothing under .custosa/local");
    assert.ok(!file.startsWith(`${root}/`), `sessions.json is outside the project: ${file}`);
    assert.ok(!existsSync(join(root, ".custosa/.gitignore")) || !readFileSync(join(root, ".custosa/.gitignore"), "utf8").includes("local"));
    const after = make(); // the server restarted: nothing in memory
    await after({ goal: "verify" }, { roots: [root] });
    const verify = evaluations(s).at(-1);
    assert.equal(verify.session, ses(1));
    assert.deepEqual(verify.proof_results, [{ object_id: FIX.finding, proof_id: "0123456789abcdef", result: "pass" }]);
    assert.equal(ran.length, 1);
  } finally { await s.close(); }
});

test("CL8: an unknown session id is refused with the id to use, and nothing is sent", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    await runCheck({ goal: "check" }, { roots: [root] });
    const n = s.calls.length;
    for (const args of [{ goal: "check", session: ses(99) }, { goal: "check", session: ses(99), select: { state: "fail" } }]) {
      const out = await runCheck(args, { roots: [root] });
      assert.equal(out.error, "session_unknown", JSON.stringify(out));
      assert.equal(out.local, true);
      assert.ok(out.next_step.includes(ses(1)), out.next_step);
    }
    assert.equal(s.calls.length, n);
  } finally { await s.close(); }
});

test("CL8: another root's session is refused for an evaluation and read by get_result while live, and a root with no session never falls back to another root's", async () => {
  const a = repo(), b = repo(), c = repo();
  const { s, runCheck } = await setup();
  try {
    await runCheck({ goal: "check" }, { roots: [a] });   // ps_..1
    await runCheck({ goal: "check" }, { roots: [b] });   // ps_..2
    const n = s.calls.length;
    // T29-P3-C1442 low 1: an evaluation with another root's session is refused; a get_result with it, while it is live,
    // reads it (the same chat checked both roots); an unknown id is still refused, never swapped for another root's
    const out = await runCheck({ goal: "check", session: ses(1) }, { roots: [b] });
    assert.equal(out.error, "session_other_root", JSON.stringify(out));
    assert.ok(out.next_step.includes(ses(2)), out.next_step);
    assert.equal(s.calls.length, n);
    const read = await runCheck({ goal: "check", session: ses(1), select: { state: "fail" } }, { roots: [b] });
    assert.equal(read.error, undefined, JSON.stringify(read));
    assert.equal(s.calls.at(-1).body.session, ses(1), "an explicit live session of another root is read");
    const unknown = await runCheck({ goal: "check", session: ses(99), select: { state: "fail" } }, { roots: [b] });
    assert.equal(unknown.error, "session_unknown", JSON.stringify(unknown));
    assert.equal(s.calls.length, n + 1);
    // root c has no session: get_result can't default, and never takes a's or b's
    assert.equal((await runCheck({ goal: "check", select: { state: "fail" } }, { roots: [c] })).next_step, TOOL_ERRORS.needs_session);
    assert.equal(s.calls.length, n + 1);
    // and a check on c starts its own session
    await runCheck({ goal: "check" }, { roots: [c] });
    assert.equal(evaluations(s).at(-1).session, undefined);
  } finally { await s.close(); }
});

test("CL8: a stale session (past the evaluator's 24 hours) is not the default, and sent by name it is refused with the live one", async () => {
  const root = repo();
  let skew = 0;
  const { s, configDir } = await setup();
  const make = () => makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, stateEnv: {}, now: () => Date.now() + skew,
    environmentFor: () => ({ environment: { value: "development", source: "setup" }, note: null }),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    await make()({ goal: "check" }, { roots: [root] });   // ps_..1
    skew = 25 * 60 * 60 * 1000;
    await make()({ goal: "check" }, { roots: [root] });
    assert.equal(evaluations(s).at(-1).session, undefined, "an expired last session is not used: a new one starts");
    const out = await make()({ goal: "check", session: ses(1), select: { state: "fail" } }, { roots: [root] });
    assert.equal(out.error, "session_unknown", JSON.stringify(out));
    assert.ok(out.next_step.includes(ses(2)), out.next_step);
  } finally { await s.close(); }
});

test("CL8: the evaluator's session_unknown drops that session, so the next call starts a new one", async () => {
  const root = repo();
  let gone = false;
  const base = evaluator();
  const handler = (call) => (gone && call.body.session === ses(1)
    ? { status: 404, json: { error: "session_unknown", next_step: "This session is unknown or has expired.", correlation_id: "corr_12345678" } }
    : base(call));
  const { s, runCheck } = await setup({ handler });
  try {
    await runCheck({ goal: "check" }, { roots: [root] });
    gone = true;
    const out = await runCheck({ goal: "check" }, { roots: [root] });
    assert.equal(out.error, "session_unknown");
    await runCheck({ goal: "check" }, { roots: [root] });
    assert.equal(evaluations(s).at(-1).session, undefined);
  } finally { await s.close(); }
});

test("CL8: a corrupt or tampered sessions.json is treated as empty and never crashes the call", async () => {
  for (const bad of ["{not json", JSON.stringify({ version: 1, last: ses(7), sessions: { [ses(7)]: { at: Date.now(), learning: true } }, mac: "0".repeat(64) }), "[]", "null"]) {
    const root = repo();
    mkdirSync(stateDir(root), { recursive: true });
    writeFileSync(sessionFile(root), bad);
    const { s, runCheck } = await setup();
    try {
      const out = await runCheck({ goal: "check" }, { roots: [root] });
      assert.equal(out.error, undefined, JSON.stringify(out));
      assert.equal(evaluations(s)[0].session, undefined, `a planted last session is never used: ${bad}`);
      assert.equal(JSON.parse(readFileSync(sessionFile(root), "utf8")).last, ses(1));
    } finally { await s.close(); }
  }
});

test("CL8: a symlinked state folder is never read or written through", async () => {
  const root = repo(), elsewhere = temp("cl8-elsewhere-");
  mkdirSync(dirname(stateDir(root)), { recursive: true });
  symlinkSync(elsewhere, stateDir(root));
  const { s, runCheck } = await setup();
  try {
    const out = await runCheck({ goal: "check" }, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.deepEqual(readdirSync(elsewhere), []);
    await runCheck({ goal: "check", select: { state: "fail" } }, { roots: [root] });
    assert.equal(s.calls.at(-1).body.session, ses(1), "the process still keeps the last session");
  } finally { await s.close(); }
});

test("CL8: in CI nothing is written, and the last session is still the default in the process", async () => {
  const root = repo();
  const { s, runCheck } = await setup({ stateEnv: { CI: "true" } });
  try {
    await runCheck({ goal: "check" }, { roots: [root] });
    await runCheck({ goal: "check", select: { state: "fail" } }, { roots: [root] });
    assert.equal(s.calls.at(-1).body.session, ses(1));
    assert.equal(existsSync(sessionFile(root)), false);
  } finally { await s.close(); }
});

test("CL8: the file stays small: at most 20 sessions, the oldest dropped", async () => {
  const root = repo();
  let next = 100;
  const base = evaluator();
  // an evaluator that starts a new session on every evaluation, so one root collects many
  const handler = (call) => (call.body.select ? base(call)
    : { status: 200, json: { ...EVALUATE_OK, session: ses(++next), index: INDEX() } });
  const { s, runCheck } = await setup({ handler });
  try {
    for (let i = 0; i < 24; i++) {
      await runCheck({ goal: "check" }, { roots: [root] });
      const data = JSON.parse(readFileSync(sessionFile(root), "utf8"));
      assert.ok(Object.keys(data.sessions).length <= 20, `${Object.keys(data.sessions).length} sessions kept`);
      assert.equal(data.last, ses(next));
    }
    const kept = Object.keys(JSON.parse(readFileSync(sessionFile(root), "utf8")).sessions);
    assert.equal(kept.length, 20);
    assert.ok(!kept.includes(ses(101)), "the oldest went first");
    assert.ok(readFileSync(sessionFile(root)).length < 1024 * 1024);
  } finally { await s.close(); }
});

/* The server: get_result and record without a session reach the handler with the project's roots. */
test("CL8: the server passes get_result and record without a session to the handler, with the last check's roots", async () => {
  const root = repo();
  mkdirSync(join(root, ".git"), { recursive: true });
  const got = [];
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root, runCheck: async (args, ctx) => { got.push({ args, roots: ctx.roots }); return { ...EVALUATE_OK }; } });
  let buffer = "", id = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => { const n = id++; const p = new Promise((ok) => pending.set(n, ok)); stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: n, method, params })}\n`); return p; };
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
  stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  try {
    const read = (await request("tools/call", { name: "get_result", arguments: { select: { state: "fail" } } })).result;
    assert.equal(read.isError, undefined, JSON.stringify(read));
    await request("tools/call", { name: "check_schema", arguments: {} });
    const rec = (await request("tools/call", { name: "record", arguments: { rows: [] } })).result;
    assert.equal(rec.isError, undefined, JSON.stringify(rec));
    await request("tools/call", { name: "get_result", arguments: { select: { state: "fail" } } });
    assert.deepEqual(got.map((g) => g.roots), [[root], [root], [root], [root]]);
    assert.equal(got[2].args.session, undefined);
  } finally { stdin.end(); await done; }
});

/* T29-P3-C1442 med 1: a big fix's proofs never make a file the reader refuses. A fix of 150 findings whose proofs are
 * about 12 KB each (1.8 MB) wrote sessions.json past its 1 MB read cap, so after a restart verify went out with no
 * session and no proof_results. */
const FIXES = (n) => Array.from({ length: n }, (_, i) => ({ ...FIX, finding: `rls-enabled@public.t${String(i).padStart(3, "0")}`, object: `public.t${i}` }));
const BIG_SQL = (i) => `SET search_path = pg_catalog, pg_temp;\n-- ${i}\n${"SELECT 1;\n".repeat(1200)}RESET search_path;`;
function bigEvaluator(n) {
  let next = 0;
  return (call) => {
    const b = call.body;
    if (b.select) {
      const results = b.part === "proof" ? FIXES(n).map((f, i) => ({ finding: f.finding, practice_id: f.practice_id, object: f.object,
        state: "fail", severity: "high", proof: { test_sql: BIG_SQL(i), proof_id: `${String(i).padStart(4, "0")}456789abcdef` } })) : [];
      return { status: 200, json: { goal: b.goal, session: b.session, select: b.select, part: b.part ?? "detail", matched: results.length,
        results, is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } };
    }
    const session = b.session ?? ses(++next);
    return { status: 200, json: { ...EVALUATE_OK, goal: b.goal, session, index: INDEX(b.goal === "fix" ? FIXES(n) : []) } };
  };
}
const notesOf = (out) => JSON.stringify(out?.local_notes ?? out?.results?.map((r) => r.response?.local_notes) ?? []);

test("CL8 r2: a fix with 150 proofs of about 12 KB each survives a restart: verify with no session sends all 150", async () => {
  const root = repo();
  const { s, make, ran } = await setup({ handler: bigEvaluator(150) });
  try {
    await make()({ goal: "fix", finding_ids: FIXES(150).map((f) => f.finding) }, { roots: [root] });
    assert.ok(BIG_SQL(0).length > 12000, String(BIG_SQL(0).length));
    assert.ok(lstatSync(sessionFile(root)).size <= 1024 * 1024, `sessions.json is ${lstatSync(sessionFile(root)).size} bytes`);
    const after = make(); // a restart
    await after({ goal: "verify" }, { roots: [root] });
    const verify = evaluations(s).at(-1);
    assert.equal(verify.session, ses(1));
    assert.equal(verify.proof_results?.length, 150);
    assert.equal(ran.length, 1);
    assert.equal(ran[0][0].test_sql, BIG_SQL(0));
  } finally { await s.close(); }
});

test("CL8 r2: proofs past their own cap are not kept, the file is never past what the reader takes, and verify says so", async () => {
  assert.equal(typeof S.MAX_PROOF_BYTES, "number");
  assert.ok(S.MAX_PROOF_BYTES >= 4 * 1024 * 1024, "150 proofs of 12 KB fit");
  assert.equal(typeof PROOF_NOTES.not_kept, "string");
  const configDir = join(temp("cl8-cfg-"), "custosa");
  const key = loadInstallKey({ configDir });
  const proofs = FIXES(20).map((f, i) => ({ object_id: f.finding, proof_id: `${String(i).padStart(4, "0")}456789abcdef`, test_sql: BIG_SQL(i) }));
  const store = (maxProofBytes) => new S.SessionStore({ persist: () => true, key: () => key, maxProofBytes });
  // the file's size with no cap in the way is the boundary
  const probe = repo();
  store(1e9).record(probe, ses(1), { proofs }, { last: true });
  const file = join(stateDir(probe), S.PROOFS_FILE);
  const size = lstatSync(file).size;
  assert.ok(size > 20 * 12000, String(size));
  // just under (at) the cap: kept and read back after a restart
  const under = repo();
  store(size).record(under, ses(1), { proofs }, { last: true });
  assert.deepEqual(store(size).proofsOf(under, ses(1)), { proofs, lost: false });
  // one byte over: not written, and the restart knows the proofs were not kept
  const over = repo();
  store(size - 1).record(over, ses(1), { proofs }, { last: true });
  assert.equal(existsSync(join(stateDir(over), S.PROOFS_FILE)), false);
  assert.deepEqual(store(size - 1).proofsOf(over, ses(1)), { proofs: null, lost: true });
  // a file past the reader's cap (planted, or the cap went down) reads as lost, never a crash
  assert.deepEqual(store(size - 1).proofsOf(under, ses(1)), { proofs: null, lost: true });
  // and verify after the restart sends no proof_results, runs nothing, and says the proofs were not kept
  const root = repo();
  const { s, ran } = await setup({ handler: bigEvaluator(20), configDir });
  const run = (cap) => makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, stateEnv: {}, sessions: store(cap),
    environmentFor: () => ({ environment: { value: "development", source: "setup" }, note: null }),
    runProofs: async (p) => { ran.push(p); return p.map((x) => ({ object_id: x.object_id, proof_id: x.proof_id, result: "pass" })); },
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    await run(size - 1)({ goal: "fix", finding_ids: proofs.map((p) => p.object_id) }, { roots: [root] });
    const out = await run(size - 1)({ goal: "verify" }, { roots: [root] });
    const verify = evaluations(s).at(-1);
    assert.equal(verify.session, ses(1), "verify still goes on in the fix's session");
    assert.equal(verify.proof_results, undefined);
    assert.equal(ran.length, 0);
    assert.ok(notesOf(out).includes(PROOF_NOTES.not_kept.slice(0, 40)), notesOf(out));
  } finally { await s.close(); }
});

test("CL8 r2: sessions.json is never written past the reader's cap, even with large handler maps on the last session", () => {
  const key = loadInstallKey({ configDir: join(temp("cl8-cfg-"), "custosa") });
  const root = repo();
  const store = new S.SessionStore({ persist: () => true, key: () => key });
  const handlers = Object.fromEntries(Array.from({ length: 3000 }, (_, i) => [`h${i}`, "x".repeat(500)]));
  store.record(root, ses(1), { handlers }, { last: true });
  const size = lstatSync(sessionFile(root)).size;
  assert.ok(size <= S.MAX_BYTES, String(size));
  assert.equal(new S.SessionStore({ persist: () => true, key: () => key }).lastLive(root), ses(1));
});

/* T29-P3-C1442 low 2: two chats on one root each keep their own last session; the file's last is used only by a
 * process that has none yet (after a restart). */
test("CL8 r2: two processes on one root keep their own last session", async () => {
  const root = repo();
  let next = 100;
  const base = evaluator();
  const handler = (call) => (call.body.select ? base(call) : { status: 200, json: { ...EVALUATE_OK, session: ses(++next), index: INDEX() } });
  const { s, make } = await setup({ handler });
  try {
    const a = make(), b = make();
    await a({ goal: "check" }, { roots: [root] });   // a: ses(101)
    await b({ goal: "check" }, { roots: [root] });   // b: ses(102), the file's last
    await a({ goal: "check", select: { state: "fail" } }, { roots: [root] });
    assert.equal(s.calls.at(-1).body.session, ses(101), "chat a reads its own last session");
    await b({ goal: "check", select: { state: "fail" } }, { roots: [root] });
    assert.equal(s.calls.at(-1).body.session, ses(102));
    await make()({ goal: "check", select: { state: "fail" } }, { roots: [root] });
    assert.equal(s.calls.at(-1).body.session, ses(102), "a restarted process takes the file's last");
  } finally { await s.close(); }
});

/* T29-P3-C1442 low 3: schema_guidance with no session before any check asks the host for roots, as get_result does. */
test("CL8 r2: the server gives schema_guidance without a session the project's roots before any check", async () => {
  const root = repo();
  mkdirSync(join(root, ".git"), { recursive: true });
  const got = [];
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root, runCheck: async (args, ctx) => { got.push({ args, roots: ctx.roots }); return { ...EVALUATE_OK }; } });
  let buffer = "", id = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => { const n = id++; const p = new Promise((ok) => pending.set(n, ok)); stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: n, method, params })}\n`); return p; };
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
  stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  try {
    const out = (await request("tools/call", { name: "schema_guidance", arguments: { goal: "explain", practice_id: "rls-enabled" } })).result;
    assert.equal(out.isError, undefined, JSON.stringify(out));
    assert.deepEqual(got.map((g) => g.roots), [[root]]);
  } finally { stdin.end(); await done; }
});

/* T29-P3-C1559 med 1: "another root" was known only from this process's memory. In a new process an explicit session
 * id from project A sent on project B, which has no live session, went on in A's session: fix, check and verify were
 * sent, and A's fix proofs ran against B's database. An evaluation (and answer_findings, which writes) now takes an
 * explicit id only when the root's own sessions know it; anything else is refused as session_unknown, nothing sent. */
test("CL8 r5: in a new process another root's session is refused for every evaluation and answer_findings, and nothing is sent", async () => {
  const a = repo(), b = repo();
  const { s, make, ran } = await setup();
  try {
    const first = make();
    await first({ goal: "check" }, { roots: [a] });                            // ses(1), A's
    await first({ goal: "fix", finding_ids: [FIX.finding] }, { roots: [a] });  // in ses(1), with its proofs
    const n = s.calls.length, proofRuns = ran.length;
    const restarted = make();
    for (const args of [{ goal: "fix", session: ses(1), finding_ids: [FIX.finding] }, { goal: "check", session: ses(1) },
      { goal: "verify", session: ses(1) }, { goal: "check", session: ses(1), rows: [] },
      { goal: "check", session: ses(1), answer: [{ id: FIX.finding, outcome: "ok" }] }]) {
      const out = await restarted(args, { roots: [b] });
      assert.equal(out?.error, "session_unknown", `${JSON.stringify(args)} -> ${JSON.stringify(out)}`);
      assert.equal(out.local, true);
      assert.ok(out.next_step.includes(ses(1)), out.next_step);
    }
    assert.equal(s.calls.length, n, "nothing was sent");
    assert.equal(ran.length, proofRuns, "no proofs ran");
    assert.ok(!existsSync(sessionFile(b)) || !readFileSync(sessionFile(b), "utf8").includes(ses(1)), "B never keeps A's session");
    // the first process still refuses it on B as another root's
    const other = await first({ goal: "fix", session: ses(1), finding_ids: [FIX.finding] }, { roots: [b] });
    assert.equal(other.error, "session_other_root", JSON.stringify(other));
    assert.equal(s.calls.length, n);
    // B's own session, from its own check, is taken by name in a new process
    await restarted({ goal: "check" }, { roots: [b] });
    const own = evaluations(s).length;
    const mine = s.calls.at(-1).body.session ?? null;
    assert.equal(mine, null, "B's check started its own session");
    const bSession = JSON.parse(readFileSync(sessionFile(b), "utf8")).last;
    assert.ok(bSession && bSession !== ses(1), bSession);
    const again = await make()({ goal: "check", session: bSession }, { roots: [b] });
    assert.equal(again.error, undefined, JSON.stringify(again));
    assert.equal(evaluations(s).length, own + 1);
    assert.equal(evaluations(s).at(-1).session, bSession);
  } finally { await s.close(); }
});

/* T29-P3-C1559 low 1: before any check in a process, the findings tools got no roots, so no session check ran. They
 * now ask for the project's roots as get_result does. */
test("CL8 r5: the server gives the findings tools the project's roots before any check", async () => {
  const root = repo();
  mkdirSync(join(root, ".git"), { recursive: true });
  const got = [];
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root, runCheck: async (args, ctx) => { got.push({ args, roots: ctx.roots }); return { ...EVALUATE_OK }; } });
  let buffer = "", id = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => { const n = id++; const p = new Promise((ok) => pending.set(n, ok)); stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: n, method, params })}\n`); return p; };
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
  stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  try {
    for (const [name, args] of [["answer_findings", { session: ses(1), answers: [{ id: FIX.finding, outcome: "ok" }] }],
      ["query_findings", { session: ses(1), state: "fail" }], ["read_findings", { session: ses(1), unanswered: 25 }]]) {
      await request("tools/call", { name, arguments: args });
    }
    assert.deepEqual(got.map((g) => g.roots), [[root], [root], [root]]);
  } finally { stdin.end(); await done; }
});

/* T29-P3-C1568 med: guidance picked without strict, then kept the evaluator's answer session as the root's last. In a
 * new process on C with no live session, schema_guidance with A's session went out and wrote A's session as C's last,
 * so C's next check with no session ran in A's session. Any call that keeps a last session (every call but a read)
 * now takes an explicit id only when the root's own sessions know it. */
test("CL8 r6: in a new process another root's session sent to schema_guidance is refused, nothing is sent, and the root's next check starts its own session", async () => {
  const a = repo(), c = repo();
  const { s, make } = await setup();
  try {
    await make()({ goal: "check" }, { roots: [a] });                           // ses(1), A's
    const n = s.calls.length;
    const restarted = make();
    const out = await restarted({ goal: "explain", practice_id: "rls-enabled", session: ses(1) }, { roots: [c] });
    assert.equal(out?.error, "session_unknown", JSON.stringify(out));
    assert.equal(out.local, true);
    assert.equal(s.calls.length, n, "nothing was sent");
    assert.ok(!existsSync(sessionFile(c)) || !readFileSync(sessionFile(c), "utf8").includes(ses(1)), "C never keeps A's session");
    await restarted({ goal: "check" }, { roots: [c] });
    assert.equal(s.calls.at(-1).body.session ?? null, null, "C's check started its own session");
    // guidance with no session still goes out, and with C's own session by name in a new process too
    const cSession = JSON.parse(readFileSync(sessionFile(c), "utf8")).last;
    assert.ok(cSession && cSession !== ses(1), cSession);
    const plain = await make()({ goal: "explain", practice_id: "rls-enabled" }, { roots: [c] });
    assert.equal(plain.error, undefined, JSON.stringify(plain));
    assert.equal(s.calls.at(-1).body.session, cSession);
    const named = await make()({ goal: "explain", practice_id: "rls-enabled", session: cSession }, { roots: [c] });
    assert.equal(named.error, undefined, JSON.stringify(named));
    assert.equal(s.calls.at(-1).body.session, cSession);
  } finally { await s.close(); }
});

/* T29-P3-C1568 low: with no usable roots (no roots capability and no fallback root), answer_findings went on with no
 * root, so no session check ran. It writes, so it is now refused as a check is; the two reads still go on. */
test("CL8 r6: answer_findings with no project root is refused before the handler; the findings reads still run", async () => {
  const got = [];
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root: null, runCheck: async (args, ctx) => { got.push({ args, roots: ctx.roots }); return { ...EVALUATE_OK }; } });
  let buffer = "", id = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => { const n = id++; const p = new Promise((ok) => pending.set(n, ok)); stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: n, method, params })}\n`); return p; };
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
  stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  try {
    const out = (await request("tools/call", { name: "answer_findings", arguments: { session: ses(1), answers: [{ id: FIX.finding, outcome: "ok" }] } })).result;
    assert.equal(out.isError, true, JSON.stringify(out));
    assert.match(out.content[0].text, /no project root/);
    assert.equal(got.length, 0, "the handler never ran");
    await request("tools/call", { name: "query_findings", arguments: { session: ses(1), state: "fail" } });
    await request("tools/call", { name: "read_findings", arguments: { session: ses(1), unanswered: 25 } });
    assert.deepEqual(got.map((g) => g.roots), [[], []]);
  } finally { stdin.end(); await done; }
});
