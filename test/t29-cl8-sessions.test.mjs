/* T29 CL8 (T29-P1-C845): session is optional on every tool and defaults to the root's last session; the small
 * per-session maps (fix proofs, handlers, issued questions, learning) are kept in .custosa/local/sessions.json, so a
 * server restart keeps the proofs verify needs; a stale or unknown session id is refused with the id to use, never
 * swapped silently for another root's session. Stub evaluator and temp folders only. stateEnv is {} wherever the file
 * is written (runners set CI=true, and nothing is written in CI). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import AjvModule from "ajv";
import { makeRunCheck, TOOLS, TOOL_ERRORS } from "../lib/inspector/tool.mjs";
import { startServer } from "../lib/inspector/server.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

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
const sessionFile = (root) => join(root, ".custosa/local/sessions.json");
const ses = (n) => `ps_s${n}x`.padEnd(25, "q");
const INDEX = (fixes = []) => ({ result_counts: { by_state: { pass: 0, fail: 1, not_applicable: 0, needs_review: 0, unknown: 0, error: 0 },
  by_severity: {}, by_state_and_severity: [] }, practices: [], fails: [], open: [], questions: [], concerns: [], fixes, lists: [] });
const SQL = "SET search_path = pg_catalog, pg_temp;\nSELECT 1;\nRESET search_path;";
const FIX = { finding: "rls-off@public.patients", practice_id: "rls-off", object: "public.patients", kind: "migration", cut: [] };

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

test("CL8: session is optional in every tool's input schema", () => {
  const ajv = new Ajv({ strict: false });
  for (const tool of TOOLS) {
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
    assert.equal(readFileSync(join(root, ".custosa/.gitignore"), "utf8"), "local/\n*.custosa-tmp\n");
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

test("CL8: another root's session is refused, and a root with no session never falls back to another root's", async () => {
  const a = repo(), b = repo(), c = repo();
  const { s, runCheck } = await setup();
  try {
    await runCheck({ goal: "check" }, { roots: [a] });   // ps_..1
    await runCheck({ goal: "check" }, { roots: [b] });   // ps_..2
    const n = s.calls.length;
    const out = await runCheck({ goal: "check", session: ses(1), select: { state: "fail" } }, { roots: [b] });
    assert.equal(out.error, "session_other_root", JSON.stringify(out));
    assert.ok(out.next_step.includes(ses(2)), out.next_step);
    // root c has no session: get_result can't default, and never takes a's or b's
    assert.equal((await runCheck({ goal: "check", select: { state: "fail" } }, { roots: [c] })).next_step, TOOL_ERRORS.needs_session);
    assert.equal(s.calls.length, n);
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
    mkdirSync(join(root, ".custosa/local"), { recursive: true });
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

test("CL8: a symlinked .custosa/local is never read or written through", async () => {
  const root = repo(), elsewhere = temp("cl8-elsewhere-");
  mkdirSync(join(root, ".custosa"), { recursive: true });
  symlinkSync(elsewhere, join(root, ".custosa/local"));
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
