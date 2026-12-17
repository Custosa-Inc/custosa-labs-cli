/* T29 CL3 (T29-P1-C848; owner 12-11, T29-P1-C640 "Fixes only on local development databases"; kept by C668): the rule
 * is a check, not only a sentence. check_schema goal fix is refused on this computer, before anything is collected or
 * sent, whenever the project's environment mark (CL2: environment.json, keyed per entry and project) is not
 * development. The refusal is an error that names the mark: never a silent skip, never a pass, nothing charged. A
 * get_result read of a fix session and a verify are not fixes and still go out (verify sends its proofs unread). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, TOOL_ERRORS } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { environmentFor as realEnvironmentFor, markKey, serviceFingerprint, writeEnvironment } from "../lib/inspector/environment.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
function repo() {
  const root = temp("cl3-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
const session = EVALUATE_OK.session;
const ids = ["rls-off@public.patients"];

// `known`: each root takes the session a test sends by name as its own (stub-evaluator.mjs knownSessions); false: only
// the sessions its own calls were given (T29 CL8)
async function setup(environmentFor, { handler = (call) => ({ status: 200, json: { ...EVALUATE_OK, goal: call.body.goal } }), known = true } = {}) {
  const configDir = join(temp("cl3-cfg-"), "custosa");
  const s = await stub(handler);
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  const builds = [];
  const runCheck = makeRunCheck({ ...(known ? { sessions: knownSessions() } : {}), configDir, localOnly: false, buildOptions: quiet, environmentFor,
    build: async (roots, opts) => { builds.push(opts); return (await import("../lib/inspector/factdoc.mjs")).buildFactDocuments(roots, opts); },
    runProofs: async (proofs) => proofs.map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, result: "pass" })),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  return { s, runCheck, builds, configDir };
}
const marked = (value, note = null) => () => ({ environment: { value, source: "setup" }, note, service: "phisc_app" });

test("CL3: a fix on an entry marked production, staging or unknown is refused, naming the mark; nothing collected, sent or charged", async () => {
  for (const mark of ["production", "staging", "unknown"]) {
    const { s, runCheck, builds } = await setup(marked(mark));
    try {
      const out = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [repo()] });
      assert.equal(out.error, "fix_not_development", mark);
      assert.equal(out.local, true, mark);
      assert.equal(out.next_step, TOOL_ERRORS.fix_not_development.replace("{mark}", mark), mark);
      assert.ok(out.next_step.includes(`marked ${mark}`), `the refusal names the mark: ${out.next_step}`);
      assert.match(out.next_step, /local development database/);
      assert.match(out.next_step, /Nothing was sent and nothing was charged/);
      // never a pass: no status, score or findings come back, only the error
      for (const k of ["status", "score", "findings", "index", "fixes"]) assert.equal(out[k], undefined, `${mark} ${k}`);
      assert.equal(s.calls.length, 0, `${mark}: nothing sent`);
      assert.equal(builds.length, 0, `${mark}: nothing collected`);
    } finally { await s.close(); }
  }
});

test("CL3: a fix with no session and no finding_ids is refused the same way (every fix goal, not only own findings)", async () => {
  const { s, runCheck } = await setup(marked("production"));
  try {
    const out = await runCheck({ goal: "fix" }, { roots: [repo()] });
    assert.equal(out.error, "fix_not_development");
    assert.equal(s.calls.length, 0);
  } finally { await s.close(); }
});

test("CL3: the refusal carries the inspector's note on why the mark reads unknown (no entry, no mark here)", async () => {
  const { s, runCheck } = await setup(marked("unknown", "The [phisc_app] entry has no environment mark for this project."));
  try {
    const out = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [repo()] });
    assert.equal(out.error, "fix_not_development");
    assert.deepEqual(out.local_notes, ["The [phisc_app] entry has no environment mark for this project."]);
  } finally { await s.close(); }
});

test("CL3: a project with no database entry at all (real environmentFor) reads unknown and its fix is refused", async () => {
  const home = temp("cl3-home-");
  const { s, runCheck } = await setup((o) => realEnvironmentFor({ ...o, env: {}, home }));
  try {
    const out = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [repo()] });
    assert.equal(out.error, "fix_not_development");
    assert.ok(out.next_step.includes("marked unknown"));
    assert.equal(s.calls.length, 0);
  } finally { await s.close(); }
});

test("CL3: a project marked development at setup for its own entry gets its fix; the same entry marked production in another project does not", async () => {
  const home = temp("cl3-home-");
  writeFileSync(join(home, ".pg_service.conf"), "[phisc_a]\nhost=localhost\nport=54322\ndbname=postgres\nuser=phisc_ro\n", { mode: 0o600 });
  const a = repo(), b = repo();
  for (const r of [a, b]) { mkdirSync(join(r, ".custosa")); writeFileSync(join(r, ".custosa/config.json"), '{"pg_service": "phisc_a"}\n'); }
  const env = (o) => realEnvironmentFor({ ...o, env: {}, home });
  // each project's own session, from a real check on it: a check without a session starts a new one
  const started = [`ps_${"a".repeat(22)}`, `ps_${"b".repeat(22)}`];
  const handler = (call) => ({ status: 200, json: { ...EVALUATE_OK, goal: call.body.goal, session: call.body.session ?? started.shift() } });
  const { s, runCheck, configDir } = await setup(env, { handler, known: false });
  try {
    const fp = serviceFingerprint({ env: {}, home, service: "phisc_a" });
    writeEnvironment("development", { configDir, key: markKey(fp, a) });
    writeEnvironment("production", { configDir, key: markKey(fp, b), said: "this is production" });
    const sessionA = (await runCheck({ goal: "check" }, { roots: [a] })).session;
    assert.equal(sessionA, `ps_${"a".repeat(22)}`);
    const ok = await runCheck({ goal: "fix", session: sessionA, finding_ids: ids }, { roots: [a] });
    assert.equal(ok.error, undefined, JSON.stringify(ok));
    assert.equal(s.calls.filter((c) => c.body.goal === "fix" && !c.body.select).length, 1, "A's fix went out");
    let n = s.calls.length;
    // T29 CL8: A's session is never used for B (another project folder), so B's fix goes on B's own session.
    const otherRoot = await runCheck({ goal: "fix", session: sessionA, finding_ids: ids }, { roots: [b] });
    assert.equal(otherRoot.error, "session_other_root");
    assert.equal(s.calls.length, n, "nothing sent");
    const sessionB = (await runCheck({ goal: "check" }, { roots: [b] })).session; // a check goes out on any mark
    assert.equal(sessionB, `ps_${"b".repeat(22)}`);
    n = s.calls.length;
    const refused = await runCheck({ goal: "fix", session: sessionB, finding_ids: ids }, { roots: [b] });
    assert.equal(refused.error, "fix_not_development");
    assert.ok(refused.next_step.includes("marked production"));
    assert.equal(s.calls.length, n, "B's fix sent nothing");
  } finally { await s.close(); }
});

test("CL3: reads of a fix session (get_result) and verify are not fixes: they go out on any mark", async () => {
  const { s, runCheck } = await setup(marked("production"));
  const root = repo(); // one project: T29 CL8 never takes one project's session for another
  try {
    const read = await runCheck({ goal: "fix", session, select: { list: "fixes.own" } }, { roots: [root] });
    assert.notEqual(read.error, "fix_not_development");
    assert.deepEqual(s.calls.at(-1).body, { goal: "fix", session, select: { list: "fixes.own" } });
    const verify = await runCheck({ goal: "verify", session }, { roots: [root] });
    assert.equal(verify.error, undefined, JSON.stringify(verify));
    assert.equal(s.calls.at(-1).body.goal, "verify");
  } finally { await s.close(); }
});

test("CL3: an unreadable or broken mark file fails closed: the fix is refused as unknown, with the note saying why", async () => {
  const home = temp("cl3-home-");
  writeFileSync(join(home, ".pg_service.conf"), "[phisc_a]\nhost=localhost\nport=54322\ndbname=postgres\nuser=phisc_ro\n", { mode: 0o600 });
  const root = repo();
  mkdirSync(join(root, ".custosa"));
  writeFileSync(join(root, ".custosa/config.json"), '{"pg_service": "phisc_a"}\n');
  const { s, runCheck, configDir } = await setup((o) => realEnvironmentFor({ ...o, env: {}, home }));
  try {
    const fp = serviceFingerprint({ env: {}, home, service: "phisc_a" });
    writeEnvironment("development", { configDir, key: markKey(fp, root) });
    const file = join(configDir, "environment.json");
    // open to other users: refused as a mark, never read as development
    chmodSync(file, 0o644);
    let out = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [root] });
    assert.equal(out.error, "fix_not_development");
    assert.ok(out.next_step.includes("marked unknown"), out.next_step);
    assert.match(out.local_notes[0], /can't be used/);
    // not a mark file at all
    chmodSync(file, 0o600);
    writeFileSync(file, "{not json");
    out = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [root] });
    assert.equal(out.error, "fix_not_development");
    assert.match(out.local_notes[0], /not an environment mark/);
    assert.equal(s.calls.length, 0, "nothing sent");
  } finally { await s.close(); }
});

test("CL3: a mark from any source but setup, or no mark object at all, reads unknown and is refused", async () => {
  for (const environmentFor of [() => ({ environment: { value: "development", source: "assistant" }, note: null }),
    () => ({ environment: null, note: null }), () => null]) {
    const { s, runCheck } = await setup(environmentFor);
    try {
      const out = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [repo()] });
      assert.equal(out.error, "fix_not_development", JSON.stringify(out));
      assert.ok(out.next_step.includes("marked unknown"));
      assert.equal(s.calls.length, 0);
    } finally { await s.close(); }
  }
});

/* T29-P3-C1446 med 1: with several roots (include_other_roots), each root that would get a fix call is held to its own
 * mark, not the first root's. If any of them is not development, the whole call is refused, naming that root's mark
 * and its folder by name (never a full path), and nothing is sent. */
function twoProjects() {
  const home = temp("cl3-home-");
  writeFileSync(join(home, ".pg_service.conf"), "[phisc_a]\nhost=localhost\nport=54322\ndbname=postgres\nuser=phisc_ro\n"
    + "[phisc_b]\nhost=localhost\nport=54323\ndbname=postgres\nuser=phisc_ro\n", { mode: 0o600 });
  const a = repo(), b = repo();
  for (const [r, svc] of [[a, "phisc_a"], [b, "phisc_b"]]) {
    mkdirSync(join(r, ".custosa"));
    writeFileSync(join(r, ".custosa/config.json"), `{"pg_service": "${svc}"}\n`);
  }
  const mark = (configDir, value, r, svc) => writeEnvironment(value, { configDir,
    key: markKey(serviceFingerprint({ env: {}, home, service: svc }), r), said: value === "development" ? null : `this is ${value}` });
  return { home, a, b, mark, env: (o) => realEnvironmentFor({ ...o, env: {}, home }) };
}
const fixCalls = (s) => s.calls.filter((c) => c.body.goal === "fix" && !c.body.select);

test("CL3 r2 (C1446 med 1): roots [a development, b production] or [b, a], include_other_roots: refused, naming b's mark and folder; no fix sent", async () => {
  const p = twoProjects();
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    p.mark(configDir, "production", p.b, "phisc_b");
    for (const roots of [[p.a, p.b], [p.b, p.a]]) {
      const out = await runCheck({ goal: "fix", include_other_roots: true }, { roots });
      assert.equal(out.error, "fix_not_development", JSON.stringify(out));
      assert.equal(out.local, true);
      assert.ok(out.next_step.includes("marked production"), out.next_step);
      if (roots[0] === p.a) {
        assert.ok(out.next_step.includes(basename(p.b)), `names b's folder: ${out.next_step}`);
        assert.ok(!out.next_step.includes(p.b) && !out.next_step.includes(tmpdir()), "never a full path");
      }
      for (const k of ["status", "score", "findings", "fixes"]) assert.equal(out[k], undefined, k);
    }
    assert.equal(fixCalls(s).length, 0, "no fix body went out");
    for (const c of s.calls) assert.notEqual(c.body.fact_document?.environment?.value, "development", "no body carries development for b");
  } finally { await s.close(); }
});

test("CL3 r2 (C1446 med 1): without include_other_roots, b is not sent and a's fix goes out alone; both development: two fixes", async () => {
  const p = twoProjects();
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    p.mark(configDir, "production", p.b, "phisc_b");
    const one = await runCheck({ goal: "fix" }, { roots: [p.a, p.b] });
    assert.equal(one.error, undefined, JSON.stringify(one));
    assert.equal(fixCalls(s).length, 1, "only a's document went out");
    p.mark(configDir, "development", p.b, "phisc_b");
    const both = await runCheck({ goal: "fix", include_other_roots: true }, { roots: [p.a, p.b] });
    assert.equal(both.error, undefined, JSON.stringify(both));
    assert.equal(fixCalls(s).length, 3, "a's and b's documents went out");
    for (const c of fixCalls(s)) assert.deepEqual(c.body.fact_document.environment, { value: "development", source: "setup" });
  } finally { await s.close(); }
});

test("CL3 r2 (C1446 med 1): a nested repository with no entry of its own reads unknown: a fix with include_other_roots is refused", async () => {
  const p = twoProjects();
  mkdirSync(join(p.a, "inner", ".git", "objects"), { recursive: true });
  writeFileSync(join(p.a, "inner", ".git", "HEAD"), "ref: refs/heads/main\n");
  writeFileSync(join(p.a, "inner", "x.ts"), "export const x = 1;\n");
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    const out = await runCheck({ goal: "fix", include_other_roots: true }, { roots: [p.a] });
    assert.equal(out.error, "fix_not_development", JSON.stringify(out));
    assert.ok(out.next_step.includes("marked unknown") && out.next_step.includes("inner"), out.next_step);
    assert.equal(fixCalls(s).length, 0);
  } finally { await s.close(); }
});

/* T29-P3-C1446 low 1: the rewrite of a refused fix reuses the kept build, but reads the mark again (it collects
 * nothing), so a mark changed to production since is refused. */
test("CL3 r2 (C1446 low 1): the rewrite of a fix refused for its finding_ids reads the mark again", async () => {
  const p = twoProjects();
  for (const change of [false, true]) {
    const { s, runCheck, builds, configDir } = await setup(p.env);
    try {
      p.mark(configDir, "development", p.a, "phisc_a");
      const bad = await runCheck({ goal: "fix", finding_ids: ["authz-every-handler@src/missing.ts:3"] }, { roots: [p.a] });
      assert.equal(bad.error, "finding_ids_refused", JSON.stringify(bad));
      if (change) p.mark(configDir, "production", p.a, "phisc_a");
      const out = await runCheck({ goal: "fix", finding_ids: ["authz-every-handler@src/db.ts:1"] }, { roots: [p.a] });
      assert.equal(builds.length, 1, "the rewrite reused the kept build");
      if (change) {
        assert.equal(out.error, "fix_not_development", JSON.stringify(out));
        assert.ok(out.next_step.includes("marked production"));
        assert.equal(fixCalls(s).length, 0, "nothing sent");
      } else {
        assert.equal(out.error, undefined, JSON.stringify(out));
        assert.equal(fixCalls(s).length, 1);
      }
    } finally { await s.close(); }
  }
});
