/* T29 CL3 (T29-P1-C848; owner 12-11, T29-P1-C640 "Fixes only on local development databases"; kept by C668): the rule
 * is a check, not only a sentence. check_schema goal fix is refused on this computer, before anything is collected or
 * sent, whenever the project's environment mark (CL2: environment.json, keyed per entry and project) is not
 * development. The refusal is an error that names the mark: never a silent skip, never a pass, nothing charged. A
 * get_result read of a fix session and a verify are not fixes and still go out (verify sends its proofs unread). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, TOOL_ERRORS } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { environmentFor as realEnvironmentFor, markKey, serviceFingerprint, writeEnvironment } from "../lib/inspector/environment.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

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

async function setup(environmentFor) {
  const configDir = join(temp("cl3-cfg-"), "custosa");
  const s = await stub((call) => ({ status: 200, json: { ...EVALUATE_OK, goal: call.body.goal } }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  const builds = [];
  const runCheck = makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, environmentFor,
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
  const { s, runCheck, configDir } = await setup(env);
  try {
    const fp = serviceFingerprint({ env: {}, home, service: "phisc_a" });
    writeEnvironment("development", { configDir, key: markKey(fp, a) });
    writeEnvironment("production", { configDir, key: markKey(fp, b), said: "this is production" });
    const ok = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [a] });
    assert.equal(ok.error, undefined, JSON.stringify(ok));
    assert.equal(s.calls.filter((c) => c.body.goal === "fix" && !c.body.select).length, 1, "A's fix went out");
    const n = s.calls.length;
    const refused = await runCheck({ goal: "fix", session, finding_ids: ids }, { roots: [b] });
    assert.equal(refused.error, "fix_not_development");
    assert.ok(refused.next_step.includes("marked production"));
    assert.equal(s.calls.length, n, "B's fix sent nothing");
  } finally { await s.close(); }
});

test("CL3: reads of a fix session (get_result) and verify are not fixes: they go out on any mark", async () => {
  const { s, runCheck } = await setup(marked("production"));
  try {
    const read = await runCheck({ goal: "fix", session, select: { list: "fixes.own" } }, { roots: [repo()] });
    assert.notEqual(read.error, "fix_not_development");
    assert.deepEqual(s.calls.at(-1).body, { goal: "fix", session, select: { list: "fixes.own" } });
    const verify = await runCheck({ goal: "verify", session }, { roots: [repo()] });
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
