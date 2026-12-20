/* T29 CL15 (T29-P1-C957; tracker CL15, from CL3 r2, T29-P2-C1267): with several roots (include_other_roots), each
 * root's fact document carries its own entry's environment mark, read for that root, never the first root's. A root
 * with no entry of its own reads unknown. The first root keeps its own mark as before. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { readFileSync } from "node:fs";
import { rulesFromDoc } from "../lib/screen.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { environmentFor as realEnvironmentFor, markKey, serviceFingerprint, writeEnvironment } from "../lib/inspector/environment.mjs";
import { buildFactDocuments } from "../lib/inspector/factdoc.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
function repo() {
  const root = temp("cl15-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
function projects() {
  const home = temp("cl15-home-");
  writeFileSync(join(home, ".pg_service.conf"), "[phisc_a]\nhost=localhost\nport=54322\ndbname=postgres\nuser=phisc_ro\n"
    + "[phisc_b]\nhost=localhost\nport=54323\ndbname=postgres\nuser=phisc_ro\n", { mode: 0o600 });
  const a = repo(), b = repo(), c = repo(); // c names no entry
  for (const [r, svc] of [[a, "phisc_a"], [b, "phisc_b"]]) {
    mkdirSync(join(r, ".custosa"));
    writeFileSync(join(r, ".custosa/config.json"), `{"pg_service": "${svc}"}\n`);
  }
  const mark = (configDir, value, r, svc) => writeEnvironment(value, { configDir,
    key: markKey(serviceFingerprint({ env: {}, home, service: svc }), r), said: value === "development" ? null : `this is ${value}` });
  return { a, b, c, mark, env: (o) => realEnvironmentFor({ ...o, env: {}, home }) };
}
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/screen-parity.a042bef7.json", import.meta.url), "utf8"));
async function setup(environmentFor, extra = {}) {
  const configDir = join(temp("cl15-cfg-"), "custosa");
  const s = await stub((call) => ({ status: 200, json: { ...EVALUATE_OK, goal: call.body.goal } }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  let builds = 0;
  // the tests send EVALUATE_OK.session by name mid-session: the root takes it as its own (T29 CL8, knownSessions)
  const runCheck = makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false, buildOptions: quiet, environmentFor, ...extra,
    build: async (roots, opts) => { builds++; return buildFactDocuments(roots, opts); },
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  return { s, runCheck, configDir, builds: () => builds };
}
const sentMarks = (s) => s.calls.filter((c) => c.body.goal === "check" && c.body.fact_document)
  .map((c) => c.body.fact_document.environment.value);
const dev = { value: "development", source: "setup" }, prod = { value: "production", source: "setup" };

test("CL15: roots [a development, b production], check with include_other_roots: a's document says development, b's says production", async () => {
  const p = projects();
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    p.mark(configDir, "production", p.b, "phisc_b");
    const out = await runCheck({ goal: "check", include_other_roots: true }, { roots: [p.a, p.b] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.deepEqual(sentMarks(s), ["development", "production"]);
  } finally { await s.close(); }
});

test("CL15: the other order, [b production, a development]: each root still carries its own mark", async () => {
  const p = projects();
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    p.mark(configDir, "production", p.b, "phisc_b");
    const out = await runCheck({ goal: "check", include_other_roots: true }, { roots: [p.b, p.a] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.deepEqual(sentMarks(s), ["production", "development"]);
  } finally { await s.close(); }
});

test("CL15: a root that names no entry reads unknown, beside a first root marked development", async () => {
  const p = projects();
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    const out = await runCheck({ goal: "check", include_other_roots: true }, { roots: [p.a, p.c] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.deepEqual(sentMarks(s), ["development", "unknown"]);
  } finally { await s.close(); }
});

test("CL15: a nested repository with no entry of its own reads unknown, not its parent's development", async () => {
  const p = projects();
  mkdirSync(join(p.a, "inner", ".git", "objects"), { recursive: true });
  writeFileSync(join(p.a, "inner", ".git", "HEAD"), "ref: refs/heads/main\n");
  writeFileSync(join(p.a, "inner", "x.ts"), "export const x = 1;\n");
  const { s, runCheck, configDir } = await setup(p.env);
  try {
    p.mark(configDir, "development", p.a, "phisc_a");
    const out = await runCheck({ goal: "check", include_other_roots: true }, { roots: [p.a] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.deepEqual(sentMarks(s), ["development", "unknown"]);
  } finally { await s.close(); }
});

test("CL15: buildFactDocuments with environmentOf gives each built root the mark it returns for that root", async () => {
  const p = projects();
  const marks = new Map([[p.a, dev], [p.b, prod]]);
  const seen = [];
  const built = await buildFactDocuments([p.a, p.b], { ...quiet, configDir: join(temp("cl15-cfg-"), "custosa"),
    environmentOf: (abs, primary) => { seen.push([abs, primary]); return marks.get(abs); } });
  const docs = built.documents.filter((d) => !d.skipped);
  assert.deepEqual(docs.map((d) => d.document.environment), [dev, prod]);
  assert.deepEqual(seen, [[p.a, true], [p.b, false]]);
});

test("CL15: an explicit environment option still goes to every root (tests and callers that pass one)", async () => {
  const p = projects();
  const built = await buildFactDocuments([p.a, p.b], { ...quiet, configDir: join(temp("cl15-cfg-"), "custosa"), environment: prod });
  assert.deepEqual(built.documents.filter((d) => !d.skipped).map((d) => d.document.environment), [prod, prod]);
});

/* A kept build (the rewrite of a refused note) is reused only while every other root's document still carries the
 * mark read for it now; a changed mark on b builds again. */
test("CL15: the rewrite of a refused note rebuilds when another root's mark changed, and reuses the build when none did", async () => {
  const verdict = (note) => ({ practice_id: "authz-every-handler", state: "fail", reason_code: "control_missing", note });
  for (const change of [false, true]) {
    const p = projects();
    const { s, runCheck, configDir, builds } = await setup(p.env, { noteRules: rulesFromDoc(FIXTURE.doc, FIXTURE.sets), learningFor: () => true });
    try {
      p.mark(configDir, "development", p.a, "phisc_a");
      p.mark(configDir, "production", p.b, "phisc_b");
      const base = { goal: "check", session: EVALUATE_OK.session, include_other_roots: true };
      const bad = await runCheck({ ...base, verdicts: [verdict("The notes for Jane Smith are logged.")] }, { roots: [p.a, p.b] });
      assert.equal(bad.error, "note_refused", JSON.stringify(bad));
      assert.equal(s.calls.length, 0);
      if (change) p.mark(configDir, "staging", p.b, "phisc_b");
      const out = await runCheck({ ...base, verdicts: [verdict("The insert has no owner check.")] }, { roots: [p.a, p.b] });
      assert.equal(out.error, undefined, JSON.stringify(out));
      assert.equal(builds(), change ? 2 : 1, change ? "built again" : "the kept build was reused");
      assert.deepEqual(sentMarks(s), ["development", change ? "staging" : "production"]);
    } finally { await s.close(); }
  }
});
