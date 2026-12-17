/* T29 CL2: one database entry per project. Before this, every project read the one global `phisc` entry and one global
 * environment mark, so app A's catalog, RLS and fix proofs could be judged against app B's code with no error, and a
 * production mark made for one app was sent for another. Now each project names its entry (.custosa/config.json
 * {"pg_service": ...} or CUSTOSA_PG_SERVICE), an unbound project reads no entry at all, the environment mark is kept
 * per entry and project, and setup binds the project it runs in. Claude Code's entry stays at user scope, started as the
 * installed custosa command (T29 CL10): with one entry per project named by the project itself, a user-scope server
 * reads the entry of whichever project it runs in.
 *
 * Temp folders, temp service files and stubbed commands only: nothing connects to a real database (an entry points
 * at 127.0.0.1 port 1, where nothing listens). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildFactDocuments, buildLocalDocuments, QUERY_IDS } from "../lib/inspector/factdoc.mjs";
import { shippedQuerySql } from "../lib/inspector/catalogfacts.mjs";
import { environmentFor } from "../lib/inspector/environment.mjs";
import { main as setupMain } from "../lib/setup.mjs";
import { runDoctor } from "../lib/doctor.mjs";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { NAME, VERSION } from "../lib/clients.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const NOWHERE = (db) => `host=127.0.0.1\nport=1\ndbname=${db}\nuser=phisc_ro\npassword=x\n`;
const ENTRIES = `[phisc]\n${NOWHERE("global")}\n[phisc_a]\n${NOWHERE("app_a")}\n[phisc_b]\n${NOWHERE("app_b")}`;

/* a git project folder, bound to `service` through .custosa/config.json when given */
function project(name, service, files = {}) {
  const root = join(temp(`cl2-${name}-`), name);
  mkdirSync(join(root, ".git"), { recursive: true });
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/a.ts"), "export const a = 1;\n");
  if (service !== undefined) {
    mkdirSync(join(root, ".custosa"), { recursive: true });
    writeFileSync(join(root, ".custosa/config.json"), typeof service === "string" ? JSON.stringify({ pg_service: service }) : JSON.stringify(service));
  }
  for (const [f, text] of Object.entries(files)) writeFileSync(join(root, f), text);
  return root;
}

/* ---------- the catalog: read from the project's own entry, never the global one ---------- */

const QUERIES = QUERY_IDS.map((query_id) => ({ query_id, sql: shippedQuerySql(query_id) })).filter((q) => typeof q.sql === "string");
/* service null: no service file at all. envName: the entry named by CUSTOSA_PG_SERVICE. local: the no-network
   documents (custosa inspect --document, NO_NETWORK) instead of the online ones. */
async function catalogOf(root, service, whole = false, { envName = null, local = false } = {}) {
  const saved = { file: process.env.PGSERVICEFILE, name: process.env.CUSTOSA_PG_SERVICE, pass: process.env.PGPASSFILE };
  const dir = temp("cl2-svc-");
  process.env.PGSERVICEFILE = join(dir, "pg_service.conf");
  process.env.PGPASSFILE = join(dir, "none.pgpass");
  if (service !== null) writeFileSync(process.env.PGSERVICEFILE, service);
  if (envName) process.env.CUSTOSA_PG_SERVICE = envName; else delete process.env.CUSTOSA_PG_SERVICE;
  try {
    const options = { configDir: join(temp("cl2-cfg-"), "custosa"), ruleset: { id: "2026-10-20.0123abcd", rules: [], queries: QUERIES } };
    const out = local ? await buildLocalDocuments([root], options) : await buildFactDocuments([root], { ...options,
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }), includeOther: 0 });
    const doc = out.documents[0].document;
    return whole ? doc : doc.collection.find((c) => c.collector === "catalog");
  } finally {
    for (const [k, v] of [["PGSERVICEFILE", saved.file], ["CUSTOSA_PG_SERVICE", saved.name], ["PGPASSFILE", saved.pass]]) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
}

test("CL2: a project that names no entry never reads the global [phisc] entry", async () => {
  const c = await catalogOf(project("unbound"), ENTRIES);
  // the document's collection reason for "no database entry" (catalogfacts.catalogReason: service_missing)
  assert.deepEqual({ status: c.status, reason: c.reason }, { status: "not_run", reason: "not_configured" },
    "an unbound project must not connect to another project's database");
});

test("CL2: a bound project reads its own entry, even when no [phisc] entry exists", async () => {
  const c = await catalogOf(project("bound", "phisc_a"), `[phisc_a]\n${NOWHERE("app_a")}`);
  assert.equal(c.status, "failed", "it tried the [phisc_a] entry (nothing listens there)");
  assert.notEqual(c.reason, "not_configured");
});

/* T29-P1-C917 item 5 (tracker CN11, P5 C73 medium 14): a project that names an entry the service file doesn't have
   (P5's rig pointed the inspector at the wrong service file) is a read failure, said as such. It was taken for "no
   entry at all", so the repo's migrations were replayed and the collection said migrations_not_applied. */
test("CN11: a named entry missing from the service file fails the catalog as not found, never a migration replay", async () => {
  const root = project("cn11", "phisc_a");
  mkdirSync(join(root, "supabase/migrations"), { recursive: true });
  writeFileSync(join(root, "supabase/migrations/1_a.sql"), "alter table nope add x int;\n");
  const doc = await catalogOf(root, `[phisc_b]\n${NOWHERE("app_b")}`, true);
  const c = doc.collection.find((e) => e.collector === "catalog");
  assert.deepEqual({ status: c.status, reason: c.reason }, { status: "failed", reason: "not_configured" });
  assert.equal("source" in doc.catalog, false, "no replay stands in for the named entry");
  assert.equal("replay" in doc.catalog, false);
  assert.ok(doc.catalog.queries.every((q) => q.status === "not_run" && q.rows.length === 0));
});

/* T29-P2-C1334 med 2: setup writes .custosa/config.json before the person makes the entry, so a set-up project with
   no entry yet (and every teammate who clones it) still gets the migration replay, as before CN11. The missing entry is
   named (failed, not_configured) only when the replay did not stand in: no migrations, a migration that didn't apply,
   or no usable Postgres. Online and local (no network) documents read the same project the same way. */
const CLEAN = "create table public.notes (id int primary key, body text);\nalter table public.notes enable row level security;\n";
function cn11Project(name, { bind = true, migration = null } = {}) {
  const root = project(name, bind ? "phisc_a" : undefined);
  if (migration !== null) {
    mkdirSync(join(root, "supabase/migrations"), { recursive: true });
    writeFileSync(join(root, "supabase/migrations/1_a.sql"), migration);
  }
  return root;
}
const NAMED_MISSING = [
  ["bound by file, entry missing", { bind: true }, `[phisc_b]\n${NOWHERE("app_b")}`, {}],
  ["bound by file, no service file", { bind: true }, null, {}],
  ["bound by CUSTOSA_PG_SERVICE, entry missing", { bind: false }, `[phisc_b]\n${NOWHERE("app_b")}`, { envName: "phisc_a" }],
];

test("CN11 r2 (C1334 med 2): a named entry that is missing still gets a clean migration replay, online and local", async () => {
  for (const local of [false, true]) {
    for (const [label, shape, service, opts] of NAMED_MISSING) {
      const doc = await catalogOf(cn11Project("cn11r", { ...shape, migration: CLEAN }), service, true, { ...opts, local });
      const c = doc.collection.find((e) => e.collector === "catalog");
      const where = `${local ? "local" : "online"}, ${label}`;
      assert.ok(["ok", "empty"].includes(c.status), `${where}: ${JSON.stringify(c)}`);
      assert.equal(doc.catalog.source, "migrations", where);
      assert.equal(doc.catalog.replay?.outcome, "applied", where);
      assert.ok(doc.catalog.queries.some((q) => q.status === "ok"), `${where}: no query was read from the replay`);
    }
  }
});

test("CN11 r2 (C1334 med 2): a named entry that is missing, with no replay standing in, fails as not found, online and local", async () => {
  for (const local of [false, true]) {
    for (const [label, shape, service, opts] of NAMED_MISSING) {
      for (const [what, migration] of [["no migrations", null], ["a migration that fails", "alter table nope add x int;\n"]]) {
        const doc = await catalogOf(cn11Project("cn11f", { ...shape, migration }), service, true, { ...opts, local });
        const c = doc.collection.find((e) => e.collector === "catalog");
        const where = `${local ? "local" : "online"}, ${label}, ${what}`;
        assert.deepEqual({ status: c.status, reason: c.reason }, { status: "failed", reason: "not_configured" }, where);
        assert.equal("source" in doc.catalog, false, where);
        assert.equal("replay" in doc.catalog, false, where);
        assert.ok(doc.catalog.queries.every((q) => q.status === "not_run" && q.rows.length === 0), where);
      }
    }
  }
});

test("CN11 r2 (C1334 med 2): an unbound project reads as before, online and local: replayed when it has migrations, else no entry", async () => {
  for (const local of [false, true]) {
    const where = local ? "local" : "online";
    const none = (await catalogOf(cn11Project("cn11u", { bind: false }), ENTRIES, true, { local })).collection.find((e) => e.collector === "catalog");
    assert.deepEqual({ status: none.status, reason: none.reason }, { status: "not_run", reason: "not_configured" }, where);
    const clean = await catalogOf(cn11Project("cn11u", { bind: false, migration: CLEAN }), ENTRIES, true, { local });
    assert.equal(clean.catalog.replay?.outcome, "applied", where);
    const bad = await catalogOf(cn11Project("cn11u", { bind: false, migration: "alter table nope add x int;\n" }), ENTRIES, true, { local });
    assert.equal(bad.catalog.replay?.outcome, "not_applied", `${where}: an unbound project's failed replay still says so`);
  }
});

test("CL2: a binding that can't be used is never read as 'no entry'", async () => {
  for (const bad of [{ pg_service: "phisc_a", extra: 1 }, { pg_service: "x]y" }, ["phisc_a"]]) {
    const c = await catalogOf(project("badbinding", bad), ENTRIES);
    // a broken entry's reason in the document (catalogfacts.catalogReason: service_invalid), as for a broken service file
    assert.deepEqual({ status: c.status, reason: c.reason }, { status: "failed", reason: "internal_error" }, JSON.stringify(bad));
  }
});

/* ---------- the environment mark: per entry and project ---------- */

/* The custosa command is on the PATH at this version (T29 CL10: setup changes nothing without it); its version check
   is not recorded in calls. */
function terminal({ cwd, home, picks = [], typed = [], bins = [], env = {} }) {
  const lines = [], calls = [];
  const ctx = {
    home, cwd, platform: "darwin", env, self: ["custosa"], interactive: true, dryRun: false, now: new Date("2026-12-12T12:00:00Z"),
    style: { bold: (t) => t, dim: (t) => t, green: (t) => t, red: (t) => t, yellow: (t) => t },
    which: (c) => (bins.includes(c) || c === "custosa" ? `/usr/local/bin/${c}` : null),
    run(cmd, args) {
      const line = [cmd, ...args].join(" ");
      if (line === "custosa --version") return { status: 0, stdout: `${VERSION}\n` };
      calls.push(line);
      return { status: line.startsWith("claude mcp get") ? 1 : 0, stdout: "" };
    },
    out: (l = "") => lines.push(l),
    ask: async () => true,
    input: async () => (typed.length ? typed.shift() : ""),
    choose: async (q, choices, fallback) => (picks.length ? picks.shift() : fallback),
  };
  return { ctx, calls, output: () => lines.join("\n") };
}

test("CL2: a mark made in one project is never sent for another project's database", async () => {
  const home = temp("cl2-home-");
  writeFileSync(join(home, ".pg_service.conf"), ENTRIES);
  const a = project("app-a", "phisc_a"), b = project("app-b", "phisc_b"), c = project("app-c");
  const configDir = join(home, ".config", "custosa");
  await setupMain("setup", {}, terminal({ cwd: a, home, picks: ["development"] }).ctx);
  await setupMain("setup", {}, terminal({ cwd: b, home, picks: ["production"], typed: ["production"] }).ctx);
  const envOf = (root) => environmentFor({ configDir, env: {}, home, root }).environment;
  assert.deepEqual(envOf(a), { value: "development", source: "setup" }, "A keeps its own mark after B is marked");
  assert.deepEqual(envOf(b), { value: "production", source: "setup" });
  assert.deepEqual(envOf(c), { value: "unknown", source: "setup" }, "a project with no entry has no environment");
});

test("CL2: fix proofs run on the project's own entry", async () => {
  const home = temp("cl2-home-");
  writeFileSync(join(home, ".pg_service.conf"), ENTRIES);
  const a = project("proofs-a", "phisc_a");
  const configDir = join(home, ".config", "custosa");
  await setupMain("setup", {}, terminal({ cwd: a, home, picks: ["development"] }).ctx);
  const sql = "SET search_path = pg_catalog, pg_temp;\nSELECT 1;\nRESET search_path;";
  const s = await stub((call) => {
    if (call.body.select) {
      return { status: 200, json: { goal: call.body.goal, session: call.body.session, select: call.body.select, part: "proof", matched: 1,
        results: [{ finding: "rls-off@public.p", practice_id: "rls-off", object: "public.p", state: "fail", severity: "high",
          proof: { test_sql: sql, proof_id: "0123456789abcdef" } }], is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } };
    }
    // a fix line carries cut, empty when the fix is whole (the response schema since T29 H15)
    const fixes = call.body.goal === "fix" ? [{ finding: "rls-off@public.p", practice_id: "rls-off", object: "public.p", kind: "migration", cut: [] }] : [];
    return { status: 200, json: { ...EVALUATE_OK, index: { result_counts: { by_state: { pass: 0, fail: 1, not_applicable: 0, needs_review: 0, unknown: 0, error: 0 },
      by_severity: {}, by_state_and_severity: [] }, practices: [], questions: [], concerns: [], fixes, lists: [] } } };
  });
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  const ran = [];
  const runCheck = makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false,
    buildOptions: { ruleset: { id: "2026-10-20.0123abcd", rules: [], queries: [] },
      collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) },
    environmentFor: (o) => environmentFor({ ...o, env: {}, home }),
    runProofs: async (proofs, opts) => { ran.push(opts); return proofs.map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, result: "pass" })); },
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    await runCheck({ goal: "fix", session: EVALUATE_OK.session, finding_ids: ["rls-off@public.p"] }, { roots: [a] });
    await runCheck({ goal: "verify", session: EVALUATE_OK.session }, { roots: [a] });
    assert.equal(ran.length, 1, "the proofs ran: A is marked development");
    assert.equal(ran[0].service, "phisc_a", "on A's own entry, not the global one");
  } finally { await s.close(); }
});

/* ---------- setup: one user-scope entry (CL10), and the project bound where it runs ---------- */

test("CL2: setup adds Claude Code once at user scope, as the installed command, never local or project scope", async () => {
  const home = temp("cl2-home-");
  const a = project("scope-a", "phisc_a");
  const t = terminal({ cwd: a, home, bins: ["claude"] });
  t.ctx.interactive = false;
  assert.equal(await setupMain("setup", { yes: true }, t.ctx), 0);
  assert.deepEqual(t.calls.filter((c) => c.startsWith("claude mcp add")), [`claude mcp add --scope user ${NAME} -- custosa inspect --stdio`], t.calls.join("\n"));
  assert.ok(!t.calls.some((c) => /--scope\s+(local|project)\b/.test(c)), t.calls.join("\n"));
  assert.ok(!t.calls.some((c) => c.includes("npx")), t.calls.join("\n"));
  assert.equal(existsSync(join(a, ".mcp.json")), false, "setup wrote the repository's shared .mcp.json");
});

test("CL2: setup binds the project it runs in to its own entry name", async () => {
  const home = temp("cl2-home-");
  const a = project("My App");
  const t = terminal({ cwd: a, home });
  t.ctx.interactive = false;
  assert.equal(await setupMain("setup", { yes: true }, t.ctx), 0);
  assert.deepEqual(JSON.parse(readFileSync(join(a, ".custosa/config.json"), "utf8")), { pg_service: "phisc_my_app" });
  assert.match(t.output(), /\[phisc_my_app\]/, "the connection entry it prints carries the project's own name");
  assert.doesNotMatch(t.output(), /^\s*\[phisc\]$/m);
});

test("CL2: the write test it prints runs on the project's own entry, not the global [phisc]", async () => {
  const home = temp("cl2-home-");
  const a = project("My App.v2");
  const t = terminal({ cwd: a, home });
  t.ctx.interactive = false;
  assert.equal(await setupMain("setup", { yes: true }, t.ctx), 0);
  assert.match(t.output(), /psql -v ON_ERROR_STOP=1 "service=phisc_my_app_v2" -c "BEGIN; CREATE TABLE public\.phisc_write_probe/);
  assert.doesNotMatch(t.output(), /service=phisc"/, "no printed psql command names the global entry");
});

test("CL2: setup without a project folder binds nothing and marks nothing", async () => {
  const home = temp("cl2-home-");
  writeFileSync(join(home, ".pg_service.conf"), ENTRIES);
  const t = terminal({ cwd: undefined, home, picks: ["production"], typed: ["production"] });
  assert.equal(await setupMain("setup", {}, t.ctx), 0);
  assert.match(t.output(), /Database entry  Run setup in your project's folder/);
  assert.match(t.output(), /Environment  Not marked: this project names no database entry/);
  assert.equal(existsSync(join(home, ".config", "custosa", "environment.json")), false);
  // the home folder itself is never a project, even with a .git in it (a dotfiles repository)
  mkdirSync(join(home, ".git"));
  const inHome = terminal({ cwd: home, home });
  inHome.ctx.interactive = false;
  assert.equal(await setupMain("setup", { yes: true }, inHome.ctx), 0);
  assert.equal(existsSync(join(home, ".custosa")), false);
});

test("CL2: setup never writes over a project's own config file, and a dry run writes nothing", async () => {
  const home = temp("cl2-home-");
  const a = project("dry-app");
  const dry = terminal({ cwd: a, home });
  assert.equal(await setupMain("setup", {}, { ...dry.ctx, dryRun: true }), 0);
  assert.equal(existsSync(join(a, ".custosa")), false);
  assert.match(dry.output(), /This project would read the \[phisc_dry_app\] entry/);
  const b = project("kept-app", { pg_service: "x", other: 1 });
  const t = terminal({ cwd: b, home });
  t.ctx.interactive = false;
  await setupMain("setup", { yes: true }, t.ctx);
  assert.equal(readFileSync(join(b, ".custosa/config.json"), "utf8"), JSON.stringify({ pg_service: "x", other: 1 }));
  assert.match(t.output(), /must be exactly \{"pg_service": "<entry name>"\}/);
});

/* ---------- the binding itself ---------- */

test("CL2: bindingFor reads the project file or CUSTOSA_PG_SERVICE, and refuses what it can't use", async () => {
  const { bindingFor, projectServiceName } = await import("../lib/inspector/binding.mjs");
  const { symlinkSync } = await import("node:fs");
  const a = project("bind-a", "phisc_a");
  const none = project("bind-none");
  assert.deepEqual(bindingFor(a, { env: {} }), { service: "phisc_a", from: "project" });
  assert.deepEqual(bindingFor(none, { env: {} }), { missing: true });
  assert.deepEqual(bindingFor(null, { env: {} }), { missing: true });
  assert.deepEqual(bindingFor(none, { env: { CUSTOSA_PG_SERVICE: "phisc_x" } }), { service: "phisc_x", from: "env" });
  assert.deepEqual(bindingFor(none, { env: { CUSTOSA_PG_SERVICE: "" } }), { missing: true }, "empty counts as not set");
  assert.deepEqual(bindingFor(a, { env: { CUSTOSA_PG_SERVICE: "phisc_a" } }), { service: "phisc_a", from: "env" });
  assert.match(bindingFor(a, { env: { CUSTOSA_PG_SERVICE: "phisc_b" } }).problem, /names \[phisc_b\] but .* names \[phisc_a\]/, "two names: refused, never one picked");
  assert.match(bindingFor(none, { env: { CUSTOSA_PG_SERVICE: "a]b" } }).problem, /isn't a service name/);
  for (const bad of ["not json", JSON.stringify({ pg_service: 5 }), JSON.stringify({ pg_service: "" }), JSON.stringify({}), JSON.stringify(null), "x".repeat(5000)]) {
    const r = project("bind-bad");
    mkdirSync(join(r, ".custosa"), { recursive: true });
    writeFileSync(join(r, ".custosa/config.json"), bad);
    assert.ok(bindingFor(r, { env: {} }).problem, bad.slice(0, 30));
  }
  const linked = project("bind-link");
  mkdirSync(join(linked, ".custosa"));
  symlinkSync(join(a, ".custosa/config.json"), join(linked, ".custosa/config.json"));
  assert.match(bindingFor(linked, { env: {} }).problem, /symbolic link/);
  assert.equal(projectServiceName("/x/My App"), "phisc_my_app");
  assert.equal(projectServiceName("/x/---"), "phisc_app");
  assert.match(projectServiceName(`/x/${"a".repeat(80)}`), /^phisc_a{40}$/);
});

test("CL2: an unbound project with a service file gets a local note saying it reads no entry", () => {
  const home = temp("cl2-home-");
  writeFileSync(join(home, ".pg_service.conf"), ENTRIES);
  const r = environmentFor({ configDir: join(home, "cfg"), env: {}, home, root: project("note") });
  assert.deepEqual(r.environment, { value: "unknown", source: "setup" });
  assert.equal(r.service, null);
  assert.match(r.note, /This project names no database entry \(\.custosa\/config\.json/);
});

/* ---------- doctor: the project's entry ---------- */

test("CL2: doctor checks the project's own entry", async () => {
  const home = temp("cl2-home-");
  writeFileSync(join(home, ".pg_service.conf"), `[phisc_a]\n${NOWHERE("app_a")}`);
  const a = project("doctor-a", "phisc_a");
  const lines = [];
  await runDoctor({ env: { CUSTOSA_CONFIG_DIR: join(home, ".config", "custosa"), CUSTOSA_EVALUATOR_URL: "http://127.0.0.1:9",
    PGSERVICEFILE: join(home, ".pg_service.conf"), CUSTOSA_PROJECT_ROOT: a, npm_config_cache: join(home, ".npm") },
  home, out: (l) => lines.push(l), offline: true, which: () => null, run: () => ({ status: 1, stdout: "" }),
  preflight: async () => ({ status: "unreachable", reason: "test" }) });
  assert.ok(lines.some((l) => /^PASS  \[phisc_a\] entry: phisc_ro@127\.0\.0\.1:1\/app_a/.test(l)), lines.join("\n"));
});
