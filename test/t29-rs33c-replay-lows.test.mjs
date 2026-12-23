// T29 RS33c: the migration replay's remaining lows.
//   - T29-P3-C1467 low 1: a memory or clock cut while the worker reads the files names the file it was reading, not
//     file 0. The worker says {type: "reading", at} before each file's prep.
//   - T29-P1-C1447 low 3: when the worker never read every file (a setup failure, a read failure, an early limit),
//     conditional_ddl is unknown, never false: the fact then reads true, as the parent's own read did before RS33.
//   - T29-P3-C1447 low 1: the disk cap counts every file in the engine's memory file system, not only the data folder,
//     so a superuser COPY ... TO '/tmp/x' can't write past it.
// Each replay test has its own migration text: replayCatalog caches by it, and a cached result starts no worker.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findMigrationSet, prepareSet, replayCatalog } from "../lib/inspector/replay.mjs";
import { replayFact } from "../lib/inspector/factdoc.mjs";

const QUERIES = [{ query_id: "rls_status", sql: "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 1" }];
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");
const DO_BLOCK = "DO $$ BEGIN EXECUTE 'CREATE TABLE rs33c_do (id int)'; END $$;\n";

function repo(files) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs33c-")));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}
const notRun = (r) => r.queries.every((q) => q.status === "not_run" && q.rows.length === 0);

test("C1467 low 1: a cut while the worker reads a huge second file names that file, not file 0", { timeout: 180_000 }, async () => {
  const root = repo({ "migrations/0001_a.sql": "-- rs33c read cut\n" + DO_BLOCK,
    "migrations/0002_b.sql": "-- rs33c read cut big\n",
    "migrations/0003_c.sql": "CREATE TABLE rs33c_read_c (id int);\n" });
  try {
    truncateSync(join(root, "migrations/0002_b.sql"), 500 * 1024 ** 2); // 500 MB, sparse
    const r = await replayCatalog(root, QUERIES, { timeMs: 20_000 });
    assert.equal(r.status, "failed", `${r.status} ${r.reason}`);
    assert.ok(["timeout", "memory_limit"].includes(r.reason), r.reason);
    assert.equal(r.replay.applied, 0);
    assert.equal(r.replay.failed_file, "migrations/0002_b.sql");
    assert.ok(notRun(r), "no query ran on a replay cut short");
    // C1447 low 3: the worker never read every file, so conditional_ddl is not false; file 0 holds a DO block
    assert.notEqual(r.replay.conditional_ddl, false);
    const fact = replayFact(r, KEY);
    assert.equal(fact.outcome, "not_applied");
    assert.equal(fact.conditional_ddl, true);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("C1467 low 1: prepareSet says which file it is about to read, before each file's prep", () => {
  const root = repo({ "migrations/0001_a.sql": "CREATE TABLE rs33c_prep_a (id int);\n",
    "migrations/0002_b.sql": "CREATE TABLE rs33c_prep_b (id int);\n" });
  try {
    const set = findMigrationSet(root, { read: false });
    const seen = [];
    const p = prepareSet({ kind: set.kind, hold: false, files: set.files }, undefined, (at) => seen.push(at));
    assert.deepEqual(seen, [0, 1]);
    assert.equal(p.files.length, 2);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("C1447 low 3: a set whose engine never starts reads conditional_ddl unknown, never false", { timeout: 120_000 }, async () => {
  const root = repo({ "migrations/0001_a.sql": "-- rs33c setup fail\n" + DO_BLOCK });
  try {
    const r = await replayCatalog(root, QUERIES, { timeMs: 60_000, engineModules: ["rs33c_no_such_module"] });
    assert.equal(r.status, "not_run");
    assert.equal(r.reason, "postgres_unusable");
    assert.notEqual(r.replay.conditional_ddl, false);
    assert.equal(replayFact(r, KEY).conditional_ddl, true);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("C1447 low 1: a superuser COPY to /tmp counts against the disk cap: failed disk_limit, never ok", { timeout: 180_000 }, async () => {
  // The session authorization is built at run time, so namesSessionAuth can't see it (a named limit); the cap must.
  const root = repo({ "migrations/0001_m.sql": [
    "SELECT set_config('session_' || 'authorization', 'postgres', false);",
    "COPY (SELECT repeat('x', 1000) FROM generate_series(1, 120000)) TO '/tmp/rs33c_x';",
    "SELECT set_config('session_' || 'authorization', 'custosa_migrator', false);", ""].join("\n") });
  try {
    const r = await replayCatalog(root, QUERIES, { timeMs: 150_000, diskMb: 64 });
    assert.equal(r.status, "failed", `${r.status} ${r.reason}`);
    assert.equal(r.reason, "disk_limit");
    assert.equal(r.replay.applied, 0);
    assert.equal(r.replay.failed_file, "migrations/0001_m.sql");
    assert.ok(notRun(r), "no query ran on a replay cut short");
  } finally { rmSync(root, { recursive: true, force: true }); }
});
