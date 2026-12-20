// T29 RS33, the rest (P1's T29-P1-C845): the migration replay's limits are its clock (90 s), its memory (CL6 slice 2)
// and its data folder (a disk cap), and each one ends the replay as unknown, never a pass (C-C).
//   - a replay the clock ends reads failed timeout (not replay_failed), naming the file it was applying;
//   - the PGlite data folder lives in the worker's memory (MEMFS), and its bytes are capped: past the cap the replay
//     reads failed disk_limit, naming the file;
//   - the 1 MB per file, 10 MB total and depth-6 counts are gone: the worker reads the migration files under the clock
//     and the memory limit. The 2,000-file count stays: the fact contract caps catalog.replay.files at 2,000.
// Each replay test has its own migration text: replayCatalog caches by it, and a cached result starts no worker.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findMigrationSet, replayCatalog, FILES_MAX } from "../lib/inspector/replay.mjs";
import { replayFact } from "../lib/inspector/factdoc.mjs";
import { catalogReason } from "../lib/inspector/catalogfacts.mjs";

const QUERIES = [{ query_id: "rls_status", sql: "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 1" }];
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");

function repo(files) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs33-")));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}
const notRun = (r) => r.queries.every((q) => q.status === "not_run" && q.rows.length === 0);

test("a replay the clock ends while a file applies reads failed timeout, names the file, and is never a pass", { timeout: 120_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE rs33_clock (id int primary key);\n",
    "migrations/0002_m.sql": "SELECT pg_sleep(600); -- rs33 clock\n" });
  const started = Date.now();
  const r = await replayCatalog(root, QUERIES, { timeMs: 15_000 });
  assert.ok(Date.now() - started < 40_000, "the clock ended it");
  assert.equal(r.status, "failed");
  assert.equal(r.reason, "timeout");
  assert.equal(r.replay.applied, 1);
  assert.equal(r.replay.failed_file, "migrations/0002_m.sql");
  assert.ok(notRun(r), "no query ran on a replay the clock ended");
  const fact = replayFact(r, KEY);
  assert.equal(fact.outcome, "not_applied");
  assert.equal(fact.applied, 1);
  assert.equal(catalogReason(r.reason), "timeout");
});

test("replayFact: a replay the clock or the disk cap ended before every file applied is not_applied, naming the file", () => {
  for (const reason of ["timeout", "disk_limit"]) {
    const r = { source: "migrations", status: "failed", reason,
      replay: { kind: "plain", files: 3, applied: 1, conditional_ddl: false, failed_file: "migrations/2_b.sql" } };
    const fact = replayFact(r, "k");
    assert.equal(fact.outcome, "not_applied", reason);
    assert.equal(fact.applied, 1, reason);
    // after every file applied, only the catalog read was cut: applied, and the failed queries say the rest
    const all = replayFact({ ...r, replay: { ...r.replay, applied: 3, failed_file: null } }, "k");
    assert.equal(all.outcome, "applied", reason);
  }
  assert.equal(catalogReason("disk_limit"), "internal_error"); // no disk reason in the contract: failed, never a pass
});

test("a replay whose data folder grows past the disk cap reads failed disk_limit, naming the file, never a pass", { timeout: 180_000 }, async () => {
  // PGlite's data folder starts near 40 MB; 60,000 rows of 1 kB add well over 64 MB (table and WAL).
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE rs33_disk_a (id int primary key);\n",
    "migrations/0002_m.sql": "CREATE TABLE rs33_disk_b AS SELECT g, repeat('x', 1000) AS s FROM generate_series(1, 60000) g;\n",
    "migrations/0003_m.sql": "CREATE TABLE rs33_disk_c (id int);\n" });
  const r = await replayCatalog(root, QUERIES, { timeMs: 150_000, diskMb: 64 });
  assert.equal(r.status, "failed", `${r.status} ${r.reason}`);
  assert.equal(r.reason, "disk_limit");
  assert.equal(r.replay.applied, 1);
  assert.equal(r.replay.failed_file, "migrations/0002_m.sql");
  assert.ok(notRun(r), "no query ran on a replay cut short");
  assert.equal(replayFact(r, KEY).outcome, "not_applied");
});

test("a migration file over 1 MB, in a set over 10 MB, is replayed, not refused too_large", { timeout: 180_000 }, async () => {
  const pad = (n, tag) => `-- ${tag} ${"p".repeat(n)}\n`;
  const root = repo({
    "migrations/0001_m.sql": pad(5_200_000, "a") + "CREATE TABLE rs33_big_a (id int primary key);\n",
    "migrations/0002_m.sql": pad(5_200_000, "b") + "CREATE TABLE rs33_big_b (id int primary key);\n" });
  const set = findMigrationSet(root);
  assert.equal(set.status, "found", JSON.stringify(set));
  const r = await replayCatalog(root, QUERIES, { timeMs: 150_000 });
  assert.equal(r.status, "ok", `${r.status} ${r.reason}`);
  assert.equal(r.replay.applied, 2);
  assert.deepEqual(r.queries[0].rows.map((x) => Object.values(x)[0]).filter((n) => n.startsWith("rs33_big")).sort(),
    ["rs33_big_a", "rs33_big_b"]);
});

test("a tool config deeper than six folders still anchors its set: the depth count is gone", () => {
  const deep = "a/b/c/d/e/f/g/h";
  const root = repo({ [`${deep}/supabase/config.toml`]: "project_id = \"x\"\n",
    [`${deep}/supabase/migrations/20240101000000_a.sql`]: "create table rs33_deep (id int);\n" });
  const s = findMigrationSet(root);
  assert.equal(s.status, "found", JSON.stringify(s));
  assert.deepEqual(s.files.map((f) => f.rel), [`${deep}/supabase/migrations/20240101000000_a.sql`]);
});

test("the walk runs on the replay's clock: past the deadline it stops, refused timeout, nothing replayed", () => {
  const root = repo({ "pkg/supabase/config.toml": "project_id = \"x\"\n",
    "pkg/supabase/migrations/20240101000000_a.sql": "create table rs33_walk (id int);\n" });
  assert.deepEqual(findMigrationSet(root, { deadline: Date.now() - 1 }), { status: "refused", reason: "timeout" });
  assert.equal(findMigrationSet(root, { deadline: Date.now() + 60_000 }).status, "found");
});

test("the 2,000-file count stays: it is the fact contract's own maximum for catalog.replay.files", () => {
  const schema = JSON.parse(readFileSync(new URL("../lib/inspector/contracts/fact_document.schema.json", import.meta.url), "utf8"));
  const replay = schema.properties.catalog.properties.replay.properties;
  assert.equal(FILES_MAX, replay.files.maximum);
  assert.equal(FILES_MAX, replay.applied.maximum);
});
