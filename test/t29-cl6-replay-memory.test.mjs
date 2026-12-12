// T29 CL6 slice 2 (P2, C1067, P1's C692; tracker CL6, RS33; test reworked for T29-P3-C1141): a migration replay has a memory limit. PGlite's memory is
// WebAssembly memory, outside the worker's V8 heap (C1067's measure: 35 to 41 MB of heap, 0.6 to 1.2 GB of
// WebAssembly), so a V8 cap can't bound it. The parent samples process RSS every 100 ms while the replay runs, and a
// rise of more than 1.5 GB over the RSS read before it starts ends the worker, as the 90 s clock does. The replay then
// reads failed, reason memory_limit, never a pass; a cut while a file applies names that file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { replayCatalog } from "../lib/inspector/replay.mjs";
import { replayFact } from "../lib/inspector/factdoc.mjs";

const QUERIES = [{ query_id: "rls_tables", sql: "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 1" }];
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");

function repo(files) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-cl6r-")));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

// The limit is pinned with an RSS reader the test controls, not with a real memory bomb: the table bomb from
// lab/T29/pglite-review (m1) rose about 2.5 GB on P2's Mac but stayed under 1.5 GB on CI's Linux runner and read ok
// there (T29-P3-C1141), so a real bomb proves the path on one OS only. The reader reports a rise past the limit once
// the worker says file 1 applied, while file 2 (a sleep) is applying.
const HUGE = 64 * 1024 ** 3;

test("a replay whose memory rises past the limit ends failed memory_limit, naming the file it was applying", { timeout: 180_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE t (id int primary key); ALTER TABLE t ENABLE ROW LEVEL SECURITY;\n",
    "migrations/0002_m.sql": "SELECT pg_sleep(30);\n" });
  let risen = false;
  const r = await replayCatalog(root, QUERIES, { timeMs: 150_000, rss: () => (risen ? HUGE : 0),
    onMessage: (m) => { if (m?.type === "applied" && m.n === 1) risen = true; } });
  assert.equal(risen, true, "file 1 applied before the cut");
  assert.equal(r.status, "failed");
  assert.equal(r.reason, "memory_limit");
  assert.equal(r.replay.applied, 1);
  assert.equal(r.replay.failed_file, "migrations/0002_m.sql");
  assert.ok(r.queries.every((q) => q.status === "not_run"), "no query ran on a replay cut short");
  const fact = replayFact(r, KEY);
  assert.equal(fact.outcome, "not_applied");
  assert.equal(fact.applied, 1);
});

test("the rise is measured against the limit given: the same rise under a higher limit reads ok", { timeout: 120_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE t (id int primary key); ALTER TABLE t ENABLE ROW LEVEL SECURITY;\n" });
  let calls = 0;
  const rise = 100 * 1024 ** 2; // 100 MB over the first read, on every later read
  const rss = () => (calls++ === 0 ? 0 : rise);
  const under = await replayCatalog(root, QUERIES, { timeMs: 60_000, rss, riseMb: 101 });
  assert.equal(under.status, "ok");
  calls = 0;
  const over = await replayCatalog(repo({ "migrations/0001_m.sql": "CREATE TABLE u (id int primary key);\n" }), QUERIES,
    { timeMs: 60_000, rss, riseMb: 99 });
  assert.equal(over.status, "not_run"); // the rise shows from the first sample, before PGlite is ready
  assert.equal(over.reason, "postgres_unusable");
});

test("a rise past the limit before PGlite is ready applied no file: it reads as a start that failed, naming none", { timeout: 120_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE t (id int primary key);\n" });
  let ready = false, calls = 0;
  const r = await replayCatalog(root, QUERIES, { timeMs: 60_000, rss: () => (calls++ === 0 || ready ? 0 : HUGE),
    onMessage: (m) => { if (m?.type === "ready") ready = true; } });
  assert.equal(ready, false, "the cut came before the worker was ready");
  assert.equal(r.status, "not_run");
  assert.equal(r.reason, "postgres_unusable");
  assert.equal(r.replay.applied, 0);
  assert.equal(r.replay.failed_file, null);
  assert.equal(replayFact(r, KEY).outcome, "no_postgres");
});

test("a small replay stays under the limit and reads ok", { timeout: 120_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE t (id int primary key, note text); ALTER TABLE t ENABLE ROW LEVEL SECURITY;\n" });
  const r = await replayCatalog(root, QUERIES, { timeMs: 60_000 });
  assert.equal(r.status, "ok");
  assert.equal(r.replay.applied, 1);
});

// T29-P1-C705 (P3's C1146): the tests above pass an RSS reader, so they never read the process's own RSS. This one
// passes only a small riseMb through replayCatalog and keeps the default reader (process.memoryUsage.rss), so it
// pins the real path on any OS. Starting PGlite alone takes the process well past 16 MB (C1067: 0.6 to 1.2 GB of
// WebAssembly memory), so the replay is cut by memory, long before its clock: before PGlite is ready it reads as a
// start that failed, after it as failed memory_limit. Never ok. The test above it shows the same replay reads ok under
// the default limit.
test("a small riseMb through replayCatalog, read with the process's real RSS, cuts a real replay: never ok", { timeout: 120_000 }, async () => {
  // its own migration text: an identical set is served from the replay cache, which never starts a worker
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE rise_pin (id int primary key, note text);\n" });
  const started = Date.now();
  const r = await replayCatalog(root, QUERIES, { timeMs: 60_000, riseMb: 16 });
  const took = Date.now() - started;
  assert.notEqual(r.status, "ok");
  assert.ok((r.status === "failed" && r.reason === "memory_limit") || (r.status === "not_run" && r.reason === "postgres_unusable"),
    `${r.status} ${r.reason}`);
  assert.ok(took < 30_000, `cut by memory, not by the 60 s clock (${took} ms)`);
  assert.ok(r.queries.every((q) => q.status === "not_run"), "no query ran on a replay cut short");
});
