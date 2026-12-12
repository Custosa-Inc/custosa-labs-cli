// T29 CL6 slice 2 (P2, C1067, P1's C692; tracker CL6, RS33): a migration replay has a memory limit. PGlite's memory is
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

// The table bomb from lab/T29/pglite-review (m1): about 2.5 GB of process RSS on base, where it reads ok.
const BOMB = "CREATE TABLE big AS SELECT repeat(md5(g::text), 300) AS s FROM generate_series(1, 600000) g;\n";

test("a replay whose memory rises past the limit ends failed memory_limit, naming the file it was applying", { timeout: 180_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE t (id int primary key); ALTER TABLE t ENABLE ROW LEVEL SECURITY;\n",
    "migrations/0002_m.sql": BOMB });
  const r = await replayCatalog(root, QUERIES, { timeMs: 150_000 });
  assert.equal(r.status, "failed");
  assert.equal(r.reason, "memory_limit");
  assert.equal(r.replay.applied, 1);
  assert.equal(r.replay.failed_file, "migrations/0002_m.sql");
  assert.ok(r.queries.every((q) => q.status === "not_run"), "no query ran on a replay cut short");
  const fact = replayFact(r, KEY);
  assert.equal(fact.outcome, "not_applied");
  assert.equal(fact.applied, 1);
});

test("a small replay stays under the limit and reads ok", { timeout: 120_000 }, async () => {
  const root = repo({ "migrations/0001_m.sql": "CREATE TABLE t (id int primary key, note text); ALTER TABLE t ENABLE ROW LEVEL SECURITY;\n" });
  const r = await replayCatalog(root, QUERIES, { timeMs: 60_000 });
  assert.equal(r.status, "ok");
  assert.equal(r.replay.applied, 1);
});
