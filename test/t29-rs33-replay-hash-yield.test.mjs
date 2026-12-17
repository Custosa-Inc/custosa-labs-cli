// T29 RS33 r2 (T29-P3-C1447 med 1): the parent hashes each migration file before the replay. On a huge file that hash
// must not hold the event loop for the whole replay clock: a timer set before replayCatalog fires while it hashes, and
// the clock still ends the replay as timeout, never a pass. The file is sparse, so it takes no disk.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { replayCatalog } from "../lib/inspector/replay.mjs";

const QUERIES = [{ query_id: "rls_status", sql: "SELECT c.relname FROM pg_class c WHERE c.relname = 'rs33_hash_yield'" }];

test("hashing a huge migration file lets timers run, and the clock still ends it as timeout", { timeout: 120_000 }, async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs33h-")));
  try {
    mkdirSync(join(root, "migrations"));
    writeFileSync(join(root, "migrations/0001_a.sql"), "CREATE TABLE rs33_hash_yield (id int primary key);\n");
    const big = join(root, "migrations/0002_b.sql");
    writeFileSync(big, "-- rs33 hash yield\n");
    truncateSync(big, 16 * 1024 ** 3); // 16 GB, sparse: hashing must outlast the 3 s clock on a fast host too (T29-P3-C1467 nit)
    let fired = false;
    const t = setTimeout(() => { fired = true; }, 100);
    const started = Date.now();
    const r = await replayCatalog(root, QUERIES, { timeMs: 3_000 });
    const firedThen = fired;
    clearTimeout(t);
    assert.ok(Date.now() - started < 30_000, "the clock ended it");
    assert.ok(firedThen, "a 100 ms timer fired while the parent hashed the file");
    assert.ok(!["ok", "empty"].includes(r.status), `never a pass: ${r.status}`);
    assert.equal(r.reason, "timeout");
    assert.ok(r.queries.every((q) => q.status === "not_run"), "no query ran");
  } finally { rmSync(root, { recursive: true, force: true }); }
});
