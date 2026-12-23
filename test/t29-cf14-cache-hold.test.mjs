// T29 CF14 (T29-P3-C2181 low): the replay cache's key left out the set's hold, which says a compose init folder holds a
// file the replay doesn't run (a .sh). Added between two checks in one process, the cached conditional_ddl: false came back.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { replayCatalog } from "../lib/inspector/replay.mjs";

const QUERIES = [{ query_id: "rls_status", sql: "SELECT c.relname FROM pg_class c WHERE c.relname = 'cf14_a'" }];

test("CF14: a script added to a compose init folder after a cached replay is seen, and so is its removal", { timeout: 180_000 }, async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "custosa-cf14-")));
  try {
    mkdirSync(join(root, "db/init"), { recursive: true });
    writeFileSync(join(root, "docker-compose.yml"), "services:\n  db:\n    image: postgres:16\n    volumes:\n      - ./db/init:/docker-entrypoint-initdb.d\n");
    writeFileSync(join(root, "db/init/01_a.sql"), "CREATE TABLE cf14_a (id int);\n");
    const conditional = async () => {
      const r = await replayCatalog(root, QUERIES, { timeMs: 60_000 });
      assert.equal(r.status, "ok", `${r.status} ${r.reason}`);
      return r.replay.conditional_ddl;
    };
    assert.equal(await conditional(), false);
    writeFileSync(join(root, "db/init/02_more.sh"), "psql -c 'CREATE TABLE cf14_b (id int)'\n");
    assert.equal(await conditional(), true);
    rmSync(join(root, "db/init/02_more.sh"));
    assert.equal(await conditional(), false);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
