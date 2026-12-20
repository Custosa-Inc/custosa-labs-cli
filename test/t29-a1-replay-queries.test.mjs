/* T29 A1 CH-C13-2: a replay ran every shipped query. storage.buckets in the replay's stub has RLS on and no policy, so on
 * a Supabase project (provider supabase) storage_buckets failed permission_denied, the whole collection failed
 * query_failed, and core dropped every replayed fact (a replayed catalog must be ok to be read). Core reads only
 * REPLAY_QUERY_IDS from a replay (enums.py); the CLI now runs only those and sends every other query as not_run,
 * not_replayed (not_configured on the wire, core's NOT_REPLAYED). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { replayCatalog } from "../lib/inspector/replay.mjs";
import { QUERY_IDS } from "../lib/inspector/factdoc.mjs";
import { QUERY_ROW_LIMITS, catalogReason, shippedQuerySql } from "../lib/inspector/catalogfacts.mjs";
import * as contracts from "../lib/inspector/contracts.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";

const QUERIES = QUERY_IDS.map((query_id) => ({ query_id, sql: shippedQuerySql(query_id),
  ...(QUERY_ROW_LIMITS[query_id] ? { row_limit: QUERY_ROW_LIMITS[query_id] } : {}) }));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
function repo(files) {
  const root = temp("custosa-a1-replay-");
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const ENUMS = CORE_DIR && join(CORE_DIR, "enums.py");

test("CH-C13-2: the CLI's REPLAY_QUERY_IDS is core's, value for value and in order",
  { skip: coreSkip(existsSync(ENUMS), "CUSTOSA_CORE_CONTRACTS is not set to core's app/contracts folder") }, () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(ENUMS));
    const m = /^REPLAY_QUERY_IDS = \(([^)]*)\)/m.exec(readFileSync(ENUMS, "utf8"));
    assert.ok(m, "enums.py names REPLAY_QUERY_IDS");
    const core = [...m[1].matchAll(/"([a-z_]+)"/g)].map((x) => x[1]);
    assert.deepEqual(contracts.REPLAY_QUERY_IDS, core);
    assert.ok(!core.includes("storage_buckets"));
  });

test("CH-C13-2: a Supabase replay runs only REPLAY_QUERY_IDS; storage_buckets is never collected and fails nothing", async () => {
  const root = repo({ "supabase/migrations/20240101000000_a1_c13_2.sql":
    "create table public.a1_c13_2_notes (id int primary key, owner uuid);\nalter table public.a1_c13_2_notes enable row level security;\n" });
  const r = await replayCatalog(root, QUERIES, { provider: "supabase" });
  assert.equal(r.status, "ok", JSON.stringify(r.queries.filter((q) => q.status === "failed")));
  assert.equal(r.replay?.applied, 1);
  const replayIds = contracts.REPLAY_QUERY_IDS ?? [];
  assert.deepEqual(r.queries.map((q) => q.query_id), QUERY_IDS);
  for (const q of r.queries) {
    if (replayIds.includes(q.query_id)) assert.ok(["ok", "empty"].includes(q.status), `${q.query_id}: ${q.status} ${q.reason}`);
    else assert.deepEqual([q.status, q.reason, q.rows], ["not_run", "not_replayed", []], q.query_id);
  }
  assert.ok(r.queries.find((q) => q.query_id === "rls_status").rows.some((t) => t.table_name === "a1_c13_2_notes"));
  assert.equal(catalogReason("not_replayed"), "not_configured");
});
