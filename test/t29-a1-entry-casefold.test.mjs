/* T29 A1 (P5 T29-P5-C179 low 1, ruled T29-P1-C1074 item 3): a function folder with no config.toml entry is listed
 * with its index file as the entrypoint. Core's DEFAULT_ENTRY reads that file name case-blind (Index.ts, INDEX.TS),
 * as FUNCTION_FILE reads the folder, so the CLI must find such an entry too, not leave it null (null reads as
 * entrypoints_not_observed). The entrypoint keeps the file's real case on disk. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectEdgeFunctions } from "../lib/inspector/edgefunctions.mjs";

const KEY = Buffer.alloc(32, 7);

async function itemsOf(paths) {
  const root = mkdtempSync(join(tmpdir(), "custosa-edge-"));
  const walk = { files: paths.map((path) => ({ path })), notAnalyzed: [] };
  const { edge } = await collectEdgeFunctions(root, walk, { key: KEY, filesStatus: "ok" });
  assert.equal(edge.status, "ok");
  return edge.items;
}

for (const file of ["Index.ts", "INDEX.TS", "index.TSX", "Index.Js"]) {
  test(`a function folder whose entry is ${file} names it, in its own case, as the entrypoint`, async () => {
    assert.deepEqual(await itemsOf([`supabase/functions/notes/${file}`, "supabase/functions/notes/lib.ts"]),
      [{ name: "notes", entrypoint: `supabase/functions/notes/${file}`, verify_jwt: "not_read" }]);
  });
}

test("the same case-blind entry in a package's supabase folder", async () => {
  const root = mkdtempSync(join(tmpdir(), "custosa-edge-"));
  const walk = { files: [{ path: "apps/web/supabase/functions/notes/Index.ts" }], notAnalyzed: [] };
  const { edge } = await collectEdgeFunctions(root, walk, { key: KEY, filesStatus: "ok" });
  assert.deepEqual(edge.items, [{ name: "notes", entrypoint: "apps/web/supabase/functions/notes/Index.ts", verify_jwt: "not_read" }]);
});

test("the name order still decides across extensions, the exact name wins a case tie, and no index file stays null", async () => {
  assert.deepEqual(await itemsOf([
    "supabase/functions/a/Index.js", "supabase/functions/a/INDEX.TS",
    "supabase/functions/b/Index.ts", "supabase/functions/b/index.ts",
    "supabase/functions/c/INDEX.ts", "supabase/functions/c/Index.ts",
    "supabase/functions/d/main.ts", "supabase/functions/d/Index.ts.bak", "supabase/functions/d/sub/Index.ts",
  ]), [
    { name: "a", entrypoint: "supabase/functions/a/INDEX.TS", verify_jwt: "not_read" },
    { name: "b", entrypoint: "supabase/functions/b/index.ts", verify_jwt: "not_read" },
    { name: "c", entrypoint: "supabase/functions/c/INDEX.ts", verify_jwt: "not_read" },
    { name: "d", entrypoint: null, verify_jwt: "not_read" },
  ]);
});
