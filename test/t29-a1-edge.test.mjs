/* T29 A1 CH-C05-7 (CLI part): a function folder with no config.toml entry is listed with its index file as the
 * entrypoint. Deno and the inspector read index.mts, index.cts and index.cjs as TypeScript or JavaScript, and core's
 * DEFAULT_ENTRY counts them, so each must be found as the entrypoint, not left null. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectEdgeFunctions } from "../lib/inspector/edgefunctions.mjs";

const KEY = Buffer.alloc(32, 7);

for (const ext of ["mts", "cts", "cjs"]) {
  test(`a function folder whose entry is index.${ext} names it as the entrypoint`, async () => {
    const root = mkdtempSync(join(tmpdir(), "custosa-edge-"));
    const walk = { files: [{ path: `supabase/functions/notes/index.${ext}` }, { path: "supabase/functions/notes/lib.ts" }],
      notAnalyzed: [] };
    const { edge } = await collectEdgeFunctions(root, walk, { key: KEY, filesStatus: "ok" });
    assert.equal(edge.status, "ok");
    assert.deepEqual(edge.items, [{ name: "notes", entrypoint: `supabase/functions/notes/index.${ext}`, verify_jwt: "not_read" }]);
  });
}

test("index.ts still wins over the new names, and a folder with no index file stays null", async () => {
  const root = mkdtempSync(join(tmpdir(), "custosa-edge-"));
  const walk = { files: [{ path: "supabase/functions/a/index.cjs" }, { path: "supabase/functions/a/index.ts" },
    { path: "supabase/functions/b/main.mts" }], notAnalyzed: [] };
  const { edge } = await collectEdgeFunctions(root, walk, { key: KEY, filesStatus: "ok" });
  assert.deepEqual(edge.items, [
    { name: "a", entrypoint: "supabase/functions/a/index.ts", verify_jwt: "not_read" },
    { name: "b", entrypoint: null, verify_jwt: "not_read" },
  ]);
});
