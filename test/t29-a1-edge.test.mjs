/* T29 A1 CH-C05-7 (CLI part): a function folder with no config.toml entry is listed with its index file as the
 * entrypoint. Deno and the inspector read index.mts, index.cts and index.cjs as TypeScript or JavaScript, and core's
 * DEFAULT_ENTRY counts them, so each must be found as the entrypoint, not left null. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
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

/* T29 A1F8: a function config.toml declares with no entrypoint got the lower-case default path, so one kept as
 * Functions/x/Index.ts (a Mac's file system finds it) read as not observed. The walked file is named instead. */
async function declaredEntry(files, unread = []) {
  const root = mkdtempSync(join(tmpdir(), "custosa-edge-"));
  mkdirSync(join(root, "supabase"));
  writeFileSync(join(root, "supabase/config.toml"), "[functions.notes]\nverify_jwt = true\n");
  const walk = { files: ["supabase/config.toml", ...files].map((path) => ({ path })),
    notAnalyzed: unread.map((path) => ({ path, kind: "file", reason: "too_large" })) };
  const { edge } = await collectEdgeFunctions(root, walk, { key: KEY, filesStatus: "ok" });
  assert.equal(edge.status, "ok");
  assert.equal(edge.items.filter((i) => i.name === "notes" && i.verify_jwt === true).length, 1);
  return edge.items.find((i) => i.verify_jwt === true).entrypoint;
}
const DEFAULT = "supabase/functions/notes/index.ts";
for (const [what, files, want] of [
  ["a folder and file in another case are named as they are", ["supabase/Functions/notes/Index.ts"], "supabase/Functions/notes/Index.ts"],
  ["the default path wins when the walk holds it", ["supabase/Functions/notes/index.ts", DEFAULT], DEFAULT],
  ["two that differ from it leave the default path", ["supabase/Functions/notes/index.ts", "supabase/functions/notes/Index.ts"], DEFAULT],
  ["a function whose own name differs in case is another function", ["supabase/functions/Notes/index.ts"], DEFAULT],
  ["another index file is not the default entrypoint", ["supabase/functions/notes/index.js"], DEFAULT],
  ["no file leaves the default path", [], DEFAULT],
]) {
  test(`A1F8: a declared function with no entrypoint: ${what}`, async () => { assert.equal(await declaredEntry(files), want); });
}
test("A1F8: a file read in another case never stands in for an index.ts nobody read (P3 C2024 low 2)", async () => {
  assert.equal(await declaredEntry(["supabase/Functions/notes/Index.ts"], [DEFAULT]), DEFAULT);
  assert.equal(await declaredEntry([], ["supabase/Functions/notes/Index.ts"]), "supabase/Functions/notes/Index.ts");
});
