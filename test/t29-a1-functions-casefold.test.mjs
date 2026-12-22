/* T29 A1 (T29-P1-C1077, tracker A1F6): a function folder under <supabase dir>/Functions/ (any case) is listed, as core's
 * EDGE_FOLDER and the CLI's own FUNCTION_FILE read that folder case-blind. On a case-blind disk Supabase deploys it, so
 * it must never drop out of the edge list (with no config.toml that read as not_run, not_configured). The folder's real
 * case is kept in the name and the entrypoint. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectEdgeFunctions } from "../lib/inspector/edgefunctions.mjs";

const KEY = Buffer.alloc(32, 7);

async function collect(paths, config = null) {
  const root = mkdtempSync(join(tmpdir(), "custosa-edge-"));
  const files = paths.map((path) => ({ path }));
  if (config !== null) {
    mkdirSync(join(root, "supabase"), { recursive: true });
    writeFileSync(join(root, "supabase", "config.toml"), config);
    files.push({ path: "supabase/config.toml" });
  }
  return (await collectEdgeFunctions(root, { files, notAnalyzed: [] }, { key: KEY, filesStatus: "ok" })).edge;
}

test("supabase/Functions/x/index.ts with no config.toml lists x", async () => {
  const edge = await collect(["supabase/Functions/x/index.ts"]);
  assert.equal(edge.status, "ok");
  assert.deepEqual(edge.items, [{ name: "x", entrypoint: "supabase/Functions/x/index.ts", verify_jwt: "not_read" }]);
});

test("supabase/Functions/x/index.ts beside a config.toml that doesn't declare x lists x", async () => {
  const edge = await collect(["supabase/Functions/x/index.ts"], "[functions.y]\nverify_jwt = true\n");
  assert.equal(edge.status, "ok");
  assert.deepEqual(edge.items, [
    { name: "y", entrypoint: "supabase/functions/y/index.ts", verify_jwt: true },
    { name: "x", entrypoint: "supabase/Functions/x/index.ts", verify_jwt: "not_read" },
  ]);
});

test("any case of the functions folder, in a package, keeps the real case of folder, name and entry; _ folders stay out", async () => {
  const edge = await collect(["apps/web/supabase/FUNCTIONS/Notes/Index.ts", "apps/web/supabase/fUnCtIoNs/_shared/index.ts",
    "apps/web/supabase/fUnCtIoNs/other/index.mjs"]);
  assert.equal(edge.status, "ok");
  assert.deepEqual(edge.items, [
    { name: "Notes", entrypoint: "apps/web/supabase/FUNCTIONS/Notes/Index.ts", verify_jwt: "not_read" },
    { name: "other", entrypoint: "apps/web/supabase/fUnCtIoNs/other/index.mjs", verify_jwt: "not_read" },
  ]);
});

test("a name declared in the config isn't listed again from a Functions/ folder, and names the file there (T29 A1F8)", async () => {
  const edge = await collect(["supabase/Functions/x/index.ts"], "[functions.x]\nverify_jwt = false\n");
  assert.equal(edge.status, "ok");
  assert.deepEqual(edge.items, [{ name: "x", entrypoint: "supabase/Functions/x/index.ts", verify_jwt: false }]);
});

test("a declared function's file in another tree, supabase/ beside Supabase/, isn't taken for its entrypoint (P5 C379 low 1)", async () => {
  const edge = await collect(["Supabase/functions/x/index.ts"], "[functions.x]\nverify_jwt = true\n");
  assert.deepEqual(edge.items.filter((i) => i.name === "x" && i.verify_jwt === true).map((i) => i.entrypoint), ["supabase/functions/x/index.ts"]);
});
