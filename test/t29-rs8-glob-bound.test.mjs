/* T29 RS8 (P5 C352): a workspaces glob is read from the repo, and one with many stars made globMatches try every split. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

const MODULE = new URL("../lib/inspector/depversions.mjs", import.meta.url).href;
test("a workspaces glob with many stars is answered, not searched for minutes", () => {
  const code = `const { globMatches } = await import(${JSON.stringify(MODULE)});
    console.log(globMatches("*a".repeat(50) + "b", "a".repeat(200)), globMatches("**/".repeat(50) + "x", "a/".repeat(100) + "b"));`;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", code], { encoding: "utf8", timeout: 20_000 });
  assert.equal(run.stdout, "false false\n", run.error?.message ?? run.stderr);
});
