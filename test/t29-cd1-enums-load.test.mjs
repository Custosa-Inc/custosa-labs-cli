/* T29 CD1 low 1 (T29-P3-C1752): contracts.mjs checked only some of enums.json when loading. A bad
 * CONNECTED_APPLICATION_PREFIXES ([["psql","psql"]] spread the string into p, s, q, l; [] sent every application to
 * "other"; a missing key threw a TypeError) or a pattern like ".*" or "(" loaded. Each case here loads a copy of
 * contracts.mjs beside a changed enums.json, and must be refused by name. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const SRC = new URL("../lib/inspector/contracts.mjs", import.meta.url);
const ENUMS = JSON.parse(readFileSync(new URL("../lib/inspector/contracts/enums.json", import.meta.url), "utf8"));
const PATTERNS = Object.keys(ENUMS).filter((k) => k.endsWith("_PATTERN"));

let n = 0;
async function load(change) {
  const dir = mkdtempSync(join(tmpdir(), "cd1-enums-"));
  try {
    mkdirSync(join(dir, "contracts"));
    copyFileSync(SRC, join(dir, "contracts.mjs"));
    const e = structuredClone(ENUMS);
    change(e);
    writeFileSync(join(dir, "contracts", "enums.json"), JSON.stringify(e));
    return await import(`${pathToFileURL(join(dir, "contracts.mjs")).href}?case=${n++}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const refused = (name, change) => assert.rejects(load(change), { message: `contracts/enums.json: bad ${name}` });

test("the shipped enums.json loads, and a copy of it loads the same values", async () => {
  const C = await load(() => {});
  assert.deepEqual(C.CONNECTED_APPLICATION_PREFIXES.map(([b, p]) => [b, [...p]]), ENUMS.CONNECTED_APPLICATION_PREFIXES);
  assert.equal(C.PRACTICE_ID, ENUMS.PRACTICE_ID_PATTERN);
});

test("a bad CONNECTED_APPLICATION_PREFIXES is refused by name", async () => {
  const P = "CONNECTED_APPLICATION_PREFIXES";
  await refused(P, (e) => { delete e[P]; });
  await refused(P, (e) => { e[P] = []; });
  await refused(P, (e) => { e[P] = "psql"; });
  await refused(P, (e) => { e[P] = [["psql", "psql"]]; });
  await refused(P, (e) => { e[P] = [["psql"]]; });
  await refused(P, (e) => { e[P] = [["psql", ["psql"], "x"]]; });
  await refused(P, (e) => { e[P] = [["", ["psql"]]]; });
  await refused(P, (e) => { e[P] = [["psql", []]]; });
  await refused(P, (e) => { e[P] = [["psql", [""]]]; });
  await refused(P, (e) => { e[P] = [["psql", [7]]]; });
  await refused(P, (e) => { e[P] = [[7, ["psql"]]]; });
  await refused(P, (e) => { e[P] = [["psql", ["psql"]], ["psql", ["x"]]]; });
});

test("each pattern must be anchored and compile under the u flag", async () => {
  assert.ok(PATTERNS.length >= 5, PATTERNS.join(","));
  for (const name of PATTERNS) {
    await refused(name, (e) => { delete e[name]; });
    await refused(name, (e) => { e[name] = ""; });
    await refused(name, (e) => { e[name] = ".*"; });
    await refused(name, (e) => { e[name] = "^a"; });
    await refused(name, (e) => { e[name] = "a$"; });
    await refused(name, (e) => { e[name] = "^($"; });
    await refused(name, (e) => { e[name] = "^\\p{Bogus}$"; });
    await refused(name, (e) => { e[name] = ["^a$"]; });
  }
});
