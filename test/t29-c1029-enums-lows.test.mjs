/* T29-P1-C1029 and C1042: core adds the severities, the goal lists, the caps and the stack pattern to enums.json, and
 * contracts.mjs checks them at load. With them, C1773's two lows on the C1752 low 1 checks:
 *  - low 1: "starts with ^ and ends with $" is not "anchored at both ends". "^a|b$" loaded, and as PRACTICE_ID it
 *    matched "zzz b"; "^\S|.*$" as NON_BLANK_LINE matched anything. A pattern with a top-level | is refused, and so is
 *    one whose last $ is escaped.
 *  - low 2: a prefix with an upper-case letter or a space at either end loaded but could never match (catalogfacts.mjs
 *    compares the trimmed, case-folded name), and a bucket named other or none loaded and collided with its two
 *    fallback buckets. Both are refused.
 * Each case loads a copy of contracts.mjs beside a changed enums.json, as t29-cd1-enums-load.test.mjs does. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const SRC = new URL("../lib/inspector/contracts.mjs", import.meta.url);
const ENUMS = JSON.parse(readFileSync(new URL("../lib/inspector/contracts/enums.json", import.meta.url), "utf8"));
const PATTERNS = Object.keys(ENUMS).filter((k) => k.endsWith("_PATTERN"));
const NEW_LISTS = ["SEVERITIES", "GOALS", "EVALUATION_GOALS", "ADVICE_GOALS"];
const CAPS = ["MAX_VERDICT_NOTE", "MAX_CONCERN_NOTE", "MAX_STACK_LENGTH", "MAX_NEED_LENGTH", "MAX_ROWS"];

let n = 0;
async function load(change) {
  const dir = mkdtempSync(join(tmpdir(), "c1029-enums-"));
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
const refused = (name, change) => assert.rejects(load(change), { message: `contracts/enums.json: bad ${name}` },
  `${name}: ${JSON.stringify(change.toString())}`);

test("C1773 low 1: a pattern with a top-level alternation or an escaped last $ is refused", async () => {
  await refused("PRACTICE_ID_PATTERN", (e) => { e.PRACTICE_ID_PATTERN = "^a|b$"; });
  await refused("NON_BLANK_LINE_PATTERN", (e) => { e.NON_BLANK_LINE_PATTERN = "^\\S|.*$"; });
  for (const name of PATTERNS) {
    await refused(name, (e) => { e[name] = "^a|b$"; });
    await refused(name, (e) => { e[name] = "^\\S|.*$"; });
    await refused(name, (e) => { e[name] = "^(a)|(b)$"; });
    await refused(name, (e) => { e[name] = "^[a|]|b$"; });
    await refused(name, (e) => { e[name] = "^a$|^b$"; });
    await refused(name, (e) => { e[name] = "^a\\$"; });
  }
});

test("C1773 low 1: alternation inside a group or a class, and an escaped |, still load", async () => {
  for (const ok of ["^(?:a|b)$", "^[|]$", "^\\|$", "^(?=a|b)[a-b]$", "^a(b|c(d|e))$", "^a\\\\$"]) {
    const C = await load((e) => { e.PRACTICE_ID_PATTERN = ok; });
    assert.equal(C.PRACTICE_ID, ok);
  }
});

test("C1773 low 2: a prefix not trimmed and lower case, or a bucket named other or none, is refused", async () => {
  const P = "CONNECTED_APPLICATION_PREFIXES";
  await refused(P, (e) => { e[P] = [["psql", ["PSQL"]]]; });
  await refused(P, (e) => { e[P] = [["psql", ["Psql"]]]; });
  await refused(P, (e) => { e[P] = [["psql", [" psql"]]]; });
  await refused(P, (e) => { e[P] = [["psql", ["psql "]]]; });
  await refused(P, (e) => { e[P] = [["psql", ["psql\t"]]]; });
  await refused(P, (e) => { e[P] = [["psql", ["   "]]]; });
  await refused(P, (e) => { e[P] = [["other", ["psql"]]]; });
  await refused(P, (e) => { e[P] = [["none", ["psql"]]]; });
  await refused(P, (e) => { e[P] = [...e[P], ["other", ["zz"]]]; });
  // a space inside a prefix is fine: "supabase storage" is one
  const C = await load((e) => { e[P] = [["psql", ["psql"]], ["supabase_storage", ["supabase storage"]]]; });
  assert.deepEqual(C[P].map(([b, p]) => [b, [...p]]), [["psql", ["psql"]], ["supabase_storage", ["supabase storage"]]]);
});

test("C1029: the new lists load as enums.json has them, and a bad one is refused by name", async () => {
  const C = await load(() => {});
  for (const name of NEW_LISTS) {
    assert.ok(Array.isArray(ENUMS[name]) && ENUMS[name].length > 0, `enums.json has ${name}`);
    assert.deepEqual([...C[name]], ENUMS[name], name);
    await refused(name, (e) => { delete e[name]; });
    await refused(name, (e) => { e[name] = []; });
    await refused(name, (e) => { e[name] = "check"; });
    await refused(name, (e) => { e[name] = [7]; });
    await refused(name, (e) => { e[name] = [""]; });
    await refused(name, (e) => { e[name] = [e[name][0], e[name][0]]; });
  }
});

test("C1029: the caps and the stack pattern load as enums.json has them, and a bad cap is refused by name", async () => {
  const C = await load(() => {});
  assert.equal(C.STACK, ENUMS.STACK_PATTERN);
  assert.ok(PATTERNS.includes("STACK_PATTERN"));
  for (const name of CAPS) {
    assert.ok(Number.isInteger(ENUMS[name]) && ENUMS[name] > 0, `enums.json has ${name}`);
    assert.equal(C[name], ENUMS[name], name);
    for (const bad of [undefined, null, 0, -1, 1.5, "300", [300], true, Number.MAX_SAFE_INTEGER + 2]) {
      await refused(name, (e) => { if (bad === undefined) delete e[name]; else e[name] = bad; });
    }
  }
});
