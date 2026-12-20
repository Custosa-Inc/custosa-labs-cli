/* T29 A1F10 (P3 C1890 option D, P1 C1087, P3 C1898): a minified bundle large enough to run the native parse past the
 * time limit is not parsed. It is listed in files.not_analyzed as minified, so it no longer costs the whole time budget
 * (openemr's eight swagger, pdfmake and xlsx bundles each ran to time_limit and kept a thread for minutes). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { MatchWorker, loadRules, runRules, toContractNotAnalyzed } from "../lib/inspector/rules.mjs";

const RULES = fileURLToPath(new URL("./fixtures/rules/", import.meta.url));
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");
const CLIENT = `function show(record) {\n  console.log(record.patient);\n  localStorage.setItem("p", record.patient);\n}\n`;

const rules = loadRules(RULES);
const consolePhi = rules.find((r) => r.id.endsWith("console-phi"));
/* The slow rule of t29-not-app-code.test.mjs: a quadratic walk that runs seconds, so the file is past a limit set at a
 * quarter of its measured walk, as the real bundles are past theirs. */
const slowRule = { ...consolePhi, id: "ai-trace-redaction.javascript-generic.slow", kind: "evidence",
  rule: { kind: "expression_statement", follows: { kind: "expression_statement", regex: "^zzz", stopBy: "end" } } };
// A published bundle: one line of statements and a long inline string, over MINIFIED_PARSE_BYTES in all.
const BUNDLE = "console.log(x.patient);" + "a();".repeat(4800) + `var s="${"x".repeat(200_000)}";` + "\n// zzz\n";

async function walkMs(text) {
  const { id, practice_id, kind, rule, control } = slowRule;
  const pool = new MatchWorker([{ id, practice_id, kind, rule, control }], KEY);
  await pool.ensure();
  const t = performance.now();
  const r = await pool.run({ path: "src/calibrate.js", lang: "javascript", text, ruleIds: [id], softMs: 3_600_000 }, 3_600_000);
  const ms = performance.now() - t;
  assert.equal(await pool.close(), true);
  assert.ok(r.done && !r.done.late && !r.killed && !r.crashed, "the calibration walk ran to the end");
  return ms;
}

test("A1F10: a minified bundle that runs past its time limit is minified, not time_limit, and is never parsed", async () => {
  // The walk is timed on the same statements without the long string, so the calibration itself is not skipped.
  const walk = await walkMs("console.log(x.patient);" + "a();".repeat(4800) + "\n// zzz\n");
  const path = "public/js/app.js";
  const res = await runRules([consolePhi, slowRule], [{ path, text: BUNDLE }, { path: "src/client.js", text: CLIENT }],
    { key: KEY, frameworks: [], timeoutMs: Math.max(200, Math.ceil(walk / 4)), closeGraceMs: Math.max(120000, Math.ceil(20 * walk)) });
  assert.deepEqual(res.notAnalyzed, [{ path, reason: "minified" }]);
  assert.deepEqual(toContractNotAnalyzed(res.notAnalyzed), [{ path, reason: "minified" }]);
  assert.deepEqual(res.analyzedPaths, ["src/client.js"]);
  assert.ok(!res.matches.some((m) => m.path === path), "a file never parsed has no matches");
  assert.deepEqual([res.status, res.reason], ["ok", null]);
});
