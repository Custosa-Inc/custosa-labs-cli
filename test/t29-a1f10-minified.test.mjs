/* T29 A1F10 (P3 C1890 option D, P1 C1087, P3 C1898): a minified bundle large enough to run the native parse past the
 * time limit is not parsed. It is listed in files.not_analyzed as minified, so it no longer costs the whole time budget
 * (openemr's eight swagger, pdfmake and xlsx bundles each ran to time_limit and kept a thread for minutes). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { MatchWorker, MINIFIED_PARSE_BYTES, MINIFIED_PARSE_LINE, loadRules, minifiedBundle, runRules, toContractNotAnalyzed }
  from "../lib/inspector/rules.mjs";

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

test("A1F10: the cap needs both the size and a long line", async () => {
  const longLine = "a();".repeat(Math.ceil((MINIFIED_PARSE_LINE + 1) / 4));
  const pad = (line, bytes) => line + "\n" + "b();\n".repeat(Math.ceil((bytes - line.length) / 5));
  const over = pad(longLine, MINIFIED_PARSE_BYTES + 1);
  assert.ok(Buffer.byteLength(over) > MINIFIED_PARSE_BYTES);
  assert.equal(minifiedBundle(over), true, "over the size, with a long first line");
  assert.equal(minifiedBundle("b();\n".repeat(50_000) + longLine), true, "a long last line counts too");
  assert.equal(minifiedBundle(longLine + "\n" + "b();\n".repeat(30_000)), false, "a long line under the size parses");
  assert.equal(minifiedBundle("b();\n".repeat(60_000)), false, "over the size with short lines parses");
  assert.equal(minifiedBundle("b();".repeat(MINIFIED_PARSE_LINE / 4) + "\n" + "b();\n".repeat(50_000)), false,
    "a line of exactly MINIFIED_PARSE_LINE characters is not long");
  // only the bundle languages: a large one-line JSON or SQL file is never minified (P3 corpus rebuild: medplum's FHIR
  // fixtures stayed unsupported_language, invinceible's lint-report.json stayed analysed)
  assert.equal(minifiedBundle(over, "typescript"), true);
  assert.equal(minifiedBundle(over, "tsx"), true);
  for (const lang of ["json", "sql", "python", "php", "yaml"]) assert.equal(minifiedBundle(over, lang), false, lang);
  // bytes, not characters: 100,001 two-byte letters on one line are over 200,000 bytes
  assert.equal(minifiedBundle("é".repeat(MINIFIED_PARSE_BYTES / 2 + 1)), true);
  assert.equal(minifiedBundle("é".repeat(MINIFIED_PARSE_BYTES / 2)), false);

  const json = `{"a":"${"x".repeat(MINIFIED_PARSE_BYTES)}"}\n`;
  const res = await runRules([consolePhi], [{ path: "src/big.js", text: over }, { path: "src/long.js", text: "b();\n".repeat(60_000) },
    { path: "fixtures/report.json", text: json }], { key: KEY, frameworks: [] });
  assert.deepEqual(res.notAnalyzed.filter((n) => n.path !== "fixtures/report.json"), [{ path: "src/big.js", reason: "minified" }]);
  assert.ok(!res.notAnalyzed.some((n) => n.reason === "minified" && n.path === "fixtures/report.json"), "a JSON file is never minified");
  assert.deepEqual(res.analyzedPaths, ["src/long.js"]);
});
