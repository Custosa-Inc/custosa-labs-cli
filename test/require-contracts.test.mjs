/* CUSTOSA_REQUIRE_CONTRACTS=1: Custosa's release gate sets it, so the tests that read core's checkout fail instead of
 * skipping when CUSTOSA_CORE_CONTRACTS or CUSTOSA_HOSTED_RULES is missing. A skip that guards a contract counts as not
 * run. CI and local runs leave the flag off and keep skipping, and CI says so out loud (scripts/core-contract-tests.mjs).
 *
 * The tests are every coreSkip(...) test in test/, found by scripts/core-contract-tests.mjs, so one added later is
 * covered here too (T29 C-8: this file once listed 4 of the 7 by hand). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { coreContractTests, warning } from "../scripts/core-contract-tests.mjs";

const CLI = fileURLToPath(new URL("..", import.meta.url));
const CORE_TESTS = coreContractTests(CLI);
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Each test on its own, with both variables empty and the flag as given. NODE_TEST_CONTEXT is dropped, or
// the child reports to this runner instead of printing TAP.
const { NODE_TEST_CONTEXT, ...ENV } = process.env;
const run = ([file, name], flag) => spawnSync(process.execPath, [
  "--test", "--test-reporter=tap", `--test-name-pattern=^${escape(name)}$`, file,
], {
  cwd: CLI, encoding: "utf8", timeout: 120_000,
  env: { ...ENV, CUSTOSA_CORE_CONTRACTS: "", CUSTOSA_HOSTED_RULES: "", CUSTOSA_REQUIRE_CONTRACTS: flag },
});

for (const t of CORE_TESTS) {
  test(`flag set, variables missing: "${t[1]}" fails`, () => {
    const r = run(t, "1");
    assert.notEqual(r.status, 0, r.stdout);
    assert.match(r.stdout, /# fail 1\n/, r.stdout);
    assert.match(r.stdout, /CUSTOSA_REQUIRE_CONTRACTS=1/, r.stdout);
  });

  test(`flag off, variables missing: "${t[1]}" skips`, () => {
    const r = run(t, "");
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /# skipped 1\n/, r.stdout);
  });
}

test("the guard finds every core-contract test, the 7 known today among them", () => {
  const names = new Set(CORE_TESTS.map(([f, n]) => `${f} ${n}`));
  for (const known of [
    "test/free-text-probes.test.mjs the copy is byte-equal to core's table",
    "test/check-ruleset.test.mjs rules matches the hosted rule set the evaluator runs (release gate)",
    "test/inspector-rules.test.mjs CUSTOSA_NO_PREFILTER=1: the shipped rules give identical matches on every hosted fixture, prefilter on or off",
    "test/inspector-factor.test.mjs factoring on and off: identical output for the shipped rules on every hosted fixture",
    "test/reference-skill.test.mjs the file equals what scripts/sync-reference.mjs makes from core's pack",
    "test/t29-report.test.mjs each read the report sends fits core's request.schema.json",
    "test/verdict-contract.test.mjs each verdict, concern and decision the tool sends fits core's request.schema.json",
  ]) assert.ok(names.has(known), `not found: ${known}`);
  assert.equal(names.size, CORE_TESTS.length, "two core-contract tests share a file and name");
});

test("every test file that reads the core variables skips through coreSkip, so the guard sees it", () => {
  const users = readdirSync(new URL(".", import.meta.url)).filter((f) => f.endsWith(".test.mjs") && f !== "require-contracts.test.mjs")
    .filter((f) => /CUSTOSA_(CORE_CONTRACTS|HOSTED_RULES)/.test(readFileSync(new URL(f, import.meta.url), "utf8")));
  const guarded = new Set(CORE_TESTS.map(([f]) => f.replace(/^test\//, "")));
  assert.deepEqual(users.filter((f) => !guarded.has(f)), []);
});

test("the CI warning names each test, and is silent only when both variables name folders that exist", () => {
  const text = warning(CORE_TESTS, {});
  assert.match(text, new RegExp(`^${CORE_TESTS.length} core-contract tests did not run here`));
  for (const [f, n] of CORE_TESTS) assert.ok(text.includes(`${f} "${n}"`), n);
  assert.ok(warning(CORE_TESTS, { CUSTOSA_CORE_CONTRACTS: CLI, CUSTOSA_HOSTED_RULES: "" }));
  assert.ok(warning(CORE_TESTS, { CUSTOSA_CORE_CONTRACTS: CLI, CUSTOSA_HOSTED_RULES: `${CLI}/no-such-folder` }));
  assert.equal(warning(CORE_TESTS, { CUSTOSA_CORE_CONTRACTS: CLI, CUSTOSA_HOSTED_RULES: CLI }), null);
});

test("ci.yml runs the warning step after the unit tests, even when they fail", () => {
  const ci = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  const unit = ci.indexOf("run: npm test\n");
  const warn = ci.indexOf("run: node scripts/core-contract-tests.mjs --warn\n");
  assert.ok(unit > 0 && warn > unit, "the --warn step must follow npm test in ci.yml");
  assert.match(ci.slice(unit, warn), /if: \$\{\{ !cancelled\(\) \}\}/);
});
