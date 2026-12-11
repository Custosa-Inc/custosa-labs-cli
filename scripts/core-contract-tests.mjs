#!/usr/bin/env node
/* The tests that compare this CLI with the private evaluator's contracts and rules: every test whose skip option is
 * coreSkip(...) (test/core-checkout.mjs). They read CUSTOSA_CORE_CONTRACTS or CUSTOSA_HOSTED_RULES, and skip when
 * neither is there, so public CI never runs them. Custosa's release gate runs them with CUSTOSA_REQUIRE_CONTRACTS=1.
 *
 * Found from the test sources, not kept in a list, so a new one is covered by test/require-contracts.test.mjs and
 * counted in the CI warning without an edit here.
 *
 *   node scripts/core-contract-tests.mjs           one "file<TAB>test name" line per test
 *   node scripts/core-contract-tests.mjs --warn    in CI: a ::warning line naming each test, and the same text in
 *                                                  the job summary, unless both variables name folders that exist */
import { appendFileSync, existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Each "skip: coreSkip(" option, and the name of the test(...) call it sits in: the first string literal after the
// nearest "test(" before it.
export function coreContractTests(cli = CLI) {
  const out = [];
  const dir = resolve(cli, "test");
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".test.mjs")).sort()) {
    const src = readFileSync(resolve(dir, f), "utf8");
    for (const m of src.matchAll(/\bskip:\s*coreSkip\(/g)) {
      const at = m.index;
      const open = src.lastIndexOf("test(", at);
      const name = open === -1 ? null : /^test\(\s*(["'`])((?:\\.|(?!\1).)*)\1/s.exec(src.slice(open));
      if (!name) throw new Error(`test/${f}: skip: coreSkip( at offset ${at} is not inside a test("name", ...) call`);
      out.push([`test/${f}`, name[2]]);
    }
  }
  return out;
}

export function warning(tests, env = process.env) {
  const set = (v) => env[v] && existsSync(env[v]);
  if (set("CUSTOSA_CORE_CONTRACTS") && set("CUSTOSA_HOSTED_RULES")) return null;
  return `${tests.length} core-contract tests did not run here: CUSTOSA_CORE_CONTRACTS and CUSTOSA_HOSTED_RULES are not ` +
    "both set, so they skipped. They compare this CLI with the private evaluator, and only Custosa's release gate runs " +
    "them (CUSTOSA_REQUIRE_CONTRACTS=1). A green run here does not cover them: " +
    tests.map(([f, n]) => `${f} "${n}"`).join("; ");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const tests = coreContractTests();
  if (!process.argv.includes("--warn")) {
    for (const [f, n] of tests) console.log(`${f}\t${n}`);
  } else {
    const text = warning(tests);
    if (text) {
      // A workflow command ends at the line end, and %, \r and \n must be escaped in its message.
      const esc = text.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
      console.log(`::warning title=Core-contract tests not run::${esc}`);
      if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Core-contract tests not run\n\n${text}\n`);
    } else {
      console.log(`core-contract tests: both variables set; the ${tests.length} tests ran in npm test`);
    }
  }
}
