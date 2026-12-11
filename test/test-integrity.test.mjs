/* Tests that look run but aren't (T29-P1-C626, from P5's cold check). A skip that nothing ever lifts counts as not run.
 *
 * C-6: a test that skips unless a variable is set must be run by CI with that variable (ci.yml scale job,
 *      scripts/scale-tests.mjs), and that run must fail when the test skips anyway.
 * C-11: the database tests fail, not skip, when Postgres is missing, unless CUSTOSA_TEST_NO_POSTGRES=1 says so. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { problems, SCALE_TESTS } from "../scripts/scale-tests.mjs";

const CLI = fileURLToPath(new URL("..", import.meta.url));
const { NODE_TEST_CONTEXT, ...ENV } = process.env;
const read = (p) => readFileSync(join(CLI, p), "utf8");

// Every skip option gated on a process.env variable, in test/ and test/blackbox/.
function envGates() {
  const out = [];
  for (const dir of ["test", "test/blackbox"]) {
    for (const f of readdirSync(join(CLI, dir)).filter((n) => n.endsWith(".test.mjs"))) {
      for (const m of read(`${dir}/${f}`).matchAll(/skip:\s*!?\s*process\.env\.([A-Z0-9_]+)/g)) out.push([`${dir}/${f}`, m[1]]);
    }
  }
  return out;
}

test("C-6: every test gated on a variable is run by scripts/scale-tests.mjs with it", () => {
  const gates = envGates();
  assert.ok(gates.length >= 2, JSON.stringify(gates));
  for (const [file, env] of gates) {
    assert.ok(SCALE_TESTS.some((t) => t.file === file && t.env === env), `${file} skips unless ${env} is set, and nothing runs it with ${env}`);
  }
  for (const t of SCALE_TESTS) assert.ok(read(t.file).includes(t.name), `${t.file} has no test named ${t.name}`);
});

test("C-6: ci.yml has a scale job that runs scripts/scale-tests.mjs with both variables", () => {
  const ci = read(".github/workflows/ci.yml");
  const job = /\n  scale:\n([\s\S]*?)(?=\n  [a-z-]+:\n)/.exec(ci);
  assert.ok(job, "no scale job in ci.yml");
  assert.match(job[1], /run: node scripts\/scale-tests\.mjs\n/);
  for (const t of SCALE_TESTS) assert.match(job[1], new RegExp(`\\n      ${t.env}: "1"\\n`));
  assert.doesNotMatch(job[1], /continue-on-error|if: /);
});

test("C-6: the scale run fails when its test skips, fails, or is not found; passes only on a real ok line", () => {
  const ok = { status: 0 };
  const name = "100,000 files: finishes, bounded, statuses honest";
  const tap = (line, skipped = 0) => `TAP version 13\n${line}\n1..1\n# tests 1\n# pass 1\n# fail 0\n# skipped ${skipped}\n# todo 0\n`;
  assert.deepEqual(problems(ok, tap(`    ok 1 - ${name}`), name), []);
  // What node prints when the describe around it skips and the name filter leaves nothing: the file passes, alone.
  assert.deepEqual(problems(ok, tap("ok 1 - test/blackbox/resources.test.mjs"), name), ["the test did not run"]);
  assert.deepEqual(problems(ok, tap(`ok 1 - ${name} # SKIP set PHISC_BLACKBOX_BIG=1`, 1), name), ["the test reported # SKIP set PHISC_BLACKBOX_BIG=1", "skipped 1"]);
  assert.deepEqual(problems({ status: 1 }, tap(`not ok 1 - ${name}`), name), ["exit 1", "the test failed"]);
});

// Each database test file with no initdb on PATH (an empty folder as PATH), only the new check selected.
const DB_FILES = ["test/inspector-catalog.test.mjs", "test/inspector-proofs.test.mjs", "test/setup-sql.test.mjs"];
const noPg = (file, extra) => {
  const path = mkdtempSync(join(tmpdir(), "custosa-nopg-"));
  try {
    return spawnSync(process.execPath, ["--import", "./test/tmp-sandbox.mjs", "--test", "--test-reporter=tap", file], {
      cwd: CLI, encoding: "utf8", timeout: 240_000, env: { ...ENV, PATH: path, ...extra },
    });
  } finally { rmSync(path, { recursive: true, force: true }); }
};

for (const file of DB_FILES) {
  test(`C-11: ${file} fails, naming initdb, when Postgres is not on PATH`, () => {
    const r = noPg(file, { CUSTOSA_TEST_NO_POSTGRES: "" });
    assert.notEqual(r.status, 0, r.stdout);
    assert.match(r.stdout, /^not ok \d+ - Postgres is there for the database tests$/m, r.stdout);
    assert.match(r.stdout, /initdb is not on PATH/);
    assert.match(r.stdout, /CUSTOSA_TEST_NO_POSTGRES=1/);
    assert.match(r.stdout, /^# fail 1$/m, r.stdout);
  });

  test(`C-11: ${file} skips its database tests, with the reason and no failure, under CUSTOSA_TEST_NO_POSTGRES=1`, () => {
    const r = noPg(file, { CUSTOSA_TEST_NO_POSTGRES: "1" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /# SKIP initdb is not on PATH/);
    assert.match(r.stdout, /^# fail 0$/m);
  });
}
