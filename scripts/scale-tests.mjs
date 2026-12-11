#!/usr/bin/env node
/* The two 100,000-file tests. npm test and test:blackbox skip them for time, unless their variable is set. CI's scale
 * job runs this file (T29 C-6: before it, nothing ever set the variables, so both were skipped everywhere).
 *
 * Each runs on its own with its variable set, and must pass at least one test with none skipped: a renamed test or a
 * changed skip check fails here instead of passing with nothing run.
 *
 *   node scripts/scale-tests.mjs     exit 1 if either run fails, skips, or runs nothing; both always run */
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export const SCALE_TESTS = [
  { env: "CUSTOSA_TEST_100K", args: ["--import", "./test/tmp-sandbox.mjs"], file: "test/inspector-files.test.mjs",
    name: "truncation: a real 100k-file tree with the default limit" },
  { env: "PHISC_BLACKBOX_BIG", args: [], file: "test/blackbox/resources.test.mjs",
    name: "100,000 files: finishes, bounded, statuses honest" },
];
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Problems as text, none when the named test really ran and passed. The TAP must hold its own "ok" line with no
// directive: the summary counts alone are not enough, since node counts the file itself as one passing test even
// when a skipped describe around the named test leaves nothing to run.
export function problems(r, tap, name) {
  const count = (k) => Number((new RegExp(`^# ${k} (\\d+)$`, "m").exec(tap) || [])[1] ?? NaN);
  const out = [];
  if (r.status !== 0) out.push(`exit ${r.status ?? r.signal}`);
  const line = new RegExp(`^ *(not ok|ok) \\d+ - ${escape(name)}( # .*)?$`, "m").exec(tap);
  if (!line) out.push("the test did not run");
  else if (line[1] !== "ok") out.push("the test failed");
  else if (line[2]) out.push(`the test reported${line[2]}`);
  for (const k of ["fail", "cancelled", "skipped", "todo"]) if (count(k) > 0) out.push(`${k} ${count(k)}`);
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { NODE_TEST_CONTEXT, ...env } = process.env;
  let failed = false;
  for (const t of SCALE_TESTS) {
    const r = spawnSync(process.execPath, [...t.args, "--test", "--test-reporter=tap", `--test-name-pattern=^${escape(t.name)}$`, t.file],
      { cwd: CLI, encoding: "utf8", env: { ...env, [t.env]: "1" }, maxBuffer: 64 * 1024 * 1024 });
    process.stdout.write(r.stdout); process.stderr.write(r.stderr);
    const p = problems(r, r.stdout, t.name);
    console.log(p.length ? `::error title=Scale test did not run::${t.file} with ${t.env}=1: ${p.join(", ")}` : `${t.file} with ${t.env}=1: ran and passed`);
    if (p.length) failed = true;
  }
  process.exit(failed ? 1 : 0);
}
