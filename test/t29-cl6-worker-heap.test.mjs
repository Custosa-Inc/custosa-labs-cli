// T29 CL6 slice 1 (P2, C1049, C1051): every rule thread runs with a V8 heap cap, so a runaway file or rule set stops
// its own thread instead of growing until the whole process dies. Node's default old generation for a worker is about
// 2 GB here, and runRules starts up to 4. The cap is 512 MB: the rule loader needs under 128 MB on the shipped 1,664
// rules, and a rule worker between 64 and 128 MB on the largest corpus app (C1051). A thread past its cap ends with
// ERR_WORKER_OUT_OF_MEMORY, which the pool already reads as a crash: the file is rule_error, never a pass.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { MatchWorker, loadRules, loadRulesInThread } from "../lib/inspector/rules.mjs";

const RULES = fileURLToPath(new URL("./fixtures/rules/", import.meta.url));
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");
const CAP_MB = 512;
const slim = ({ id, practice_id, kind, rule, control }) => ({ id, practice_id, kind, rule, control });
const jsRules = () => loadRules(RULES).filter((r) => r.language === "javascript");

test("a rule worker's thread runs with a 512 MB old-generation cap, and still matches", async () => {
  const rules = jsRules();
  const pool = new MatchWorker(rules.map(slim), KEY);
  try {
    await pool.ensure();
    assert.equal(pool.worker.resourceLimits.maxOldGenerationSizeMb, CAP_MB);
    const text = "app.post('/x', (req, res) => { console.log(req.body.ssn); res.send(1); });\n";
    const r = await pool.run({ path: "src/client.js", lang: "javascript", text, ruleIds: rules.map((x) => x.id), softMs: 20000 }, 30000);
    assert.ok(r.done && !r.killed && !r.crashed, "the capped worker ran the file to the end");
  } finally {
    assert.equal(await pool.close(), true);
  }
});

test("the rule loader's thread runs with the same cap, and loads the same rules", async () => {
  const dir = mkdtempSync(join(tmpdir(), "custosa-cl6-"));
  cpSync(RULES, join(dir, "rules"), { recursive: true });
  const manifest = JSON.stringify({ ruleset_id: "2026-01-01.deadbeef" });
  writeFileSync(join(dir, "manifest.json"), manifest);
  const { result, worker } = loadRulesInThread(dir, manifest);
  const limits = await new Promise((resolve) => worker.once("online", () => resolve(worker.resourceLimits)));
  assert.equal(limits.maxOldGenerationSizeMb, CAP_MB);
  assert.deepEqual(await result, loadRules(RULES));
});

test("a rule worker whose cap is too small to start fails its start, so no file runs clean", async () => {
  const rules = jsRules();
  const pool = new MatchWorker(rules.map(slim), KEY, undefined, true, null, 4);
  try {
    await assert.rejects(pool.ensure());
    assert.equal(pool.worker, null);
  } finally {
    await pool.close();
  }
});
