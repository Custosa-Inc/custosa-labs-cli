/* T29-P1-C664 (engineering review B4): a rule that throws on a file is recorded, and the file's later rules still run.
 * The file stays rule_error (not analysed, the rules collector truncated with internal_error), exactly as before, so
 * the failed rule's practice is never read as checked. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { parseSync } from "../lib/inspector/parse.mjs";
import { matchRoot, runJob } from "../lib/inspector/rules-worker.mjs";
import { fileReason, loadRules, runRules } from "../lib/inspector/rules.mjs";

const RULES = fileURLToPath(new URL("./fixtures/rules/", import.meta.url));
const KEY = Buffer.from("0123456789abcdef0123456789abcdef");
const CLIENT = `function show(record) {\n  console.log(record.patient);\n  localStorage.setItem("p", record.patient);\n}\n`;

const setUp = () => {
  const consolePhi = loadRules(RULES).find((r) => r.id.endsWith("console-phi"));
  // A rule of another practice that throws when it is run (an unknown node kind).
  const boom = { ...consolePhi, id: "no-phi-in-logs.javascript-generic.boom", practice_id: "no-phi-in-logs", rule: { kind: "not_a_kind" } };
  return { consolePhi, boom };
};

test("C664 red 1: a rule after one that throws still runs and its finding is kept (matchRoot, factor off and on)", () => {
  const { consolePhi, boom } = setUp();
  for (const factor of [false, true]) {
    const posted = [];
    const out = matchRoot(parseSync("javascript", CLIENT).root(), "src/client.js", "javascript", [boom, consolePhi], KEY,
      { started: Date.now(), softMs: 60_000, post: (found) => posted.push(...found), text: CLIENT, factor });
    assert.deepEqual(out, { late: false, ruleError: true }, `factor ${factor}`);
    assert.deepEqual(posted.map((m) => [m.rule_id, m.kind, m.line_start]), [[consolePhi.id, "violation", 2]], `factor ${factor}`);
  }
});

test("C664 red 1: runJob reports the rule error and sends the later rule's matches", () => {
  const { consolePhi, boom } = setUp();
  const sent = [];
  const done = runJob({ path: "src/client.js", lang: "javascript", text: CLIENT, softMs: 60_000 },
    { rules: [boom, consolePhi], key: KEY, send: (m) => sent.push(m), clock: Date.now });
  assert.deepEqual(done, { type: "done", parseError: false, recovered: false, late: false, ruleError: true });
  assert.deepEqual(sent.flatMap((m) => m.matches).map((m) => m.rule_id), [consolePhi.id]);
});

test("C664 red 1 and 2: through runRules the later rule's violation is kept, and the file stays rule_error", async () => {
  const { consolePhi, boom } = setUp();
  const res = await runRules([boom, consolePhi], [{ path: "src/client.js", text: CLIENT }], { key: KEY, frameworks: [] });
  assert.deepEqual(res.matches.map((m) => [m.rule_id, m.kind, m.line_start]), [[consolePhi.id, "violation", 2]]);
  // red 2: the rule that threw leaves the file unread, never analysed, so neither practice can pass on it.
  assert.deepEqual(res.notAnalyzed, [{ path: "src/client.js", reason: "rule_error" }]);
  assert.equal(res.analyzed, 0);
  assert.deepEqual(res.analyzedPaths, []);
  assert.equal(res.status, "truncated");
  assert.equal(res.reason, "internal_error");
  // The rule that threw is never counted as run; the one that found something is.
  assert.equal(res.count, 1);
});

test("C664: a later rule's evidence is still dropped on a rule_error file, as for every not-analysed file", async () => {
  const { consolePhi, boom } = setUp();
  const evidence = { ...consolePhi, id: "ai-trace-redaction.javascript-generic.ev", kind: "evidence", rule: { pattern: "localStorage.setItem($K, $V)" } };
  const res = await runRules([boom, evidence, consolePhi], [{ path: "src/client.js", text: CLIENT }], { key: KEY, frameworks: [] });
  assert.deepEqual(res.matches.map((m) => [m.rule_id.split(".").pop(), m.kind]), [["console-phi", "violation"]]);
  assert.deepEqual(res.notAnalyzed, [{ path: "src/client.js", reason: "rule_error" }]);
});

test("C664: with no rule error, the result is as before", () => {
  const { consolePhi } = setUp();
  const posted = [];
  const out = matchRoot(parseSync("javascript", CLIENT).root(), "src/client.js", "javascript", [consolePhi], KEY,
    { started: Date.now(), softMs: 60_000, post: (found) => posted.push(...found) });
  assert.deepEqual(out, { late: false, ruleError: false });
  assert.equal(posted.length, 1);
});

test("C664: a rule error followed by running late reports both, and the file is rule_error, as when the loop stopped", () => {
  const { consolePhi, boom } = setUp();
  // Each clock read is 20 ms on: the check before the first rule passes, the one before the second finds the file late.
  let t = -20;
  const posted = [];
  const out = matchRoot(parseSync("javascript", CLIENT).root(), "src/client.js", "javascript", [boom, consolePhi], KEY,
    { started: 0, softMs: 10, clock: () => (t += 20), post: (found) => posted.push(...found) });
  assert.deepEqual(out, { late: true, ruleError: true });
  assert.deepEqual(posted, []);
  assert.equal(fileReason({ found: [], done: { type: "done", parseError: false, recovered: false, ...out }, killed: false, crashed: false }), "rule_error");
});

test("C664: fileReason keeps every other mapping as before", () => {
  const done = (o) => ({ found: [], done: { type: "done", parseError: false, recovered: false, late: false, ruleError: false, ...o }, killed: false, crashed: false });
  assert.equal(fileReason(done({})), null);
  assert.equal(fileReason(done({ late: true })), "time_limit");
  assert.equal(fileReason(done({ ruleError: true })), "rule_error");
  assert.equal(fileReason(done({ parseError: true })), "parse_error");
  assert.equal(fileReason(done({ recovered: true })), "parse_error");
  assert.equal(fileReason({ found: [], done: null, killed: true, crashed: false }), "time_limit");
  assert.equal(fileReason({ found: [], done: null, killed: false, crashed: true }), "rule_error");
});
