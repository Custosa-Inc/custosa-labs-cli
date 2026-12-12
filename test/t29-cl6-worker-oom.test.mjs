// T29 CL6 slice 3 (P2, C1136 low 1): the path the heap cap is for, pinned. A rule worker that runs out of heap in the
// middle of a file ends as a crash (the file is rule_error, never a pass), and the next file runs clean in a fresh
// worker. And a file whose one rule matches more than a spread can hold (about 120,000 arguments) is gathered without
// a stack overflow on the main thread, which used to throw from the worker's message listener and end the process.
// The matches are what fill the heap here: ast-grep's parse trees are native memory, outside the V8 cap (C1136).
import { test } from "node:test";
import assert from "node:assert/strict";
import { MatchWorker } from "../lib/inspector/rules.mjs";

const KEY = Buffer.from("0123456789abcdef0123456789abcdef");
// A rule that matches every identifier: four per line below.
const EVERY_ID = { id: "ai-trace-redaction.javascript-generic.every-id", practice_id: "ai-trace-redaction", kind: "evidence",
  rule: { kind: "identifier" } };
const big = (lines) => Array.from({ length: lines }, (_, i) => `const v${i} = a${i} + b${i} + c${i};`).join("\n") + "\n";
const job = (text, path = "src/big.js") => ({ path, lang: "javascript", text, ruleIds: [EVERY_ID.id], softMs: 60_000 });

test("a rule worker out of heap mid-file is a crash, and the next file runs clean in a fresh worker", { timeout: 180_000 }, async () => {
  const pool = new MatchWorker([EVERY_ID], KEY, undefined, true, null, 24);
  try {
    const first = await pool.run(job(big(40_000)), 120_000);
    assert.equal(first.crashed, true, "past its 24 MB cap the thread ends: rule_error, never a clean file");
    assert.equal(first.done, null);
    const next = await pool.run(job("const a = b;\n", "src/small.js"), 60_000);
    assert.ok(next.done && !next.crashed && !next.killed, "the next file gets a fresh worker");
    assert.equal(next.found.length, 2);
  } finally {
    await pool.close();
  }
});

test("a file with 160,000 matches of one rule is gathered whole, without a stack overflow", { timeout: 180_000 }, async () => {
  const pool = new MatchWorker([EVERY_ID], KEY);
  try {
    const r = await pool.run(job(big(40_000)), 150_000);
    assert.ok(r.done && !r.crashed && !r.killed, JSON.stringify({ crashed: r.crashed, killed: r.killed }));
    assert.equal(r.found.length, 160_000);
  } finally {
    await pool.close();
  }
});
