/* T29-P1-C1141 (round 5, P5 C381): on a big app the saved report ran out of the call's time. invinceible's export
 * was 2,238 lines in about 540 ranges, and the report read the ranges one at a time: at a mean 751 ms a read, 1,399
 * lines were in when CALL_BUDGET_MS (290 s) ran out, so no report was written.
 * The report now reads a list's ranges a few at a time (RANGE_READS_AT_ONCE), with starts spaced to stay well under
 * core's limits (RANGE_READS_PER_SECOND; app/limits.py: 600 a minute per identity, 16 light calls at once), keeps
 * their order, and says so when the call's time runs out.
 * Stub evaluator (each range read answers late, as a real one does) and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as TOOL from "../lib/inspector/tool.mjs";
const { makeRunCheck, CALL_BUDGET_MS, RANGE_READS_AT_ONCE, RANGE_READS_PER_SECOND } = TOOL;
import { writeToken } from "../lib/inspector/auth.mjs";
import { stub } from "./stub-evaluator.mjs";
import { localDirOf } from "../lib/inspector/localstate.mjs";

const TOKEN = `phisc_${"t".repeat(43)}`;
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const clone = (x) => JSON.parse(JSON.stringify(x));
const listOf = (k) => JSON.parse(k)[0].list;
const reportsOf = (root) => join(localDirOf(root), "reports");
const listed = (root) => (existsSync(reportsOf(root)) ? readdirSync(reportsOf(root)).sort() : []);

// copy k of an object id: a practice-wide id (no @) gets an object, so it still reads as practice@object
const copyId = (id, k) => (id.includes("@") ? `${id}_${k}` : `${id}@copy_${k}`);

/* The fixture's 34 export lines copied `copies` times (copy k's object ids end in _<k>, copyId), served in ranges of `per`
 * lines. -> { page, byPractice, ranges: [{select, results}], lines } */
function big(copies, per) {
  const reads = Object.entries(FIXTURE.reads);
  const base = reads.filter(([k]) => listOf(k).startsWith("export#")).flatMap(([, v]) => v.results);
  const lines = [];
  for (let k = 0; k < copies; k += 1) {
    for (const r of base) {
      const c = clone(r);
      c.detail.object_id = copyId(r.detail.object_id, k);
      c.finding = copyId(r.finding, k);   // each copy is its own finding, as core's records are (C1934 low 1)
      if (c.detail.decision?.object_id) c.detail.decision.object_id = copyId(r.detail.decision.object_id, k);
      lines.push(c);
    }
  }
  const ranges = [];
  for (let a = 0; a < lines.length; a += per) {
    const b = Math.min(a + per, lines.length);
    ranges.push({ select: { list: `export#${a}-${b - 1}` }, results: lines.slice(a, b) });
  }
  const page = clone(FIXTURE.page);
  const byState = page.index.result_counts.by_state;
  for (const s of Object.keys(byState)) byState[s] *= copies;
  const byPractice = reads.find(([k]) => listOf(k) === "readiness.by_practice")[1];
  return { page, byPractice, ranges, base, lines };
}

/* The evaluator: the evaluation answers at once, a range read after `delay(i)` ms. `seen` counts reads in flight. */
function evaluator({ page, byPractice, ranges }, delay, seen = { now: 0, most: 0 }) {
  const index = new Map(ranges.map((r, i) => [r.select.list, i]));
  return (call) => {
    const b = call.body;
    if (!b.select) return { status: 200, json: page };
    const reply = (got) => ({ status: 200, json: { goal: b.goal, session: page.session, part: "detail", select: b.select, ...got,
      is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } });
    if (b.select.list === "readiness.by_practice") return reply({ matched: byPractice.matched, results: byPractice.results });
    if (b.select.list === "export") {
      return reply({ matched: ranges.reduce((n, r) => n + r.results.length, 0),
        sub_index: ranges.map((r) => ({ select: r.select, entries: r.results.length })) });
    }
    const i = index.get(b.select.list);
    if (i === undefined) return reply({ matched: 0, results: [] });
    seen.now += 1;
    seen.most = Math.max(seen.most, seen.now);
    return new Promise((ok) => setTimeout(() => { seen.now -= 1; ok(reply({ matched: ranges[i].results.length, results: ranges[i].results })); }, delay(i)));
  };
}

/* One check with report: true on the real clock, a call budget of `budgetMs`. The evaluation's own floor
 * (client.mjs MIN_SEND_MS, 90 s left before it is sent) is not what this file tests: the client's clock reads 1,000 s
 * early until the evaluation has reached the stub, so a budget of seconds still sends it. The reads after it run on the
 * real clock against the call's real deadline. */
async function run(handler, { budgetMs, pace = undefined } = {}) {
  const root = temp("custosa-c1141-");
  const configDir = join(temp("custosa-c1141-cfg-"), "custosa");
  let evaluated = false;
  const s = await stub((call, n) => { if (!call.body?.select) evaluated = true; return handler(call, n); });
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  // stateEnv {}: CI runners set CI, and in CI no report is written
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {}, now: Date.now, callBudgetMs: budgetMs,
    ...(pace ? { rangePace: pace } : {}),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }),
    clientOptions: { sleep: async () => {}, now: () => Date.now() - (evaluated ? 0 : 1_000_000) },
    environmentFor: () => ({ environment: { value: "unknown", source: "setup" }, note: null }),
    build: async () => ({ notes: [], documents: [{ project: 0, label: "", nested: false, other: false, skipped: false,
      root_id: "0".repeat(64), abs: root, document: { session: null } }] }) });
  try {
    const out = await runCheck({ goal: "check", report: true }, { roots: [root] });
    return { out, root, calls: s.calls };
  } finally {
    await s.close();
  }
}

const noteOf = (out, start) => out.local_notes.find((n) => n.startsWith(start));

test("C1141 red: 2,108 lines in 422 ranges, each read 40 ms late, within a 12 s call: the report is written whole", async () => {
  const data = big(62, 5);
  assert.ok(data.lines.length >= 2000 && data.ranges.length === 422);
  const seen = { now: 0, most: 0 };
  const { out, root, calls } = await run(evaluator(data, () => 40, seen), { budgetMs: 12_000, pace: { atOnce: 4, perSecond: 1_000 } });
  assert.ok(noteOf(out, "report_written:"), JSON.stringify(out.local_notes));   // one at a time: about 17 s, so none
  assert.equal(calls.filter((c) => /^export#/.test(c.body?.select?.list ?? "")).length, 422);
  assert.ok(seen.most > 1 && seen.most <= 4, `reads in flight at most: ${seen.most}`);
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  for (const r of data.lines) assert.ok(text.includes(`\`${r.detail.object_id}\``), r.detail.object_id);
});

test("ranges that answer out of order are kept in the list's order", async () => {
  const data = big(8, 5);
  // within every four ranges started together the last answers first
  const { out, root } = await run(evaluator(data, (i) => 40 - (i % 4) * 10), { budgetMs: 60_000, pace: { atOnce: 4, perSecond: 1_000 } });
  assert.ok(noteOf(out, "report_written:"), JSON.stringify(out.local_notes));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  for (const r of data.base) {   // the report lists one practice's lines of one state in record order
    const at = [...Array(8).keys()].map((k) => text.indexOf(`\`${copyId(r.detail.object_id, k)}\``));
    assert.ok(at.every((p) => p >= 0), r.detail.object_id);
    assert.deepEqual(at, [...at].sort((a, b) => a - b), r.detail.object_id);
  }
});

test("a record still too slow for the call is not written, and the note says the call's time ran out", async () => {
  const data = big(62, 5);
  const { out, root } = await run(evaluator(data, () => 40), { budgetMs: 3_000, pace: { atOnce: 1, perSecond: 1_000 } });
  assert.deepEqual(listed(root), []);
  const note = noteOf(out, "report_not_written:");
  assert.ok(note && note.includes("ran out of this call's time"), JSON.stringify(out.local_notes));
});

test("the pace stays well inside core's limits and fits invinceible's record in the call", () => {
  // app/limits.py: 600 requests a minute per identity, 16 light calls at once per account. Two reports at once on one
  // token keep a fifth of the minute and most of the places for the assistant's own calls (T29-P2-C1934 low 2).
  assert.ok(RANGE_READS_AT_ONCE >= 2 && RANGE_READS_AT_ONCE <= 16 / 4);
  assert.ok(2 * RANGE_READS_PER_SECOND * 60 <= 600 * 0.8);
  // invinceible (C381): about 540 range reads, after an evaluation that took about 40 s. T29-P2-C1934 med 1: reads in
  // flight at once run about one after another in core, so no share of a read's time is counted off for the pool.
  // The pace alone must fit, and so must a mean read of up to 300 ms run strictly one after another: core builds only
  // a range's own lines now, which P2 timed at 31 to 40 ms a read at 2,238 lines; the rest is the round trip.
  const reads = 540, budget = CALL_BUDGET_MS - 30_000 - 40_000;
  assert.ok((reads / RANGE_READS_PER_SECOND) * 1000 < budget, `${reads / RANGE_READS_PER_SECOND} s`);
  assert.ok(reads * 300 < budget, `${reads * 300} ms`);
});

test("an export whose ranges answer the same line twice is not written as the record", async () => {
  // T29-P2-C1934 low 1: only the line count was checked, so a range that answered another range's lines, same count,
  // gave a written report with 5 lines missing and 5 doubled. A repeated finding id refuses the record.
  const { collectRecord } = await import("../lib/inspector/report.mjs");
  const line = (i) => ({ finding: `f${i}`, practice_id: "rls-enabled", object: `t${i}`, state: "fail", severity: "high",
    detail: { evidence: `e${i}` } });
  const answer = { session: "s1", index: { result_counts: { by_state: { fail: 10 } } } };
  const read = (lines) => async (select) => (select.list === "export" ? lines : []);
  const whole = Array.from({ length: 10 }, (_, i) => line(i));
  const good = await collectRecord(read(whole), answer);
  assert.equal(good.results.length, 10);
  const doubled = [...whole.slice(0, 5), ...whole.slice(0, 5)];
  const got = await collectRecord(read(doubled), answer);
  assert.ok(got && typeof got.why === "string" && !got.results, JSON.stringify(got));
});
