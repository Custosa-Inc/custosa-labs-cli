/* T29 CN14b (P3 review T29-P3-C1465 low 1): on a multi-root answer ({results: [{root, response}]}) there is no
 * top-level next_step, so each long root's summary points to its own: results[i].response.next_step, with i the
 * root's index in results. A one-root answer keeps CN14's pointer. Built from core's own check answer (P3's probe
 * used check-done.json; since T29-P1-C943 it is the findings database's answer, fixtures/cn14); no service is called. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { NEXT_STEP_POINTER, summaryText, textFor } from "../lib/inspector/server.mjs";

const PAGE = JSON.parse(readFileSync(new URL("./fixtures/cn14/check-answer-fdb.json", import.meta.url), "utf8"));
const SHORT = "Answer the open questions, then call check_schema again.";
const multi = (roots) => ({ results: roots.map((response, i) => ({ root: i, nested: i ? `packages/app${i}` : null, response })) });

test("CN14b: the C1465 probe (two long roots) points each root to results[i].response.next_step, never a top-level one", () => {
  const answer = multi([structuredClone(PAGE), structuredClone(PAGE)]);
  assert.equal(answer.next_step, undefined);
  const summary = summaryText(answer);
  assert.ok(!summary.includes(PAGE.next_step), "the long next_step is pointed to, not copied");
  assert.ok(!summary.includes(NEXT_STEP_POINTER), summary);
  assert.doesNotMatch(summary, /read next_step in this response/, summary);
  const lines = summary.split("\n");
  for (const i of [0, 1]) {
    const pointer = `Next step: read results[${i}].response.next_step in this response, whole, before the next call.`;
    assert.equal(lines.filter((l) => l === pointer).length, 1, `${pointer}\n${summary}`);
  }
  // each pointer sits in its own root's lines: root 0's before root 1's heading
  assert.ok(summary.indexOf("results[0].response.next_step") < summary.indexOf("Root 1 (packages/app1)"), summary);
  assert.ok(summary.indexOf("results[1].response.next_step") > summary.indexOf("Root 1 (packages/app1)"), summary);
  // the text a client reads carries the same pointers, and the field each names is the long next_step
  const text = textFor(answer);
  for (const i of [0, 1]) {
    assert.ok(text.includes(`results[${i}].response.next_step`), text.slice(0, 2000));
    assert.equal(answer.results[i].response.next_step, PAGE.next_step);
  }
});

test("CN14b: a short next_step on a root is still copied, and the index is the root's place in results", () => {
  const answer = multi([{ ...structuredClone(PAGE), next_step: SHORT }, structuredClone(PAGE), structuredClone(PAGE)]);
  const summary = summaryText(answer);
  assert.ok(summary.includes(`Next step: ${SHORT}`), summary);
  assert.doesNotMatch(summary, /results\[0\]\.response\.next_step/, summary);
  assert.match(summary, /read results\[1\]\.response\.next_step/);
  assert.match(summary, /read results\[2\]\.response\.next_step/);
});

test("CN14b: a one-root answer keeps CN14's pointer to the top-level next_step", () => {
  const summary = summaryText(structuredClone(PAGE));
  assert.ok(summary.includes(NEXT_STEP_POINTER), summary);
  assert.doesNotMatch(summary, /results\[/, summary);
});
