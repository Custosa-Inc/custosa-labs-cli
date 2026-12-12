// T29 tracker H4 (P3 C1115): core refuses a bad verdict or concern alone, in verdicts_refused or concerns_refused, and
// takes the rest. The summary the assistant reads names each refused one by index, field and reason, so it fixes that
// item alone instead of sending the whole call again.
import { test } from "node:test";
import assert from "node:assert/strict";
import { EVALUATE_OK } from "./stub-evaluator.mjs";

test("the summary names each verdict and concern refused alone, by index, field and reason, with the values it takes", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  const text = textFor({ ...EVALUATE_OK,
    verdicts_refused: [{ i: 1, reason: "bad_state", at: "/verdicts/1/state", allowed: ["pass", "fail"] },
      { i: 4, reason: "bad_item", at: "/verdicts/4" }],
    concerns_refused: [{ i: 0, reason: "bad_category", at: "/concerns/0/category" }] }, { full: false });
  assert.match(text, /Verdicts: 2 refused alone \(verdicts_refused\), the others were taken: verdicts\[1\]\.state \(bad_state; it takes pass, fail\), verdicts\[4\] \(bad_item\)\. Fix those and send only them again\./);
  assert.match(text, /Concerns: 1 refused alone \(concerns_refused\), the others were taken: concerns\[0\]\.category \(bad_category\)\. Fix those and send only them again\./);
});

test("a response with nothing refused says nothing about refused verdicts or concerns", async () => {
  const { textFor } = await import("../lib/inspector/server.mjs");
  const text = textFor({ ...EVALUATE_OK }, { full: false });
  assert.doesNotMatch(text, /refused alone/);
});
