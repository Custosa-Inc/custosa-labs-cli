/* T29 FO1 (T29-P1-C1009): the fan-out through the findings tools. answer_findings takes fan_out (plan, status, merge
 * or {look}) in place of answers, read_findings and answer_findings take a helper's slice {id, nonce}, and the reply
 * text shows the slices, the look nonce and the merge. The shapes match core's request.schema. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import AjvModule from "ajv";
import Ajv2020Module from "ajv/dist/2020.js";
import { findingsText } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { validateResponse } from "../lib/inspector/schema.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
const schemaOf = (name) => tool.TOOLS.find((t) => t.name === name).inputSchema;
const valid = (name) => new Ajv({ strict: true }).compile(schemaOf(name));
const SLICE = { id: "s004", nonce: "abcdefghijklmnopqrstuvwx" };
const SID = "ps_0123456789abcdefghijkl";

test("answer_findings takes fan_out in place of answers, and a slice with answers", () => {
  const ok = valid("answer_findings");
  for (const fan of ["plan", "status", "merge", { look: "s004" }]) assert.ok(ok({ session: SID, fan_out: fan }), JSON.stringify(fan));
  assert.ok(ok({ session: SID, fan_out: "plan", offset: 30 }));
  assert.ok(ok({ session: SID, answers: [{ id: "rls-enabled@public.a", outcome: "problem" }], slice: SLICE }));
  assert.ok(!ok({ session: SID, fan_out: "split" }));
  assert.ok(!ok({ session: SID, fan_out: { look: "4" } }));
  assert.ok(!ok({ session: SID, answers: [{ id: "x@y", outcome: "problem" }], slice: { id: "s004" } }));
  assert.ok(!ok({ session: SID, answers: [{ id: "x@y", outcome: "problem" }], slice: { id: "s004", nonce: "short" } }));
});

test("read_findings takes a slice with ids, unanswered or one detail id", () => {
  const ok = valid("read_findings");
  assert.ok(ok({ session: SID, unanswered: 25, slice: SLICE }));
  assert.ok(ok({ session: SID, detail: "rls-enabled@public.a", offset: 4, slice: SLICE }));
  assert.equal(tool.wrongToolProblem("read_findings", { session: SID, detail: ["a@b", "c@d"], slice: SLICE }),
    "In a slice, detail takes one id at a time. Send one id and call read_findings again.");
});

test("answer_findings refuses answers with fan_out, neither, an offset off a list, and a slice with fan_out", () => {
  const p = (args) => tool.wrongToolProblem("answer_findings", { session: SID, ...args });
  assert.match(p({ fan_out: "plan", answers: [] }), /exactly one of answers or fan_out/);
  assert.match(p({}), /exactly one of answers or fan_out/);
  assert.match(p({ fan_out: "merge", offset: 3 }), /offset pages a fan_out plan or status list only/);
  assert.match(p({ fan_out: "plan", slice: SLICE }), /fan_out is the coordinator's/);
  assert.equal(p({ fan_out: "status", offset: 3 }), null);
  assert.equal(p({ answers: [{ id: "a@b", outcome: "problem" }], slice: SLICE }), null);
});

test("the request carries fan_out, offset and slice as core reads them", () => {
  assert.deepEqual(tool.findingsArgs("answer_findings", { session: SID, fan_out: "plan", offset: 10 }),
    { goal: "check", session: SID, fan_out: "plan", offset: 10 });
  assert.deepEqual(tool.findingsArgs("answer_findings", { session: SID, fan_out: { look: "s001" } }),
    { goal: "check", session: SID, fan_out: { look: "s001" } });
  const sent = tool.findingsArgs("answer_findings", { session: SID, slice: SLICE,
    answers: [{ id: "a@b", outcome: "ok", second_look: { agree: true, reason: "my own words" } }] });
  assert.deepEqual(sent.slice, SLICE);
  assert.equal(sent.answer[0].second_look.reason, tool.SECOND_LOOK_SENT_REASON, "a look's reason stays here");
  assert.deepEqual(tool.findingsArgs("read_findings", { session: SID, unanswered: 5, slice: SLICE }),
    { goal: "check", session: SID, read: { unanswered: 5 }, slice: SLICE });
});

const LEDGER = { records: 3, answered: 0, unanswered: 3, problems: 0, ok: 0, not_applicable: 0, nothing_found: 0, open: 3, done: false };
const fanOut = (extra) => ({ op: "fan_out", goal: "check", session: SID, is_fetch_only: false, charged_units: 0,
  next_step: "Give each slice to one helper.", correlation_id: "c-1", ledger: LEDGER, ...extra });

test("a plan reply fits core's response schema and its text lists each slice with its nonce", () => {
  const body = fanOut({ slices: [{ id: "s000", practice_id: "rls-enabled", bucket: "object", records: 3, writer_nonce: SLICE.nonce }],
    slices_total: 2, next_offset: 1 });
  const bad = validateResponse(body);
  assert.equal(bad, null, JSON.stringify(bad));
  const text = findingsText(body);
  assert.match(text, /^slices: 1 of 2$/m);
  assert.ok(text.includes(SLICE.nonce));
  assert.match(text, /^next_offset: 1$/m);
});

test("a look and a merge reply read plainly", () => {
  const look = fanOut({ slice: "s003", nonce: SLICE.nonce });
  assert.equal(validateResponse(look), null);
  assert.match(findingsText(look), new RegExp(`^look nonce for slice s003: ${SLICE.nonce}$`, "m"));
  const merged = fanOut({ answered: 3, concerns: [{ about: "app/a.ts", key: "a".repeat(16), sources: [{ slice: "s000", by: "n-0123456789ab" }] }] });
  assert.equal(validateResponse(merged), null);
  assert.match(findingsText(merged), /^merged answers: 3$/m);
  assert.match(findingsText(merged), /^concern: /m);
});

// --- core's request schema ------------------------------------------------------------------------------------------
const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = CORE_DIR && join(CORE_DIR, "request.schema.json"); // unset: "", never a file in the working folder

test("each fan_out and slice request the tool builds fits core's request.schema.json",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    const sent = [
      tool.findingsArgs("answer_findings", { session: SID, fan_out: "plan", offset: 10 }),
      tool.findingsArgs("answer_findings", { session: SID, fan_out: "merge" }),
      tool.findingsArgs("answer_findings", { session: SID, fan_out: { look: "s001" } }),
      tool.findingsArgs("answer_findings", { session: SID, slice: SLICE, answers: [{ id: "rls-enabled@public.a", outcome: "problem" }] }),
      tool.findingsArgs("read_findings", { session: SID, unanswered: 5, slice: SLICE }),
      tool.findingsArgs("read_findings", { session: SID, detail: "rls-enabled@public.a", offset: 2, slice: SLICE }),
    ];
    for (const body of sent) assert.ok(fits(body), `${JSON.stringify(body)}: ${JSON.stringify(fits.errors?.slice(0, 2))}`);
    assert.ok(!fits({ goal: "check", session: SID, fan_out: "split" }));
    assert.ok(!fits({ goal: "check", session: SID, fan_out: "plan", answer: [{ id: "a@b", outcome: "problem" }] }));
  });

test("a slice nonce is exactly the 24 characters core mints, on both tools (C1719 low 2)", () => {
  // The pattern took 16 to 64 characters, so a secret-shaped value of that length passed and was sent to core.
  for (const name of ["answer_findings", "read_findings"]) {
    const ok = valid(name);
    const body = (nonce) => (name === "read_findings"
      ? { session: SID, unanswered: 5, slice: { id: "s004", nonce } }
      : { session: SID, answers: [{ id: "x@y", outcome: "problem" }], slice: { id: "s004", nonce } });
    assert.ok(ok(body("a".repeat(24))), name);
    for (const wrong of ["a".repeat(23), "a".repeat(25), "a".repeat(16), "sk_live_" + "a".repeat(24)]) {
      assert.ok(!ok(body(wrong)), `${name} ${wrong}`);
    }
  }
});
