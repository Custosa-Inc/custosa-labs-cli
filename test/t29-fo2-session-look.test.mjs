/* T29 FO2 (T29-P2-C2055, T29-P1-C1195): with no fan-out, an answer that needs a second look waits, and counts only once a
 * look sent under a look batch's nonce agrees. answer_findings takes fan_out {look: "session"}, a slice id may be a look
 * batch's (l and digits), a list of details is read under it, and every reply says how many answers wait.
 * The replies that carry look_pending or an l slice fit the response schema only once core's contract is synced. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import AjvModule from "ajv";
import Ajv2020Module from "ajv/dist/2020.js";
import { findingsText, textFor } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { collectRecord, renderReport } from "../lib/inspector/report.mjs";
import { validateResponse } from "../lib/inspector/schema.mjs";
import { EVALUATE_OK } from "./stub-evaluator.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
const valid = (name) => new Ajv({ strict: true }).compile(tool.TOOLS.find((t) => t.name === name).inputSchema);
const flat = (text) => text.replace(/\s+/g, " ");
const SID = "ps_0123456789abcdefghijkl";
const NONCE = "abcdefghijklmnopqrstuvwx";
const BATCH = { id: "l000", nonce: NONCE };
const SLICE = { id: "s004", nonce: NONCE };
const LOOK = { agree: true, reason: "The file the ref names backs the answer." };
const TOKEN = "0-2." + "a".repeat(32);
const answers = (more = {}) => [{ id: "audit-log@code", outcome: "nothing_found", read: [TOKEN], second_look: LOOK, ...more }];
const refusal = (name, args) => tool.wrongToolProblem(name, args) ?? tool.findingsProblem(name, args);

test("FO2: answer_findings takes fan_out {look: session}, and both tools take a look batch's slice id", () => {
  const answer = valid("answer_findings");
  const read = valid("read_findings");
  assert.ok(answer({ session: SID, fan_out: { look: "session" } }), JSON.stringify(answer.errors));
  assert.ok(answer({ session: SID, fan_out: { look: "s004" } }));
  for (const id of ["l000", "l12345", "s000"]) {
    assert.ok(answer({ session: SID, answers: answers(), slice: { id, nonce: NONCE } }), id);
    assert.ok(read({ session: SID, detail: ["a@b", "c@d"], slice: { id, nonce: NONCE } }), id);
  }
  for (const id of ["l00", "l000000", "x000", "session", "L000", "ls000"]) {
    assert.ok(!answer({ session: SID, answers: answers(), slice: { id, nonce: NONCE } }), id);
    assert.ok(!read({ session: SID, unanswered: 5, slice: { id, nonce: NONCE } }), id);
  }
  for (const look of ["l000", "sessions", "asession", "Session", "s00", ""]) assert.ok(!answer({ session: SID, fan_out: { look } }), look);
});

test("FO2: a list of details is read under a look batch, and never under a plan's slice", () => {
  const read = { session: SID, detail: ["a@b", "c@d"] };
  assert.equal(refusal("read_findings", { ...read, slice: BATCH }), null);
  assert.equal(refusal("read_findings", { session: SID, detail: "a@b", offset: 4, slice: BATCH }), null);
  assert.equal(refusal("read_findings", { ...read, slice: SLICE }), "In a slice, detail takes one id at a time. Send one id and call read_findings again.");
  assert.match(refusal("read_findings", { ...read, offset: 3, slice: BATCH }), /offset pages one record's detail/);
  assert.match(refusal("read_findings", { session: SID, texts: { hows: [1] }, slice: BATCH }), /texts is read outside a slice/);
});

test("FO2: a look batch takes second looks only, so a call core refuses whole is refused here first", () => {
  const bare = [{ id: "audit-log@code", outcome: "nothing_found" }];
  assert.match(refusal("answer_findings", { session: SID, answers: bare, slice: BATCH }), /answers\[0\]: .*second looks only.*call answer_findings again/);
  assert.match(refusal("answer_findings", { session: SID, answers: [...answers(), ...bare], slice: BATCH }), /answers\[1\]: /);
  assert.equal(refusal("answer_findings", { session: SID, answers: answers(), slice: BATCH }), null);
  assert.equal(refusal("answer_findings", { session: SID, answers: bare, slice: SLICE }), null, "a plan's slice takes the helper's answers");
});

test("FO2: core refuses a second_look outside a look batch per record (self_look), so the tool sends it", () => {
  const group = [{ ids: ["rls-enabled@public.a", "rls-enabled@public.b"], outcome: "ok", reason_code: "control_at",
    refs: ["public.a"], second_look: LOOK }];
  for (const slice of [undefined, SLICE, BATCH]) {
    const at = slice ? { slice } : {};
    assert.equal(refusal("answer_findings", { session: SID, answers: answers(), ...at }), null);
    assert.equal(refusal("answer_findings", { session: SID, answers: group, ...at }), null);
  }
});

test("FO2: fan_out look goes with no slice and no offset", () => {
  assert.match(refusal("answer_findings", { session: SID, fan_out: { look: "session" }, slice: BATCH }), /fan_out is the coordinator's/);
  assert.match(refusal("answer_findings", { session: SID, fan_out: { look: "session" }, offset: 1 }), /offset pages a fan_out plan/);
  assert.equal(refusal("answer_findings", { session: SID, fan_out: { look: "session" } }), null);
});

// T29-P1-C1203 item 2: a batch whose helper stopped is replaced by name; no batch is replaced on its own
const AGAIN = { look: "session", again: "l002" };
const NOT_AGAIN = [{ look: "s004", again: "l002" }, { look: "session", again: "s002" }, { look: "session", again: "l02" },
  { look: "session", again: "l000002" }, { look: "session", again: "session" }, { look: "session", again: 2 },
  { look: "session", again: null }, { again: "l002" }, { look: "session", again: "l002", more: 1 }];

test("FO2: fan_out takes again, a look batch's id, only with look session", () => {
  const answer = valid("answer_findings");
  for (const again of ["l000", "l002", "l12345"]) assert.ok(answer({ session: SID, fan_out: { look: "session", again } }), again);
  for (const fan_out of NOT_AGAIN) assert.ok(!answer({ session: SID, fan_out }), JSON.stringify(fan_out));
});

test("FO2: again is sent as given, and refused by name with a slice's look", () => {
  assert.equal(refusal("answer_findings", { session: SID, fan_out: AGAIN }), null);
  assert.deepEqual(tool.findingsArgs("answer_findings", { session: SID, fan_out: AGAIN }), { goal: "check", session: SID, fan_out: AGAIN });
  assert.deepEqual(tool.findingsArgs("answer_findings", { session: SID, fan_out: { look: "session" } }).fan_out, { look: "session" });
  assert.match(refusal("answer_findings", { session: SID, fan_out: { look: "s004", again: "l002" } }),
    /^again goes only with look "session".*call answer_findings again\.$/);
  assert.match(refusal("answer_findings", { session: SID, fan_out: AGAIN, slice: BATCH }), /fan_out is the coordinator's/);
  assert.match(refusal("answer_findings", { session: SID, fan_out: AGAIN, offset: 1 }), /offset pages a fan_out plan/);
  assert.match(tool.ANSWER_INPUT_SCHEMA.properties.fan_out.description, /again: a batch id/);
});

// --- the tool text --------------------------------------------------------------------------------------------------
test("FO2: the tool texts say an answer waits for its look, and never to send the look with the answer", () => {
  const t = flat(tool.ANSWER_DESCRIPTION);
  assert.match(t, /counts only once a second look agrees/);
  assert.match(t, /fan_out look/);
  assert.doesNotMatch(t, /and a second_look agrees/);
  const props = tool.ANSWER_INPUT_SCHEMA.properties;
  const look = props.answers.items.properties.second_look.description;
  assert.match(look, /never with the answer it is on/i);
  assert.match(look, /look batch/);
  assert.match(props.fan_out.description, /\{look: "session"\}/);
  assert.match(props.slice.description, /l and digits/);
  const all = JSON.stringify(tool.TOOLS) + tool.INSTRUCTIONS;
  assert.doesNotMatch(all, /independent|fresh/i, "no text states who looked");
});

// --- the replies ----------------------------------------------------------------------------------------------------
const LEDGER = { records: 3, answered: 0, unanswered: 3, problems: 0, ok: 0, not_applicable: 0, nothing_found: 0, open: 3, done: false };
const STEP = "Give one subagent that has none of this conversation only this: ...";
// each reply a test builds is one the client takes: it fits the synced response schema
const taken = (body) => { const bad = validateResponse(body); assert.equal(bad, null, JSON.stringify(bad)); return body; };
const OVERVIEW = { ...LEDGER, by_state: { needs_review: 3 }, how: "Read each record, then answer it." };
const reply = (extra, waits) => taken({ goal: "check", session: SID, charged_units: 0, next_step: STEP, correlation_id: "c-1",
  is_fetch_only: false, ledger: { ...LEDGER, ...(waits ? { look_pending: waits } : {}) }, ...extra });
const MANY = { ...LEDGER, records: 1500, unanswered: 1500, open: 1500, look_pending: 1200 };

test("FO2: a session look's reply shows the batch as the slice to send, how many answers wait, and the next step", () => {
  const text = findingsText(reply({ op: "fan_out", slice: "l000", nonce: NONCE }, 2));
  assert.ok(text.includes(`look batch l000: send slice {"id":"l000","nonce":"${NONCE}"} with each call of its subagent`), text);
  assert.doesNotMatch(text, /look nonce for slice/);
  assert.match(text, /^2 answers wait on a second look and do not count yet\.$/m);
  assert.ok(text.includes(`next_step: ${STEP}`));
});

test("FO2: a session look's reply with no batch gives the ledger, how many wait and the next step, and names no batch of its own", () => {
  const step = "Every waiting answer is with a subagent already: l000 (2 answers). If one stopped, ask again for its batch.";
  const text = findingsText(reply({ op: "fan_out", next_step: step }, 2));
  assert.deepEqual(text.split("\n"), [`ledger: ${JSON.stringify({ ...LEDGER, look_pending: 2 })}`,
    "2 answers wait on a second look and do not count yet.", `session: ${SID}`, `next_step: ${step}`]);
});

test("FO2: every findings reply with look_pending says so in words, and one without says nothing", () => {
  const answered = reply({ op: "answer", answered: 1, refused: [] }, 1);
  assert.match(findingsText(answered), /^1 answer waits on a second look and does not count yet\.$/m);
  assert.match(findingsText(reply({ op: "query", is_fetch_only: true, records: "0 of 1,500", items: [], ledger: MANY })), /^1,200 answers wait on a second look/m);
  assert.doesNotMatch(findingsText(reply({ op: "answer", answered: 1, refused: [] })), /second look/);
});

test("FO2: the check's summary says how many answers wait on a look, also when every practice has an answer", () => {
  const summary = (more) => textFor(taken({ ...EVALUATE_OK, records: { ...OVERVIEW, ...more } }), { full: false });
  assert.match(summary({ look_pending: 2 }), /Records: 3 .*3 open\. 2 answers wait on a second look and do not count yet\. Done only when/);
  assert.match(summary({ look_pending: 1, done: true }), /1 answer waits on a second look and does not count yet\. Every practice has an answer\./);
  assert.doesNotMatch(summary({}), /second look/);
});

test("FO2: the replies fit core's response schema", () => {
  for (const body of [reply({ op: "fan_out", slice: "l000", nonce: NONCE }, 2), reply({ op: "answer", answered: 1, refused: [{ i: 0, reason: "self_look", do: "Send it again without it." }] }, 1)]) {
    const bad = validateResponse(body);
    assert.equal(bad, null, JSON.stringify(bad));
  }
});

// --- the report -----------------------------------------------------------------------------------------------------
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const record = (page) => ({ answer: page, practices: FIXTURE.reads['[{"list": "readiness.by_practice"}, "detail"]'].results,
  waiting: Array.from({ length: page.records.look_pending ?? 0 }, (_, i) => ({ id: `p@public.t${i}`, practice_id: "p", outcome: "ok" })),
  results: Object.entries(FIXTURE.reads).filter(([k]) => k.includes("export#")).flatMap(([, v]) => v.results), references: new Map() });
const page = (status, waits, practices = FIXTURE.page.index.practices) => taken({ ...FIXTURE.page, status,
  index: { ...FIXTURE.page.index, practices }, records: { ...OVERVIEW, ...(waits ? { look_pending: waits } : {}) } });

test("FO2: a run that stops with looks owed reads Not finished, and its report says no second look was taken", () => {
  const text = renderReport(record(page("in_progress", 2)));
  assert.match(text, /\*\*Not finished\.\*\* The run stopped before it was done: .*2 answers have no second look\. Don't read this as a full result\./);
  const part = text.slice(text.indexOf("## Answered, but no second look"), text.indexOf("## Still open"));
  assert.match(part, /^## Answered, but no second look\n\n2 records were answered by the assistant, with no second look: not a pass\. Each still counts as unanswered\./);
});

test("FO2: with only looks left, the report never says every practice and question is answered", () => {
  const only = { ...page("in_progress", 1, {}), questions: [] };
  only.index = { ...only.index, questions: [], questions_grouped: [] };
  const text = renderReport(record(only));
  assert.match(text, /before it was done: 1 answer has no second look\./);
  assert.doesNotMatch(text, /is answered, but the last check/);
  assert.match(text, /1 record was answered by the assistant, with no second look: not a pass\. It still counts as unanswered\./);
});

test("FO2: a finished run's report still says which answers have no look, and one with none says nothing", () => {
  assert.match(renderReport(record(page("done", 3))), /## Answered, but no second look\n\n3 records were answered by the assistant/);
  assert.doesNotMatch(renderReport(record(page("done", 0))), /second look/);
  assert.doesNotMatch(renderReport(record(page("in_progress", 0))), /second look/);
});

const WAITING = [{ id: "audit-log@code", practice_id: "audit-log", outcome: "nothing_found" },
  { id: "rls-enabled@public.a", practice_id: "rls-enabled", outcome: "ok" }];
/* The report's reads against the fixture's stored result; `waiting` answers the list look_pending (null: it failed). */
async function collected(answer, waiting) {
  const asked = [];
  const rec = await collectRecord(async ({ list }) => {
    asked.push(list);
    if (list === "readiness.by_practice") return record(answer).practices;
    return list === "export" ? record(answer).results : waiting;
  }, answer);
  return { rec, asked };
}

test("FO2: the report names each waiting answer from core's list look_pending, as answered with no second look", async () => {
  const { rec, asked } = await collected(page("in_progress", 2), WAITING);
  assert.deepEqual(asked, ["readiness.by_practice", "export", "look_pending"]);
  const text = renderReport(rec);
  const part = text.slice(text.indexOf("## Answered, but no second look"), text.indexOf("## Still open"));
  assert.match(part, /^- `audit-log@code`: answered nothing found by the assistant, no second look, not a pass$/m);
  assert.match(part, /^- `rls-enabled@public\.a`: answered ok by the assistant, no second look, not a pass$/m);
});

test("FO2: with no answer waiting the list is not read, and a failed or short read is no report, with the reason", async () => {
  assert.deepEqual((await collected(page("in_progress", 0), WAITING)).asked, ["readiness.by_practice", "export"]);
  assert.equal((await collected(page("in_progress", 2), null)).rec, null, "a failed read, as for the export");
  for (const list of [[], WAITING.slice(1), [{ id: "x" }, WAITING[0]], [WAITING[0], WAITING[0]]]) {
    assert.deepEqual((await collected(page("in_progress", 2), list)).rec, { why: "this evaluator does not name each answer that has no second look" });
  }
});

test("FO2: a waiting record's name that looks like a value is withheld", async () => {
  const text = renderReport((await collected(page("in_progress", 1), [{ id: "rls-enabled@jane.doe@example.com", practice_id: "rls-enabled", outcome: "not_applicable" }])).rec);
  assert.doesNotMatch(text, /jane\.doe/);
  assert.match(text, /withheld.*: answered not applicable by the assistant, no second look, not a pass/);
});

test("FO2: get_result takes the list look_pending", () => {
  const pattern = new RegExp(tool.RESULT_INPUT_SCHEMA.properties.select.properties.list.pattern);
  for (const list of ["look_pending", "look_pending#1-20", "look_pending#3"]) assert.ok(pattern.test(list), list);
  assert.ok(!pattern.test("look_pending.x"));
});

// --- core's request schema ------------------------------------------------------------------------------------------
const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = CORE_DIR && join(CORE_DIR, "request.schema.json"); // unset: "", never a file in the working folder

test("FO2: each session look request the tool builds fits core's request.schema.json, and their id patterns agree",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    const given = [["answer_findings", { session: SID, fan_out: { look: "session" } }],
      ["answer_findings", { session: SID, answers: answers(), slice: BATCH }],
      ["read_findings", { session: SID, detail: ["rls-enabled@public.a", "rls-enabled@public.b"], slice: BATCH }],
      ["read_findings", { session: SID, detail: "rls-enabled@public.a", offset: 2, slice: BATCH }]];
    const listRead = { goal: "check", session: SID, select: { list: "look_pending" } };   // the report's own read
    assert.ok(fits(listRead), JSON.stringify(fits.errors?.slice(0, 2)));
    for (const [name, args] of given) {
      assert.ok(valid(name)(args), name);
      const body = tool.findingsArgs(name, args);
      assert.ok(fits(body), `${JSON.stringify(body)}: ${JSON.stringify(fits.errors?.slice(0, 2))}`);
    }
    // again (T29-P1-C1203 item 2): both sides take the same shapes and refuse the same ones
    for (const fan_out of [AGAIN, { look: "session", again: "l12345" }, ...NOT_AGAIN]) {
      const body = { goal: "check", session: SID, fan_out };
      assert.equal(fits(body), !NOT_AGAIN.includes(fan_out), `core: ${JSON.stringify(fan_out)}`);
      assert.equal(valid("answer_findings")({ session: SID, fan_out }), !NOT_AGAIN.includes(fan_out), `tool: ${JSON.stringify(fan_out)}`);
    }
    for (const id of ["l000", "l12345", "l00", "l000000", "s000", "x000", "session"]) {
      const args = { session: SID, unanswered: 5, slice: { id, nonce: NONCE } };
      assert.equal(valid("read_findings")(args), fits(tool.findingsArgs("read_findings", args)), `slice id ${id}`);
      const look = { session: SID, fan_out: { look: id } };
      assert.equal(valid("answer_findings")(look), fits(tool.findingsArgs("answer_findings", look)), `look ${id}`);
    }
  });
