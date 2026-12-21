/* T29 findings DB (owner design): query_findings, read_findings and answer_findings. Their arguments make core's
 * query, read and answer requests; their results are one text block for the model, never structuredContent (a client
 * that gets both may show only one): per practice its guidance and answer codes once, one JSON line per record, the
 * count line first and the batch's unanswered ids last, then the ledger and the next step. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { findingsText, toolsListResult } from "../lib/inspector/server.mjs";
import { ANSWER_NAME, QUERY_NAME, READ_NAME, SECOND_LOOK_SENT_REASON, findingsArgs, findingsProblem, wrongToolProblem } from "../lib/inspector/tool.mjs";
import { RESPONSE_SCHEMA, validateResponse } from "../lib/inspector/schema.mjs";
import AjvModule from "ajv";
import Ajv2020Module from "ajv/dist/2020.js";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { coreSkip, requireCore } from "./core-checkout.mjs";

const LEDGER = { records: 1482, answered: 0, unanswered: 1482, problems: 1400, ok: 0, not_applicable: 0, nothing_found: 0, open: 82, done: false };
const BASE = { goal: "check", session: "ps_" + "a".repeat(22), ledger: LEDGER, charged_units: 0,
  next_step: "1,482 of 1,482 records have no answer.", correlation_id: "corr_12345678" };

test("the three tools are listed, with no output schema", () => {
  const tools = toolsListResult().tools.filter((t) => [QUERY_NAME, READ_NAME, ANSWER_NAME].includes(t.name));
  assert.deepEqual(tools.map((t) => t.name), [QUERY_NAME, READ_NAME, ANSWER_NAME]);
  assert.ok(tools.every((t) => t.outputSchema === undefined));
  assert.equal(tools.find((t) => t.name === ANSWER_NAME).annotations.readOnlyHint, false);
});

test("arguments make core's requests", () => {
  const session = BASE.session;
  assert.deepEqual(findingsArgs(QUERY_NAME, { session, state: "fail", unanswered: true, offset: 200 }),
    { goal: "check", session, query: { state: "fail", unanswered: true }, offset: 200 });
  assert.deepEqual(findingsArgs(READ_NAME, { session, unanswered: 25 }), { goal: "check", session, read: { unanswered: 25 } });
  assert.deepEqual(findingsArgs(READ_NAME, { session, detail: "rls-enabled@public.patients" }),
    { goal: "check", session, read: { detail: "rls-enabled@public.patients" } });
  assert.deepEqual(findingsArgs(ANSWER_NAME, { goal: "verify", session, answers: [{ id: "rls-enabled@public.patients", outcome: "problem" }] }),
    { goal: "verify", session, answer: [{ id: "rls-enabled@public.patients", outcome: "problem" }] });
});

test("a detail read pages by offset, and nothing else takes one", () => {
  const session = BASE.session;
  const detail = "rls-enabled@public.patients";
  assert.deepEqual(findingsArgs(READ_NAME, { session, detail, offset: 40 }), { goal: "check", session, read: { detail }, offset: 40 });
  assert.deepEqual(findingsArgs(READ_NAME, { session, detail }), { goal: "check", session, read: { detail } });
  assert.match(wrongToolProblem(READ_NAME, { session, unanswered: 25, offset: 40 }), /offset pages a detail read/);
  assert.equal(wrongToolProblem(READ_NAME, { session, detail, offset: 40 }), null);
  const props = toolsListResult().tools.find((t) => t.name === READ_NAME).inputSchema.properties;
  assert.deepEqual(props.offset, { type: "integer", minimum: 0, maximum: 1000000, description: props.offset.description });
});

test("read_findings takes exactly one of ids, unanswered, detail or texts", () => {
  assert.match(wrongToolProblem(READ_NAME, { session: BASE.session }), /exactly one of ids, unanswered, detail or texts/);
  assert.match(wrongToolProblem(READ_NAME, { session: BASE.session, unanswered: 25, texts: { hows: [0] } }), /exactly one of ids, unanswered, detail or texts/);
  assert.match(wrongToolProblem(READ_NAME, { session: BASE.session, unanswered: 25, detail: "x" }), /exactly one/);
  assert.equal(wrongToolProblem(READ_NAME, { session: BASE.session, unanswered: 25 }), null);
});

test("answer refs, record-id places and the query's place and text get the value screen the check's refs get", () => {
  const session = BASE.session, id = "rls-enabled@public.patients";
  const answer = (refs) => findingsProblem(ANSWER_NAME, { session, answers: [{ id, outcome: "ok", refs }] });
  assert.equal(answer(["public.patients", "supabase/migrations/001.sql"]), null);
  assert.match(answer(["jdoe@example.com"]), /answers\[0\]\.refs\[0\] holds something shaped like a record value.*call answer_findings again/);
  assert.match(findingsProblem(ANSWER_NAME, { session, answers: [{ id: "rls-enabled@jdoe@example.com", outcome: "ok" }] }), /answers\[0\]\.id/);
  assert.equal(findingsProblem(QUERY_NAME, { session, place: "public.patients", text: "patients" }), null);
  assert.match(findingsProblem(QUERY_NAME, { session, text: "jdoe@example.com" }), /^text holds something.*call query_findings again/);
  assert.match(findingsProblem(QUERY_NAME, { session, place: "jdoe@example.com" }), /^place holds/);
  assert.match(findingsProblem(READ_NAME, { session, detail: "rls-enabled@jdoe@example.com" }), /^detail holds/);
  assert.match(findingsProblem(READ_NAME, { session, ids: [id, "a@jdoe@example.com"] }), /^ids\[1\] holds/);
  assert.equal(findingsProblem(READ_NAME, { session, ids: [id] }), null);
});

// A whole guidance entry: core's findings_response closes a practice block's guidance to the guidance definition or null
const GUIDANCE = { practice_id: "rls-enabled", why: "w", look_for: [{ stack: "any", items: ["a policy per table"] }],
  examples: { safe: "s", unsafe: "u" }, saw: ["public.patients has RLS off"], answer_with: ["control_missing"] };

test("a handler record id (the CLI's own 64-hex place) is not a secret in any findings call", () => {
  const session = "s1";
  const id = `audit-patient-recorded@${"ab12cd34".repeat(8)}`;
  assert.equal(findingsProblem(READ_NAME, { session, ids: [id] }), null);
  assert.equal(findingsProblem(READ_NAME, { session, detail: id }), null);
  assert.equal(findingsProblem(ANSWER_NAME, { session, answers: [{ id, outcome: "ok" }] }), null);
  assert.equal(findingsProblem(QUERY_NAME, { session, place: "ab12cd34".repeat(8) }), null);
  assert.match(findingsProblem(QUERY_NAME, { session, text: "ab12cd34".repeat(8) }), /^text holds/);
  assert.match(findingsProblem(READ_NAME, { session, ids: [`rls-enabled@${"ab12cd34".repeat(8)}0`] }), /^ids\[0\] holds/);
});

test("a read is one text block: guidance once per practice, one JSON line per record, count first, unanswered ids last", () => {
  const rec = (id) => ({ id, place: id.split("@")[1], state: "fail", findings: 1, evidence: "1 evidence items: rule r at a.ts:1" });
  const read = { ...BASE, op: "read", is_fetch_only: true, records: "3 of 1,482",
    practices: [
      { practice_id: "rls-enabled", title: "RLS on", guidance: GUIDANCE, reference: null,
        answer_codes: { problem: ["control_missing"], ok: ["control_at"], not_applicable: ["not_used"] },
        records: [rec("rls-enabled@public.patients"), rec("rls-enabled@public.notes")] },
      { practice_id: "audit-log", title: "Audit", guidance: null, reference: null,
        answer_codes: { problem: [], ok: [], not_applicable: [] }, records: [rec("audit-log@app/a.ts")] }],
    unanswered_ids: ["rls-enabled@public.patients", "rls-enabled@public.notes", "audit-log@app/a.ts"] };
  assert.equal(validateResponse(read), null, JSON.stringify(validateResponse(read)));
  const lines = findingsText(read).split("\n");
  assert.equal(lines[0], "records: 3 of 1,482");
  assert.equal(lines.filter((l) => l.startsWith("practice rls-enabled:")).length, 1);
  assert.ok(lines.includes(JSON.stringify(rec("rls-enabled@public.patients"))));
  const last = lines.findIndex((l) => l.startsWith("unanswered_ids: "));
  assert.ok(last > lines.findIndex((l) => l.includes("audit-log@app/a.ts\"")));
  assert.equal(lines[last], `unanswered_ids: ${JSON.stringify(read.unanswered_ids)}`);
  assert.ok(lines.some((l) => l === `ledger: ${JSON.stringify(LEDGER)}`));
});

test("a refused answer says what to do", () => {
  const answer = { ...BASE, op: "answer", is_fetch_only: false, answered: 0,
    refused: [{ i: 0, reason: "detail_not_read", do: 'Call read_findings with {"detail": "rls-enabled@public.patients"}, then answer again.' }] };
  assert.equal(validateResponse(answer), null, JSON.stringify(validateResponse(answer)));
  assert.match(findingsText(answer), /refused answers\[0\]: detail_not_read\. Call read_findings with \{"detail": "rls-enabled@public\.patients"\}/);
});

// T29 I-2: a second look's agreement goes to core; its reason never leaves this computer.
test("a second look sends whether it agrees and a fixed reason, never the model's words", () => {
  const sent = findingsArgs(ANSWER_NAME, { session: BASE.session, answers: [{ id: "rls-enabled@public.patients",
    outcome: "ok", reason_code: "control_at", refs: ["public.patients"],
    second_look: { agree: true, reason: "`public.patients` has RLS on with a policy per role." } }] });
  assert.deepEqual(sent.answer[0].second_look, { agree: true, reason: SECOND_LOOK_SENT_REASON });
  assert.doesNotMatch(JSON.stringify(sent), /policy per role/);
});

// T29 H17 slice 2: a code_side practice's <pid>@code record takes problem or nothing_found; core's request schema lists
// nothing_found as an answer outcome, so the tool's input schema does too, and every outcome enum the response schema
// gives an answer is the tool's own list.
test("answer_findings takes nothing_found, the outcomes core's answers list", () => {
  const tool = toolsListResult().tools.find((t) => t.name === ANSWER_NAME);
  const outcomes = tool.inputSchema.properties.answers.items.properties.outcome.enum;
  assert.deepEqual(outcomes, ["problem", "ok", "not_applicable", "nothing_found"]);
  const Ajv = AjvModule.default ?? AjvModule;
  const valid = new Ajv({ strict: true }).compile(tool.inputSchema);
  assert.ok(valid({ session: BASE.session, answers: [{ id: "audit-log@code", outcome: "nothing_found" }] }), JSON.stringify(valid.errors));
  const answerEnums = [];
  const walk = (x) => {
    if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object") {
      if (Array.isArray(x.enum) && x.enum[0] === "problem" && x.enum.includes("not_applicable")) answerEnums.push(x.enum);
      Object.values(x).forEach(walk);
    }
  };
  walk(RESPONSE_SCHEMA);
  assert.equal(answerEnums.length, 3);
  for (const e of answerEnums) assert.deepEqual(e.filter((o) => o !== "unanswered"), outcomes, JSON.stringify(e));
  assert.equal(findingsProblem(ANSWER_NAME, { session: BASE.session, answers: [{ id: "audit-log@code", outcome: "nothing_found" }] }), null);
});

// T29 FO3 (T29-P1-C1000 item 1, P5 C101): a detail read of a large record comes in pages, and core sets next_offset
// while more remain. The text block named next_offset on a query only, so the model never saw where the next page
// starts and its answers were refused detail_not_read. A detail page names it, with the exact next read.
test("a detail page names next_offset and the exact next read while more remain", () => {
  const id = "write-fields-allowlisted@backend/src/main.ts";
  const finding = (j) => ({ object_id: `write-fields-allowlisted@x${j}`, state: "needs_review", grade: "E2",
    reason: "needs_dataflow", objects: ["backend/src/main.ts"],
    evidence: [{ source: "rule", id: "write-fields-allowlisted.typescript-express.write", location: `backend/src/main.ts:${j + 1}` }],
    how_id: 0 });
  const page = (findings, extra) => ({ ...BASE, op: "read", is_fetch_only: true, records: "1 of 1,482", hows: { 0: "Read the write." },
    practices: [{ practice_id: "write-fields-allowlisted", title: "Write fields", guidance: null, reference: null,
      answer_codes: { problem: ["mass_assignment"], ok: ["allowlist_at"], not_applicable: ["no_writes"] },
      records: [{ id, place: "backend/src/main.ts", state: "needs_review", severity: "high",
        finding_ids: ["write-fields-allowlisted@x0", "write-fields-allowlisted@x1", "write-fields-allowlisted@x2",
          "write-fields-allowlisted@x3"], findings }] }],
    unanswered_ids: [id], ...extra });
  const first = page([finding(0), finding(1), finding(2)], { next_offset: 3 });
  assert.equal(validateResponse(first), null, JSON.stringify(validateResponse(first)));
  const lines = findingsText(first).split("\n");
  assert.ok(lines.includes("next_offset: 3"), lines.join("\n"));
  const at = lines.findIndex((l) => l.startsWith("next_offset: "));
  assert.equal(at, lines.findIndex((l) => l.startsWith("records: ")) + 1, "right under records, before the record");
  assert.ok(lines.some((l) => l.includes(`read_findings with ${JSON.stringify({ detail: id, offset: 3 })}`)), lines.join("\n"));
  // the last page has none, and says nothing of a next page
  const last = page([finding(3)], {});
  assert.equal(validateResponse(last), null);
  assert.ok(!findingsText(last).includes("next_offset"));
});

// T29 FO1 reply size (T29-P1-C1009, T29-P3-C1714): core sends each distinct how text and decision evidence item once
// per reply (hows, decision_evidence) and a finding names them by index; a list read whose ids pass the id room counts
// the rest in not_listed. The text block must carry all three, or the model sees how_id indexes and no how text.
test("a read's hows, decision_evidence and not_listed reach the text block", () => {
  const id = "rls-enabled@public.patients";
  const finding = { object_id: id, state: "needs_review", grade: "E2", reason: "needs_dataflow", objects: ["public.patients"],
    evidence: [{ source: "rule", id: "rls-enabled.sql.table", location: "db/schema.sql:3" }], how_id: 0,
    decision: { question: "Is this table reached by the app?", why_asked: "assistant_could_not_decide", evidence: [0, 1] } };
  const read = { ...BASE, op: "read", is_fetch_only: true, records: "1 of 1,482",
    practices: [{ practice_id: "rls-enabled", title: "RLS on", guidance: null, reference: null,
      answer_codes: { problem: ["control_missing"], ok: ["control_at"], not_applicable: ["not_used"] },
      records: [{ id, place: "public.patients", state: "needs_review", severity: "high", finding_ids: [id], findings: [finding] }] }],
    unanswered_ids: [id], hows: { 0: "Read the table's policies." },
    decision_evidence: { 0: { source: "rule", says: "rls-enabled.sql.table" }, 1: { source: "catalog", says: "patients" } },
    not_listed: 3 };
  assert.equal(validateResponse(read), null, JSON.stringify(validateResponse(read)));
  const lines = findingsText(read).split("\n");
  assert.ok(lines.includes(`hows (a finding's how_id is its key here): ${JSON.stringify(read.hows)}`), lines.join("\n"));
  assert.ok(lines.includes(`decision_evidence (a decision's evidence numbers are its keys here): ${JSON.stringify(read.decision_evidence)}`), lines.join("\n"));
  assert.ok(lines.some((l) => l.startsWith("not_listed: 3 ")), lines.join("\n"));
  // the tables sit before the records that name them
  const rec = lines.findIndex((l) => l.includes(`"id":"${id}"`));
  assert.ok(lines.findIndex((l) => l.startsWith("hows ")) < rec);
  assert.ok(lines.findIndex((l) => l.startsWith("decision_evidence ")) < rec);
  // a reply without them says nothing of them
  const { hows, decision_evidence, not_listed, ...bare } = read;
  bare.practices = [{ ...read.practices[0], records: [{ ...read.practices[0].records[0], findings: [] }] }];
  const text = findingsText(bare);
  assert.ok(!/hows|decision_evidence|not_listed/.test(text), text);
});

// T29 Line B, B1a (T29-P1-C1090): core sends a practice's guidance and reference, and each decision_evidence and hows
// entry, once per session, keyed by the check's own index; read {"texts": {...}} sends any again (core request.schema
// read texts: 1 to 40 names in all, each list 1..40 unique, indexes 0..999999, no offset, no slice).
const SESSION = BASE.session;
const readSchemaProblem = (args) => {
  const Ajv = AjvModule.default ?? AjvModule;
  const schema = toolsListResult().tools.find((t) => t.name === READ_NAME).inputSchema;
  const validate = new Ajv({ strict: true, allErrors: false }).compile(schema);
  return validate(args) ? null : validate.errors;
};

test("B1a: read_findings texts makes core's read texts request", () => {
  const texts = { practices: ["rls-enabled", "write-fields-allowlisted"], decision_evidence: [0, 17], hows: [999999] };
  const args = { session: SESSION, texts };
  assert.equal(readSchemaProblem(args), null);
  assert.equal(wrongToolProblem(READ_NAME, args), null);
  assert.equal(findingsProblem(READ_NAME, args), null);
  const sent = findingsArgs(READ_NAME, args);
  assert.deepEqual(sent, { goal: "check", session: SESSION, read: { texts } });
  assert.notEqual(sent.read.texts.hows, texts.hows, "a copy, never the caller's list");
  // one list alone is enough
  assert.deepEqual(findingsArgs(READ_NAME, { session: SESSION, texts: { hows: [3] } }), { goal: "check", session: SESSION, read: { texts: { hows: [3] } } });
});

test("B1a: read_findings texts refuses what core's read texts refuses", () => {
  const bad = (texts) => readSchemaProblem({ session: SESSION, texts });
  assert.ok(bad({}), "no list");
  assert.ok(bad({ hows: [] }), "an empty list");
  assert.ok(bad({ hows: [1, 1] }), "a repeated index");
  assert.ok(bad({ hows: [-1] }) && bad({ hows: [1000000] }) && bad({ hows: [1.5] }), "an index out of range");
  assert.ok(bad({ decision_evidence: ["0"] }), "an index as a string");
  assert.ok(bad({ practices: ["RLS enabled"] }) && bad({ practices: [7] }), "a practice id out of shape");
  assert.ok(bad({ practices: "rls-enabled" }), "a list as one string");
  assert.ok(bad({ findings: [0] }), "a list core has not got");
  assert.ok(bad({ hows: Array.from({ length: 41 }, (_, i) => i) }), "41 in one list");
  // 40 names in all, across the lists: the schema can't count that, so the tool does
  const across = { practices: Array.from({ length: 20 }, (_, i) => `p${i}`), hows: Array.from({ length: 21 }, (_, i) => i) };
  assert.equal(bad(across), null);
  assert.match(findingsProblem(READ_NAME, { session: SESSION, texts: across }), /^texts: 41 names in one call, and a call takes at most 40\..*call read_findings again\.$/);
  assert.equal(findingsProblem(READ_NAME, { session: SESSION, texts: { ...across, hows: across.hows.slice(1) } }), null);
});

test("B1a: texts takes no offset or slice, and comes alone", () => {
  const texts = { hows: [0] };
  const offset = wrongToolProblem(READ_NAME, { session: SESSION, texts, offset: 3 });
  assert.equal(offset, "offset pages a detail read, never texts. Leave it out and call read_findings again.");
  const slice = wrongToolProblem(READ_NAME, { session: SESSION, texts, slice: { id: "s001", nonce: "a".repeat(24) } });
  assert.equal(slice, "texts is read outside a slice. Leave slice out and call read_findings again.");
  for (const message of [offset, slice]) assert.ok(!message.includes("\n") && !/\u2014/.test(message));
  assert.match(wrongToolProblem(READ_NAME, { session: SESSION, texts, detail: "rls-enabled@public.patients" }), /exactly one of/);
  assert.match(wrongToolProblem(READ_NAME, { session: SESSION, texts, ids: ["rls-enabled@public.patients"] }), /exactly one of/);
});

test("B1a: a reply's keyed tables reach the text block, and what went out earlier is named", () => {
  const id = "rls-enabled@public.patients";
  const finding = (how, ev) => ({ object_id: id, state: "needs_review", grade: "E2", reason: "needs_dataflow", objects: ["public.patients"],
    evidence: [{ source: "rule", id: "rls-enabled.sql.table", location: "db/schema.sql:3" }], how_id: how,
    decision: { question: "Is this table reached by the app?", why_asked: "assistant_could_not_decide", evidence: ev } });
  const block = (extra, findings) => ({ practice_id: "rls-enabled", title: "RLS on",
    answer_codes: { problem: ["control_missing"], ok: ["control_at"], not_applicable: ["not_used"] },
    records: [{ id, place: "public.patients", state: "needs_review", severity: "high", finding_ids: [id], findings }], ...extra });
  // the first reply: guidance, reference and the texts at the check's own indexes 17 and 4
  const first = { ...BASE, op: "read", is_fetch_only: true, records: "1 of 1,482", unanswered_ids: [id],
    practices: [block({ guidance: null, reference: null }, [finding(17, [4])])],
    hows: { 17: "Read the table's policies." }, decision_evidence: { 4: { source: "rule", says: "rls-enabled.sql.table" } } };
  assert.equal(validateResponse(first), null, JSON.stringify(validateResponse(first)));
  const one = findingsText(first);
  assert.ok(one.includes(`hows (a finding's how_id is its key here): {"17":"Read the table's policies."}`), one);
  assert.ok(!one.includes("sent earlier"), one);
  // a later reply leaves out what the session had, and core names it in texts_earlier (T29-P5-C205 med 2): the text
  // block carries that line as core sent it
  const later = { ...first, practices: [block({}, [finding(17, [4, 9])])], hows: {}, decision_evidence: { 9: { source: "catalog", says: "patients" } },
    texts_earlier: { practices: ["rls-enabled"], decision_evidence: [4], hows: [17] } };
  assert.equal(validateResponse(later), null, JSON.stringify(validateResponse(later)));
  const two = findingsText(later).split("\n");
  assert.ok(two.includes('texts_earlier (sent earlier this session, not repeated here; read_findings texts sends any again): '
    + '{"practices":["rls-enabled"],"decision_evidence":[4],"hows":[17]}'), two.join("\n"));
  assert.ok(!two.some((l) => l.startsWith("hows ")), "an empty table says nothing");
  // core is the one source: a reply with no texts_earlier gets no such line, and a malformed one is refused
  const { texts_earlier: _, ...bare } = later;
  assert.ok(!findingsText(bare).includes("sent earlier"));
  assert.notEqual(validateResponse({ ...later, texts_earlier: { hows: [] } }), null);
  assert.notEqual(validateResponse({ ...later, texts_earlier: {} }), null);
  // a texts reply: the practice's texts and no records
  const texts = { ...BASE, op: "read", is_fetch_only: true, records: "0 of 1,482", unanswered_ids: [],
    practices: [{ ...block({ guidance: null, reference: null }, []), records: [] }], hows: { 17: "Read the table's policies." } };
  assert.equal(validateResponse(texts), null, JSON.stringify(validateResponse(texts)));
  assert.ok(!findingsText(texts).includes("sent earlier"));
});

// core's request schema, found only through CUSTOSA_CORE_CONTRACTS (its app/contracts folder)
const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = CORE_DIR && join(CORE_DIR, "request.schema.json"); // unset: "", never a file in the working folder
test("B1a: the texts read the tool sends fits core's request.schema.json, and core's schema refuses the shapes refused here",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    const texts = { practices: ["rls-enabled"], decision_evidence: [0, 17], hows: [999999] };
    const body = findingsArgs(READ_NAME, { session: SESSION, texts });
    assert.ok(fits(body), ajv.errorsText(fits.errors));
    for (const bad of [{}, { hows: [] }, { hows: [1, 1] }, { hows: [1000000] }, { practices: ["RLS enabled"] }, { findings: [0] }]) {
      assert.equal(fits({ goal: "check", session: SESSION, read: { texts: bad } }), false, JSON.stringify(bad));
      assert.ok(readSchemaProblem({ session: SESSION, texts: bad }), JSON.stringify(bad));
    }
  });
