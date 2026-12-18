/* T29 CD1 (T29-P1-C1015 item 3, outside review 12-18): contract drift. The tool hand-copied core's closed lists and
 * patterns, and some had drifted: notes and a second look's reason took a one-line pattern where core takes a
 * non-blank line, the practice id pattern was not core's, and the retried refusals named a code core never sends.
 * Core now writes those lists to one generated contract, enums.json, which sync-rules.mjs copies to
 * lib/inspector/contracts/ with the schemas; the tool reads it through contracts.mjs. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import AjvModule from "ajv";
import * as C from "../lib/inspector/contracts.mjs";
import * as T from "../lib/inspector/tool.mjs";

const ENUMS = new URL("../lib/inspector/contracts/enums.json", import.meta.url);
const enums = () => JSON.parse(readFileSync(ENUMS, "utf8"));
const Ajv = AjvModule.default ?? AjvModule;

test("core's enums.json ships with the contracts and the synced rule set lists it", () => {
  assert.ok(existsSync(ENUMS), "lib/inspector/contracts/enums.json");
  const manifest = JSON.parse(readFileSync(new URL("../rules/manifest.json", import.meta.url), "utf8"));
  assert.ok(manifest.contracts.some((c) => c.path === "contracts/enums.json"), "rules/manifest.json contracts");
});

test("the tool's closed lists are core's, read from enums.json", () => {
  const E = enums();
  assert.deepEqual([...T.REASON_CODES], E.REASON_CODES);
  assert.deepEqual([...T.ROW_NA_CODES], E.ROW_NA_CODES);
  assert.deepEqual([...T.ROW_OUTCOMES], E.ROW_OUTCOMES);
  assert.deepEqual([...T.DECIDER_ROLES], E.DECIDER_ROLES);
  assert.deepEqual(C.CONNECTED_APPLICATION_PREFIXES.map(([b, p]) => [b, [...p]]), E.CONNECTED_APPLICATION_PREFIXES);
  const props = T.INPUT_SCHEMA.properties;
  const concern = props.concerns.items.properties;
  assert.deepEqual(concern.category.enum, E.CONCERN_CATEGORIES);
  assert.deepEqual(concern.area.enum, E.CONCERN_AREAS);
  assert.deepEqual(concern.file_kind.enum, E.CONCERN_FILE_KINDS);
  assert.deepEqual(T.QUERY_INPUT_SCHEMA.properties.area.enum, E.CONCERN_AREAS);
  const step = props.concern_decisions.items.properties;
  assert.deepEqual(step.option.enum, E.CONCERN_OPTIONS);
  assert.equal(step.concern_id.pattern, E.CONCERN_ID_PATTERN);
  const decider = props.decisions.items.properties.decider_ref.anyOf;
  assert.deepEqual(decider[0].enum, E.DECIDER_ROLES);
  assert.equal(decider[1].pattern, E.DECIDER_LOCAL_PATTERN);
  assert.deepEqual(props.verdicts.items.properties.reason_code.enum, E.REASON_CODES);
  assert.deepEqual(T.ANSWER_INPUT_SCHEMA.properties.answers.items.properties.reason_code.enum, E.REASON_CODES);
});

test("every note and reason the assistant writes takes core's non-blank line pattern", () => {
  const E = enums();
  const answer = T.ANSWER_INPUT_SCHEMA.properties.answers.items.properties;
  const places = {
    "verdicts.note": T.INPUT_SCHEMA.properties.verdicts.items.properties.note,
    "concerns.note": T.INPUT_SCHEMA.properties.concerns.items.properties.note,
    "answers.note": answer.note,
    "answers.second_look.reason": answer.second_look.properties.reason,
  };
  assert.deepEqual(Object.fromEntries(Object.entries(places).map(([k, v]) => [k, v.pattern])),
    Object.fromEntries(Object.keys(places).map((k) => [k, E.NON_BLANK_LINE_PATTERN])));
  // what that changes: a reason of white space alone is refused here, as core refuses it
  const ajv = new Ajv({ allErrors: false, strict: true });
  const check = ajv.compile(T.ANSWER_INPUT_SCHEMA);
  const call = (reason) => ({ session: `ps_${"A".repeat(22)}`,
    answers: [{ id: "audit-log@app/a.ts", outcome: "ok", reason_code: "control_at", second_look: { agree: true, reason } }] });
  assert.equal(check(call("The handler writes the audit row.")), true, ajv.errorsText(check.errors));
  for (const blank of ["\u00a0", " \u2003 ", "\u3000"]) assert.equal(check(call(blank)), false, JSON.stringify(blank));
});

test("a practice id takes core's PRACTICE_ID_PATTERN and 64 characters, a need core's NEED_PATTERN", () => {
  const E = enums();
  const practice = {
    "verdicts.practice_id": T.INPUT_SCHEMA.properties.verdicts.items.properties.practice_id,
    "concerns.practice_id": T.INPUT_SCHEMA.properties.concerns.items.properties.practice_id,
    "explain.practice_id": T.GUIDANCE_INPUT_SCHEMA.properties.practice_id,
    "query.practice": T.QUERY_INPUT_SCHEMA.properties.practice,
  };
  for (const [at, p] of Object.entries(practice)) {
    assert.equal(p.pattern, E.PRACTICE_ID_PATTERN, at);
    assert.equal(p.maxLength, 64, at);
  }
  assert.equal(T.GUIDANCE_INPUT_SCHEMA.properties.need.pattern, E.NEED_PATTERN);
  assert.equal(T.GUIDANCE_INPUT_SCHEMA.properties.need.maxLength, 60);
});

test("each refusal the tool waits out and sends again is an error code core sends", () => {
  const E = enums();
  assert.ok(Array.isArray(T.RETRIED_ERRORS) && T.RETRIED_ERRORS.length > 0, "tool.mjs RETRIED_ERRORS");
  for (const code of T.RETRIED_ERRORS) assert.ok(E.ERROR_CODES.includes(code), code);
  assert.deepEqual([...T.RETRIED_ERRORS].sort(), ["balance_reserved", "rate_limited", "unavailable"]);
});
