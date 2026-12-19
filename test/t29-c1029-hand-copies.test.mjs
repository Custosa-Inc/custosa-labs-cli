/* T29-P1-C1029 and C1042 (C1752 low 2): values core defines that the CLI still hand-copied, the four severities, the
 * goal lists, the note caps (300 and 500), the stack and need caps (40 and 60), the rows cap (500) and the practice id
 * pattern (report.mjs's {0,119} and rules.mjs's {0,63}), now come from core's enums.json through contracts.mjs. The
 * tool's schemas state core's values, and the source keeps no copy of them. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as C from "../lib/inspector/contracts.mjs";
import * as T from "../lib/inspector/tool.mjs";
import { MAX_TEXT } from "../lib/inspector/concerns.mjs";

const ENUMS = JSON.parse(readFileSync(new URL("../lib/inspector/contracts/enums.json", import.meta.url), "utf8"));
const source = (f) => readFileSync(new URL(`../lib/inspector/${f}`, import.meta.url), "utf8");

test("the tool's goal lists and rows cap are core's", () => {
  assert.deepEqual([...T.CHECK_GOALS], ENUMS.EVALUATION_GOALS);
  assert.deepEqual([...T.GUIDANCE_GOALS], ENUMS.ADVICE_GOALS);
  assert.deepEqual([...T.CHECK_GOALS, ...T.GUIDANCE_GOALS], ENUMS.GOALS);
  assert.equal(T.MAX_ROWS, ENUMS.MAX_ROWS);
  assert.deepEqual([...C.SEVERITIES], ENUMS.SEVERITIES);
});

test("the tool's schemas state core's severities, goals, caps and practice id pattern", () => {
  const p = T.INPUT_SCHEMA.properties;
  assert.equal(p.verdicts.items.properties.note.maxLength, ENUMS.MAX_VERDICT_NOTE);
  assert.equal(p.concerns.items.properties.note.maxLength, ENUMS.MAX_CONCERN_NOTE);
  assert.deepEqual(p.concerns.items.properties.proposed_severity.enum, ENUMS.SEVERITIES);
  assert.deepEqual(p.goal.enum, ENUMS.EVALUATION_GOALS);
  assert.equal(T.RECORD_INPUT_SCHEMA.properties.rows.maxItems, ENUMS.MAX_ROWS);
  const g = T.GUIDANCE_INPUT_SCHEMA.properties;
  assert.deepEqual(g.goal.enum, ENUMS.ADVICE_GOALS);
  assert.equal(g.stack.maxLength, ENUMS.MAX_STACK_LENGTH);
  assert.equal(g.stack.pattern, ENUMS.STACK_PATTERN);
  assert.equal(g.need.maxLength, ENUMS.MAX_NEED_LENGTH);
  assert.equal(g.need.pattern, ENUMS.NEED_PATTERN);
  const sel = T.RESULT_INPUT_SCHEMA.properties.select.properties;
  assert.deepEqual(sel.severity.enum, ENUMS.SEVERITIES);
  assert.equal(sel.practice.pattern, ENUMS.PRACTICE_ID_PATTERN);
  assert.deepEqual(T.QUERY_INPUT_SCHEMA.properties.severity.enum, ENUMS.SEVERITIES);
  const answer = T.ANSWER_INPUT_SCHEMA.properties.answers.items.properties;
  assert.equal(answer.note.maxLength, ENUMS.MAX_CONCERN_NOTE);
  assert.equal(answer.second_look.properties.reason.maxLength, ENUMS.MAX_CONCERN_NOTE);
});

test("report.mjs, rules.mjs and tool.mjs keep no hand copy of these values", () => {
  const copies = {
    "practice id pattern": /\^\[a-z0-9\]\[a-z0-9-\]\{0,(?:63|119)\}\$/,
    severities: /"critical",\s*"high",\s*"medium",\s*"low"/,
    "goal list": /"check",\s*"fix",\s*"verify"|"plan",\s*"pattern",\s*"explain"/,
    "note, stack or need cap": /maxLength:\s*(?:300|500|40|60)\b/,
    "rows cap": /MAX_ROWS\s*=\s*500\b/,
    "stack pattern": /"\^\[a-z0-9\]\+\(\[_-\]\[a-z0-9\]\+\)\*\$"/,
  };
  const found = [];
  for (const f of ["report.mjs", "rules.mjs", "tool.mjs"]) {
    const text = source(f);
    for (const [what, re] of Object.entries(copies)) if (re.test(text)) found.push(`${f}: ${what}`);
  }
  assert.deepEqual(found, []);
});

test("concerns.mjs cuts a kept note at core's concern note cap, and the tool's descriptions state core's note caps", () => {
  const found = [];
  if (/MAX_TEXT\s*=\s*500\b/.test(source("concerns.mjs"))) found.push("concerns.mjs: MAX_TEXT = 500");
  const tool = source("tool.mjs");
  for (const n of [300, 500]) if (tool.includes(`at most ${n} characters`)) found.push(`tool.mjs: "at most ${n} characters"`);
  assert.deepEqual(found, []);
  assert.equal(MAX_TEXT, ENUMS.MAX_CONCERN_NOTE);
  const p = T.INPUT_SCHEMA.properties;
  assert.ok(p.verdicts.description.includes(`one line of at most ${ENUMS.MAX_VERDICT_NOTE} characters`));
  assert.ok(p.concerns.description.includes(`one line of at most ${ENUMS.MAX_CONCERN_NOTE} characters`));
});
