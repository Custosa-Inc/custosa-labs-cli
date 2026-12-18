/* T29 break sweep item 1 (P5 C106, T29-P1-C999): get_result {"select": {"list": "checklist"}}, as check_schema's
 * next_step and index.lists name it, was refused by this inspector before it was sent: "select.list: is not in the
 * form the tool's input schema gives". The tool's list pattern is a hand copy of core's request.schema select.list,
 * and it lacked core's checklist (respond.CHECKLIST_LIST) and export (result_store.EXPORT) lists. The pattern is now
 * core's own, and these tests keep the named lists taken and anything else refused. */
import { test } from "node:test";
import assert from "node:assert/strict";
import AjvModule from "ajv";
import { RESULT_TOOL } from "../lib/inspector/tool.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const validate = new Ajv({ allErrors: false, strict: true }).compile(RESULT_TOOL.inputSchema);
const args = (list) => ({ goal: "check", session: "ps_abcdefghijklmnopqrstuv", select: { list } });

test("every list core's index can name passes the tool's input schema", () => {
  for (const list of ["checklist", "checklist#1-20", "export", "export#41", "fixes.own", "verdicts_unsettled",
    "readiness.by_practice", "state.to_commit", "report.decisions", "questions.rls-enabled", "concerns.access"]) {
    assert.ok(validate(args(list)), `${list}: ${JSON.stringify(validate.errors)}`);
  }
});

test("a list core does not name is still refused before it is sent", () => {
  for (const list of ["checklists", "export.all", "checklist#", "#1", "fixes", ""]) {
    assert.ok(!validate(args(list)), list);
  }
});
