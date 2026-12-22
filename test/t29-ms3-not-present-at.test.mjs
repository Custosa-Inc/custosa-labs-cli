/* T29 MS3 (a), core T29-P1-C1132: a not_present location answer may carry at, where the missing control should be.
 * The tool takes it under the same rules as a no_subject's at (path:line at lines the check cites), confirms each span
 * the same way, and sends none when one can't be confirmed, so core keeps the fail unplaced. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { INPUT_SCHEMA } from "../lib/inspector/tool.mjs";

const core = JSON.parse(readFileSync(new URL("./fixtures/contracts/fact_document.schema.293d2635.json", import.meta.url), "utf8"));

test("MS3 (a): the tool's input takes at on a not_present answer, never code or a location", async () => {
  const { default: AjvModule } = await import("ajv");
  const validate = new (AjvModule.default ?? AjvModule)({ strict: true }).compile(INPUT_SCHEMA);
  const one = (o) => validate({ goal: "check", session: "ps_abcdefghijklmnopqrstuv",
    answers: [{ object_id: "a-b@one", question_id: "location", answer: "not_present", location: null, ...o }] });
  assert.equal(one({ at: ["src/a.ts:1-3", "src/b.ts:4"] }), true);
  assert.equal(one({}), true);
  assert.equal(one({ at: [] }), false);
  assert.equal(one({ location: "src/a.ts:1" }), false);
  assert.equal(one({ at: ["src/a.ts:1"], code: "x_at" }), false);
  const nf = { object_id: "a-b@one", question_id: "location", answer: "not_found", location: null, at: ["src/a.ts:1"] };
  assert.equal(validate({ goal: "check", session: "ps_abcdefghijklmnopqrstuv", answers: [nf] }), false, "not_found takes no at");
  assert.match(INPUT_SCHEMA.properties.answers.description, /"not_present" .*at \(optional\): where the missing control should be/);
});

test("MS3 (a): core's fact schema, as synced, takes at on not_present", () => {
  assert.ok(JSON.stringify(core).includes('"enum":["no_subject","not_present"]'));
});
