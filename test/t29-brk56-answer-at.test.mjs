/* T29-P1-C1006 item 6 (P5 break sweep, T29-P5-C106 row 6): a no_subject location answer's at. The description said
 * "the spans you read that show it", and core's refusal for a line it never cites said "send that file's path without
 * the line", a form neither this input schema nor core's fact document takes. at takes one form, path:line or
 * path:line-line at lines the check cites; the description names it, and the input schema takes exactly core's
 * location form. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { INPUT_SCHEMA } from "../lib/inspector/tool.mjs";

const answers = INPUT_SCHEMA.properties.answers;
const at = answers.items.properties.at;
const core = JSON.parse(readFileSync(new URL("./fixtures/contracts/fact_document.schema.74c2f99d.json", import.meta.url), "utf8"));

test("brk56: answers.at takes core's location form, and only that", () => {
  const loc = core.$defs.location;
  assert.equal(at.items.pattern, loc.pattern);
  assert.equal(at.items.maxLength, loc.maxLength);
  const re = new RegExp(at.items.pattern);
  assert.ok(re.test("src/App.tsx:1-20") && re.test("src/App.tsx:4"));
  assert.ok(!re.test("src/App.tsx"), "a path alone is no span");
});

test("brk56: the description names the form at takes and never says any span you read", () => {
  const d = answers.description;
  assert.doesNotMatch(d, /spans you read/);
  assert.match(d, /path:line or path:line-line at lines the check cites/);
  assert.match(d, /never a path alone or a line you found yourself/);
  assert.match(d, /at \(optional\)/);
});
