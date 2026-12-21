/* T29-P1-C670 item 3 (the owner's C666, no human in the loop): done means every applicable practice has a row. The
 * record tool's text no longer offers "or a person's answer" (core's ROWS_STEP says the same). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { RECORD_DESCRIPTION } from "../lib/inspector/tool.mjs";

test("the record tool's done text never offers a person's answer", () => {
  assert.doesNotMatch(RECORD_DESCRIPTION, /person/);
  assert.match(RECORD_DESCRIPTION, /no line in index\.practices says row owed\./);
});
