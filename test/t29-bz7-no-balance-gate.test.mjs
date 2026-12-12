/* T29 BZ7 (owner 2026-12-12, T29-P1-C694: usage is the measure): the evaluator's balance gates no call, so the
 * inspector knows no balance refusal, retries none, and never adds a top-up link to an error. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ERROR_STATUS } from "../lib/inspector/client.mjs";

const read = (rel) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

test("BZ7: no balance refusal is a known evaluator error", () => {
  assert.ok(!Object.hasOwn(ERROR_STATUS, "insufficient_balance"));
  assert.ok(!Object.hasOwn(ERROR_STATUS, "balance_reserved"));
  const schema = JSON.parse(read("../lib/inspector/contracts/response.schema.json"));
  const codes = schema.$defs?.error_response?.properties?.error?.enum ?? schema.definitions?.error_response?.properties?.error?.enum;
  assert.ok(Array.isArray(codes) && codes.length > 0);
  assert.deepEqual(codes.filter((c) => c === "insufficient_balance" || c === "balance_reserved"), []);
  assert.deepEqual(Object.keys(ERROR_STATUS).sort(), [...codes].sort());
});

test("BZ7: no error text adds a top-up link, and nothing retries a balance refusal", () => {
  for (const file of ["../lib/inspector/server.mjs", "../lib/inspector/client.mjs", "../lib/inspector/tool.mjs"]) {
    const src = read(file);
    assert.doesNotMatch(src, /top_up_url|Top up:|balance_reserved|insufficient_balance/, file);
  }
});
