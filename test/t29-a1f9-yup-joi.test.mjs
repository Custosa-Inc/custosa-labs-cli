/* T29 A1F9: a parser cite says strips_unknown_keys. yup keeps unknown keys unless the schema has .noUnknown(),
 * .exact() or .stripUnknown(), or the call has stripUnknown: true, and yup's .strict() doesn't close it. Joi keeps them
 * with allowUnknown: true or on an empty Joi.object(), and valibot in objectWithRest. Each case was run on yup 1.7.1,
 * Joi 18.3.2 and valibot 1.6.0. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { citedFactRows } from "../lib/inspector/cite.mjs";

const key = Buffer.alloc(32, 9);
const YUP = 'import * as yup from "yup";';
const JOI = 'import Joi from "joi";';

/* The parser cite's result for the parse line (parse) and for the line that declares Input (schema). */
async function cites(head, call = "await Input.validate(body)", before = []) {
  const root = mkdtempSync(join(tmpdir(), "yup-joi-"));
  const lines = [...head, "export async function POST(req) {", "  const body = await req.json();", ...before, ...`  const input = ${call};`.split("\n"),
    "  return db.note.create({ data: { ...input, ownerId: session.user.id } });", "}"];
  writeFileSync(join(root, "route.ts"), `${lines.join("\n")}\n`);
  const at = (re) => lines.findIndex((line) => re.test(line)) + 1;
  const start = at(/^export async function POST/);
  const shape = { file: "route.ts", line: at(/\.\.\.input/), token: "...input" };
  const one = async (line, token) => (await citedFactRows(root, new Map([["route.ts", { path: "route.ts" }]]), key, [{
    rule: "write_fields", candidate: `route.ts:${start}`,
    handler: { value: "declared", file: "route.ts", line: start, token: "export" },
    data_shape: { value: "spread_parsed", ...shape },
    parser: { value: "strips_unknown_keys", file: "route.ts", line, token },
    owner_source: { value: "session", ...shape },
  }])).find((row) => row.field === "parser").cite;
  const declared = at(/\bInput\s*=/);
  return { parse: await one(at(/const input =/), "const input"), schema: declared ? await one(declared, "Input") : null };
}
const both = (value) => ({ parse: value, schema: value });

const KEEPS = {
  "yup by default": [[YUP, "const Input = yup.object({ a: yup.string() });"]],
  "yup, validateSync": [[YUP, "const Input = yup.object({ a: yup.string() });"], "Input.validateSync(body)"],
  "yup, cast": [[YUP, "const Input = yup.object({ a: yup.string() });"], "Input.cast(body)"],
  "yup, a default import of another name": [['import Y from "yup";', "const Input = Y.object({ a: Y.string() });"]],
  "yup, required": [['const Y = require("yup");', "const Input = Y.object({ a: Y.string() });"]],
  "yup, object by name": [['import { object, string } from "yup";', "const Input = object({ a: string() });"]],
  "yup, object by another name": [['import { object as shape, string } from "yup";', "const Input = shape({ a: string() });"]],
  "yup .shape()": [[YUP, "const Input = yup.object().shape({ a: yup.string() });"]],
  "yup with a type": [[YUP, "const Input = yup.object<Note>().shape({ a: yup.string() });"]],
  "yup .strict()": [[YUP, "const Input = yup.object({ a: yup.string() }).strict();"]],
  "yup .noUnknown(false)": [[YUP, "const Input = yup.object({ a: yup.string() }).noUnknown(false);"]],
  "yup opened again": [[YUP, "const Input = yup.object({ a: yup.string() }).noUnknown().noUnknown(false);"]],
  "yup, strict: true in the call": [[YUP, "const Input = yup.object({ a: yup.string() });"], "await Input.validate(body, { strict: true })"],
  "yup, stripUnknown: false in the call": [[YUP, "const Input = yup.object({ a: yup.string() });"], "await Input.validate(body, { stripUnknown: false })"],
  "yup, strict: true beside stripUnknown": [[YUP, "const Input = yup.object({ a: yup.string() });"], "await Input.validate(body, { stripUnknown: true, strict: true })"],
  "yup .strict() with stripUnknown in the call": [[YUP, "const Input = yup.object({ a: yup.string() }).strict();"], "await Input.validate(body, { stripUnknown: true })"],
  "yup .stripUnknown() with strict: true in the call": [[YUP, "const Input = yup.object({ a: yup.string() }).stripUnknown();"], "await Input.validate(body, { strict: true })"],
  "yup .stripUnknown() with stripUnknown: false in the call": [[YUP, "const Input = yup.object({ a: yup.string() }).stripUnknown();"], "await Input.validate(body, { stripUnknown: false })"],
  "yup .stripUnknown().strict()": [[YUP, "const Input = yup.object({ a: yup.string() }).stripUnknown().strict();"]],
  "yup over lines": [[YUP, "const Input = yup", "  .object({", "    a: yup.string(),", "  })", "  .required();"]],
  "yup through a name": [[YUP, "const Base = yup.object({ a: yup.string() });", "const Input = Base.shape({ b: yup.string() });"]],
  "yup through a name, .strict()": [[YUP, "const Base = yup.object({ a: yup.string() });", "const Input = Base.strict();"]],
  "yup, .noUnknown() only in a comment": [[YUP, "const Input = yup.object({ a: yup.string() }); // .noUnknown()"]],
  "yup, .noUnknown() on a field's schema": [[YUP, "const Input = yup.object({ a: yup.object({ b: yup.string() }).noUnknown() });"]],
  "Joi, allowUnknown in the call": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, { allowUnknown: true })"],
  "Joi, allowUnknown in the call, over lines": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, {\n    allowUnknown: true,\n  })"],
  "Joi, allowUnknown in options()": [[JOI, "const Input = Joi.object({ a: Joi.string() }).options({ allowUnknown: true });"]],
  "Joi.object() with no keys": [[JOI, "const Input = Joi.object();"], "await Input.validateAsync(body)"],
  "valibot objectWithRest": [['import * as v from "valibot";', "const Input = v.objectWithRest({ a: v.string() }, v.any());"], "v.parse(Input, body)"],
  "valibot looseObject by name": [['import { looseObject, parse, string } from "valibot";', "const Input = looseObject({ a: string() });"], "parse(Input, body)"],
};
for (const [what, args] of Object.entries(KEEPS)) {
  test(`a schema that keeps unknown keys fails the cite: ${what}`, async () => { assert.deepEqual(await cites(...args), both("failed")); });
}

const STRIPS = {
  "yup .noUnknown()": [[YUP, "const Input = yup.object({ a: yup.string() }).noUnknown();"]],
  "yup .noUnknown(true, message)": [[YUP, "const Input = yup.object({ a: yup.string() }).noUnknown(true, 'no');"]],
  "yup .stripUnknown()": [[YUP, "const Input = yup.object({ a: yup.string() }).stripUnknown();"]],
  "yup .exact()": [[YUP, "const Input = yup.object({ a: yup.string() }).exact();"]],
  "yup .noUnknown().strict() refuses them": [[YUP, "const Input = yup.object({ a: yup.string() }).noUnknown().strict();"]],
  "yup over lines, .noUnknown() after .shape()": [[YUP, "const Input = yup.object()", "  .shape({ a: yup.string() })", "  .noUnknown();"]],
  "yup over lines, .object() on the next": [[YUP, "const Input = yup", "  .object({ a: yup.string() })", "  .noUnknown();"]],
  "yup, closed through a name": [[YUP, "const Base = yup.object({ a: yup.string() });", "const Input = Base.noUnknown();"]],
  "yup, stripUnknown: true in the call": [[YUP, "const Input = yup.object({ a: yup.string() });"], "await Input.validate(body, { stripUnknown: true })"],
  "yup, stripUnknown: true in the call, over lines": [[YUP, "const Input = yup.object({ a: yup.string() });"], "await Input.validate(body, {\n    abortEarly: false,\n    stripUnknown: true,\n  })"],
  "Joi by default refuses them": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body)"],
  "Joi, stripUnknown beside allowUnknown": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, { allowUnknown: true, stripUnknown: true })"],
  "Joi.object().keys()": [[JOI, "const Input = Joi.object().keys({ a: Joi.string() });"], "await Input.validateAsync(body)"],
  "Joi, a field that is any object": [[JOI, "const Input = Joi.object({ a: Joi.object() });"], "await Input.validateAsync(body)"],
  "valibot object": [['import * as v from "valibot";', "const Input = v.object({ a: v.string() });"], "v.parse(Input, body)"],
  "zod's own .strict() in a file with no yup": [['import { z } from "zod";', "const Base = z.object({ a: z.string() }).passthrough();", "const Input = Base.strict();"], "Input.parse(body)"],
};
for (const [what, args] of Object.entries(STRIPS)) {
  test(`a schema that strips or refuses unknown keys stays ok: ${what}`, async () => {
    const got = await cites(...args);
    assert.equal(got.parse, "ok");
    if (/=\s*(?:yup|Joi|v)\s*\.\s*object/.test(args[0].join("\n").match(/Input.*/)?.[0] ?? "")) assert.equal(got.schema, "ok");
  });
}
test("a 1 MB file of calls that never close is read in linear time", async () => {
  const cpu = process.cpuUsage();
  assert.deepEqual(await cites([YUP, `const Input = ${"yup.object({ a: ".repeat(60_000)}`]), both("failed"));
  assert.equal((await cites([YUP, "const Input = yup.object({});"], "await Input.validate(body)", [`  ${"x.validate(".repeat(90_000)}`])).parse, "failed");
  const { user, system } = process.cpuUsage(cpu);
  assert.ok((user + system) / 1000 < 15_000, `used ${Math.round((user + system) / 1000)} ms of CPU`);
});
test("stripUnknown on one of a handler's two yup calls does not cover the other", async () => {
  const head = [YUP, "const Input = yup.object({ a: yup.string() });", "const Other = yup.object({ b: yup.string() });"];
  assert.equal((await cites(head, "await Input.validate(body)", ["  await Other.validate(body, { stripUnknown: true });"])).parse, "failed");
});

/* Joi's validate() throws nothing: it gives {value, error}, and value still holds the unknown keys it refused. Run on
 * Joi 18.3.2. */
const JOI_INPUT = [JOI, "const Input = Joi.object({ a: Joi.string() });"];
for (const [what, call, before = []] of [
  [".value", "Input.validate(body).value"],
  ["a second call checks its own error", "Input.validate(body).value", ["  if (Input.validate(body.other).error) return bad();"]],
  ["the word only in a comment", "Input.validate(body).value; // error"],
  ["another result's error", "checked.value", ["  const checked = Input.validate(body);", "  const other = Input.validate(query);", "  if (other.error) return bad(checked, error);"]],
  ["abortEarly", "Input.validate(body, { abortEarly: false }).value"],
]) {
  test(`a Joi validate() whose error nobody reads fails the cite: ${what}`, async () => { assert.deepEqual(await cites(JOI_INPUT, call, before), both("failed")); });
}
test("a Joi validate() whose value is taken by name with no error fails the cite", async () => {
  assert.deepEqual(await cites(JOI_INPUT, "value", ["  const { value } = Input.validate(body);"]), both("failed"));
});
for (const [what, call, before = []] of [
  ["error taken by name", "value", ["  const { error, value } = Input.validate(body);", "  if (error) return bad();"]],
  ["the result's error, taken by name later", "checked.value", ["  const checked = Input.validate(body);", "  const { error } = checked;", "  if (error) return bad();"]],
  ["the result's error, after ?.", "checked.value", ["  const checked = Input.validate(body);", "  if (checked?.error) return bad();"]],
  ["error under another name", "value", ["  const { error: bad, value } = Input.validate(body);", "  if (bad) return no();"]],
  ["the result's error", "checked.value", ["  const checked = Input.validate(body);", "  if (checked.error) return bad();"]],
  ["stripUnknown", "Input.validate(body, { stripUnknown: true }).value"],
  ["Joi.attempt throws", "Joi.attempt(body, Input)"],
]) {
  test(`a Joi validate() whose error is read stays ok: ${what}`, async () => { assert.equal((await cites(JOI_INPUT, call, before)).schema, "ok"); });
}
