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
  ["stripUnknown, whose value keeps them when another field is refused", "Input.validate(body, { stripUnknown: true }).value"],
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
  ["Joi.attempt throws", "Joi.attempt(body, Input)"],
]) {
  test(`a Joi validate() whose error is read stays ok: ${what}`, async () => { assert.equal((await cites(JOI_INPUT, call, before)).schema, "ok"); });
}

/* P3 T29-C2031 and C2032. Each shape was run on Joi 18.3.2 or yup 1.7.1. */
const ASYNC = "await Input.validateAsync(body)";
const YUP_INPUT = "const Input = yup.object({ a: yup.string() })";
const STILL_KEEPS = {
  "Joi.object().keys() with nothing": [[JOI, "const Input = Joi.object().keys();"], ASYNC],
  "Joi.object().keys(null)": [[JOI, "const Input = Joi.object().keys(null);"], ASYNC],
  "Joi.object().append() with nothing": [[JOI, "const Input = Joi.object().append();"], ASYNC],
  "Joi.object().append({})": [[JOI, "const Input = Joi.object().append({});"], ASYNC],
  "Joi.object<Note>()": [[JOI, "const Input = Joi.object<Note>();"], ASYNC],
  "Joi.object(null)": [[JOI, "const Input = Joi.object(null);"], ASYNC],
  "Joi.object(undefined)": [[JOI, "const Input = Joi.object(undefined);"], ASYNC],
  "an empty Joi.object() in a choice": [[JOI, "const Input = strictly ? Joi.object({ a: Joi.string() }) : Joi.object();"], ASYNC],
  "an empty Joi.object() of a renamed import": [['import J from "joi";', "const Input = J.object();"], ASYNC],
  "Joi, keys() with nothing on a schema with keys": [[JOI, "const Input = Joi.object({ a: Joi.string() }).keys();"], ASYNC],
  "Joi, keys() with nothing through a name": [[JOI, "const Base = Joi.object({ a: Joi.string() });", "const Input = Base.keys();"], ASYNC],
  "Joi, a pattern beside the keys": [[JOI, "const Input = Joi.object({ a: Joi.string() }).pattern(/./, Joi.any());"], ASYNC],
  "Joi, a pattern with a schema for its key": [[JOI, "const Input = Joi.object({ a: Joi.string() }).pattern(Joi.string(), Joi.any());"], ASYNC],
  "Joi .unknown() with a variable": [[JOI, "const Input = Joi.object({ a: Joi.string() }).unknown(flag);"], ASYNC],
  "Joi, allowUnknown in options kept in a name": [[JOI, "const options = { abortEarly: false, allowUnknown: true };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, allowUnknown in options over lines": [[JOI, "const options = {", "  abortEarly: false,", "  allowUnknown: true,", "};", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, allowUnknown in options spread in": [[JOI, "const options = { allowUnknown: true };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, { ...options })"],
  "Joi, allowUnknown in options spread into another name": [[JOI, "const base = { allowUnknown: true };", "const options = { ...base, abortEarly: false };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, allowUnknown in options on the call's next line": [[JOI, "const options = { allowUnknown: true };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(\n    body,\n    options,\n  )"],
  "Joi, allowUnknown in frozen options": [[JOI, "const options = Object.freeze({ allowUnknown: true });", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, allowUnknown in options put in the schema": [[JOI, "const options = { allowUnknown: true };", "const Input = Joi.object({ a: Joi.string() }).options(options);"], ASYNC],
  "Joi, allowUnknown in Joi.attempt's options": [[JOI, "const options = { allowUnknown: true };", "const Input = Joi.object({ a: Joi.string() });"], "Joi.attempt(body, Input, options)"],
  "Joi, a quoted allowUnknown": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], 'await Input.validateAsync(body, { "allowUnknown": true })'],
  "Joi, stripUnknown spread over by other options": [[JOI, "const options = { allowUnknown: true, stripUnknown: false };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, { stripUnknown: true, ...options })"],
  "Joi, allowUnknown set on options later": [[JOI, "const options = { abortEarly: false };", "options.allowUnknown = true;", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, options from another file": [[JOI, 'import { options } from "./options";', "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, options from a call": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, settings())"],
  "yup .exact() with cast": [[YUP, `${YUP_INPUT}.exact();`], "Input.cast(body)"],
  "yup .noUnknown() with cast and stripUnknown: false": [[YUP, `${YUP_INPUT}.noUnknown();`], "Input.cast(body, { stripUnknown: false })"],
  "yup .noUnknown() with a variable": [[YUP, `${YUP_INPUT}.noUnknown(flag);`]],
  "yup .stripUnknown() with strict in options kept in a name": [[YUP, "const options = { strict: true };", `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, options)"],
  "yup .stripUnknown() with strict in options two names away": [[YUP, "const base = { strict: true };", "const options = { ...base };", `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, options)"],
  "yup .stripUnknown() with options from another file": [[YUP, 'import { options } from "./options";', `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, options)"],
  "yup .stripUnknown() with strict in the file's own helper": [[YUP, "function read(schema, body) {", "  return schema.validateSync(body, { strict: true });", "}", `${YUP_INPUT}.stripUnknown();`], "read(Input, body)"],
  "yup .stripUnknown() with strict in a helper's settings": [[YUP, "const read = makeReader({ strict: true });", `${YUP_INPUT}.stripUnknown();`], "read(Input, body)"],
  "yup .stripUnknown() with a strict shorthand": [[YUP, "const strict = true;", `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, { strict })"],
};
for (const [what, args] of Object.entries(STILL_KEEPS)) {
  test(`P3 C2031: a schema that keeps unknown keys fails the cite: ${what}`, async () => { assert.deepEqual(await cites(...args), both("failed")); });
}
test("P3 C2031: an empty Joi.object() built in the handler fails the cite", async () => {
  assert.equal((await cites([JOI], "await Joi.object().validateAsync(body)")).parse, "failed");
});
const STILL_CLOSED = {
  "Joi.object().append({...})": [[JOI, "const Input = Joi.object().append({ a: Joi.string() });"], ASYNC],
  "Joi.object<Note>().keys({...})": [[JOI, "const Input = Joi.object<Note>().keys({ a: Joi.string() });"], ASYNC],
  "Joi.object({}) refuses every key": [[JOI, "const Input = Joi.object({});"], ASYNC],
  "Joi, empty objects and patterns in fields": [[JOI, "const Input = Joi.object({", "  a: Joi.object().pattern(Joi.string(), Joi.any()),", "  b: Joi.array().items(Joi.object()),", "  c: Joi.alternatives().try(Joi.object(), Joi.string()),", "});"], ASYNC],
  "Joi, a string's pattern": [[JOI, 'const Slug = Joi.string().pattern(/^[a-z]+$/, "slug");', "const Input = Joi.object({ a: Slug, b: Joi.string().pattern(/x/, { invert: true }) });"], ASYNC],
  "Joi, a Map's own keys()": [JOI_INPUT, ASYNC, ["  const m = new Map(rows);", "  log([...m.keys()], req.headers.keys());"]],
  "Joi .unknown(false)": [[JOI, "const Input = Joi.object({ a: Joi.string() }).unknown(false);"], ASYNC],
  "Joi, plain options kept in a name": [[JOI, "const options = { abortEarly: false };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, plain options spread in": [[JOI, "const options = { abortEarly: false } as const;", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, { ...options, convert: true })"],
  "Joi, allowUnknown: false in options kept in a name": [[JOI, "const options = { allowUnknown: false };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, stripUnknown beside allowUnknown in options kept in a name": [[JOI, "const options = { allowUnknown: true, stripUnknown: true };", "const Input = Joi.object({ a: Joi.string() });"], "await Input.validateAsync(body, options)"],
  "Joi, loose options that the handler does not name": [[JOI, "const loose = { allowUnknown: true };", "const Input = Joi.object({ a: Joi.string() });"], ASYNC],
  "yup .noUnknown() with cast": [[YUP, `${YUP_INPUT}.noUnknown();`], "Input.cast(body)"],
  "yup .noUnknown(message)": [[YUP, `${YUP_INPUT}.noUnknown("no");`]],
  "yup .stripUnknown() with plain options kept in a name": [[YUP, "const options = { abortEarly: false };", `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, options)"],
  "yup .stripUnknown() with strict: true in another function": [[YUP, `${YUP_INPUT}.stripUnknown();`, "export async function GET() {", "  return ai.run({ tools: [{ name: 'x', strict: true }] });", "}"]],
  "yup .stripUnknown() with strict: true in another client's options": [[YUP, "const ai = new Client({ strict: true });", `${YUP_INPUT}.stripUnknown();`]],
};
for (const [what, args] of Object.entries(STILL_CLOSED)) {
  test(`P3 C2031: a schema that strips or refuses unknown keys stays ok: ${what}`, async () => { assert.equal((await cites(...args)).parse, "ok"); });
}

const BOTH = [JOI, YUP, "const Input = Joi.object({ a: Joi.string() });", "const Other = yup.object({ a: yup.string() }).noUnknown();"];
const UNREAD = {
  "awaited, value by name": [JOI_INPUT, "value", ["  const { value } = await Input.validate(body);"]],
  "awaited, .value": [JOI_INPUT, "(await Input.validate(body)).value"],
  "awaited, the result's value": [JOI_INPUT, "r.value", ["  const r = await Input.validate(body);"]],
  "awaited, in a file with yup too": [BOTH, "(await Input.validate(body)).value"],
  "awaited, in a file that names yup only in a comment": [[...JOI_INPUT, "// was yup"], "(await Input.validate(body)).value"],
  "set later, another error in the handler": [JOI_INPUT, "r.value", ["  let r;", "  r = Input.validate(body);", "  if (!r) return res.status(500).json({ error: 'oops' });"]],
  "set later, no error at all": [JOI_INPUT, "r.value", ["  let r;", "  r = Input.validate(body);"]],
  "set twice, only the first one's error read": [JOI_INPUT, "r.value", ["  let r = Input.validate(query);", "  if (r.error) return bad();", "  r = Input.validate(body);"]],
  "taken out into names set before, no error": [JOI_INPUT, "value", ["  let value;", "  ({ value } = Input.validate(body));", "  log({ error: 1 });"]],
  "handed to a helper": [JOI_INPUT, "pick(Input.validate(body))", ["  log(error);"]],
  "error taken and not used": [JOI_INPUT, "value", ["  const { error, value } = Input.validate(body);"]],
  "error taken and not used, a catch has its own": [JOI_INPUT, "value", ["  const { error, value } = Input.validate(body);", "  try { await ping(); } catch (error) { log(error); }"]],
  "error taken and not used, one in a string and a key": [JOI_INPUT, "value", ["  const { error, value } = Input.validate(body);", "  log('error', { error: 1 }, console.error);"]],
  "a chain built in the handler": [[JOI], "Joi.object({ a: Joi.string() }).required().validate(body).value"],
};
for (const [what, args] of Object.entries(UNREAD)) {
  test(`P3 C2032: a Joi validate() whose error nobody reads fails the cite: ${what}`, async () => { assert.equal((await cites(...args)).parse, "failed"); });
}
const READ = {
  "awaited, error by name": [JOI_INPUT, "value", ["  const { error, value } = await Input.validate(body);", "  if (error) return bad();"]],
  "awaited, the result's error": [JOI_INPUT, "r.value", ["  const r = await Input.validate(body);", "  if (r.error) return bad();"]],
  "r['error']": [JOI_INPUT, "r.value", ["  const r = Input.validate(body);", "  if (r['error']) return bad();"]],
  "r?.['error']": [JOI_INPUT, "r.value", ["  const r = Input.validate(body);", '  if (r?.["error"]) return bad();']],
  "set later": [JOI_INPUT, "r.value", ["  let r;", "  r = Input.validate(body);", "  if (r.error) return bad();"]],
  "taken out into names set before": [JOI_INPUT, "value", ["  let value, error;", "  ({ value, error } = Input.validate(body));", "  if (error) return bad();"]],
  "a member set": [JOI_INPUT, "ctx.r.value", ["  ctx.r = Input.validate(body);", "  if (ctx.r.error) return bad();"]],
  "a chain built in the handler": [[JOI, "const Input = Joi.object({ a: Joi.string() });"], "value", ["  const { error, value } = Joi.object({ a: Joi.string().pattern(/[(]/) }).required().validate(body);", "  if (error) return bad();"]],
  "a choice between two schemas": [[...JOI_INPUT, "const Edit = Joi.object({ b: Joi.string() });"], "value", ["  const { error, value } = isNew ? Input.validate(body) : Edit.validate(body);", "  if (error) return bad();"]],
  "with a type": [JOI_INPUT, "r.value", ["  const r: Joi.ValidationResult<Note> = Input.validate(body);", "  if (r.error) throw r.error;"]],
  "nested names": [JOI_INPUT, "a", ["  const { value: { a }, error } = Input.validate(body);", "  if (error) return bad();"]],
  "a form's own validate()": [JOI_INPUT, ASYNC, ["  await form.validate();"]],
};
for (const [what, args] of Object.entries(READ)) {
  test(`P3 C2032: a Joi validate() whose error is read stays ok: ${what}`, async () => { assert.equal((await cites(...args)).parse, "ok"); });
}
test("P3 C2032: yup's awaited validate() in a file with Joi too stays ok, since it throws", async () => {
  assert.equal((await cites([...BOTH, "const Last = Other.required();"], "await Other.validate(body)")).parse, "ok");
  assert.equal((await cites([...BOTH, "const Last = Other.required();"], "await Last.validate(body)")).parse, "ok");
});

/* P3 T29-C2048. Each shape was run on Joi 18.3.2 or yup 1.7.1 and keeps an unknown key. */
const JOI_A = "const Input = Joi.object({ a: Joi.string() });";
const CHANGES = {
  "a computed key": ['opts["allowUnknown"] = true;'],
  "Object.assign": ["Object.assign(opts, { allowUnknown: true });"],
  "a logical assignment": ["opts.allowUnknown ||= true;"],
  "a destructuring assignment": ["({ on: opts.allowUnknown } = flags);"],
  "an array destructuring assignment": ["[opts.allowUnknown] = [true];"],
  "Reflect.set": ['Reflect.set(opts, "allowUnknown", true);'],
  "Object.defineProperty": ['Object.defineProperty(opts, "allowUnknown", { value: true, enumerable: true });'],
  "an alias": ["const same = opts;", 'same["allowUnknown"] = true;'],
  "an alias in an object": ["const all = { opts };", 'all.opts["allowUnknown"] = true;'],
  "a loop over keys": ["for (const k of names) opts[k] = true;"],
  "a loop that sets it": ["for (opts.allowUnknown of [true]);"],
  "a block": ["if (flag) {", "  opts[key] = true;", "}"],
  "a function called at the top": ["function loosen() {", '  opts["allowUnknown"] = true;', "}", "loosen();"],
  "a function it is passed to": ["loosen(opts);"],
  "a template string": ["log(`${Object.assign(opts, more)}`);"],
  "a new value that is not first on its line": ["if (flag) opts = more;"],
  "another file's changes spread first": ["Object.assign(opts, more);", "const last = { ...opts };"],
};
for (const [what, change] of Object.entries(CHANGES)) {
  test(`P3 C2048: Joi options changed at the top of the file fail the cite: ${what}`, async () => {
    const options = what.includes("spread first") ? "last" : "opts";
    assert.deepEqual(await cites([JOI, "let opts = {};", ...change, JOI_A], `await Input.validateAsync(body, ${options})`), both("failed"));
  });
  test(`P3 C2048: Joi options changed at the top of the file fail the cite through .prefs(): ${what}`, async () => {
    const options = what.includes("spread first") ? "last" : "opts";
    assert.deepEqual(await cites([JOI, "let opts = {};", ...change, `const Input = Joi.object({ a: Joi.string() }).prefs(${options});`], ASYNC), both("failed"));
  });
}
const OTHER_WAYS = {
  "options with a computed key": [[JOI, "const opts = { [key]: true };", JOI_A], "await Input.validateAsync(body, opts)"],
  "options from another file in .options()": [[JOI, 'import { opts } from "./opts";', "const Input = Joi.object({ a: Joi.string() }).options(opts);"], ASYNC],
  "changed options in Joi.defaults": [[JOI, "const opts = {};", "Object.assign(opts, more);", "const J = Joi.defaults((s) => s.options(opts));", "const Input = J.object({ a: J.string() });"], ASYNC],
  "changed options, validateAsync by a quoted name": [[JOI, "const opts = {};", "Object.assign(opts, more);", JOI_A], 'await Input["validateAsync"](body, opts)'],
  "changed options, validateAsync.call": [[JOI, "const opts = {};", "Object.assign(opts, more);", JOI_A], "await Input.validateAsync.call(Input, body, opts)"],
  "yup, changed options spread in before stripUnknown: true": [[YUP, "const opts = {};", "tune(opts);", `${YUP_INPUT};`], "await Input.validate(body, { ...opts, stripUnknown: true })"],
  "yup, options changed by a computed key": [[YUP, "const opts = {};", 'opts["strict"] = true;', `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, opts)"],
};
for (const [what, args] of Object.entries(OTHER_WAYS)) {
  test(`P3 C2048: options that may keep unknown keys fail the cite: ${what}`, async () => { assert.equal((await cites(...args)).parse, "failed"); });
}
const SPEC_CHANGES = {
  "Object.assign": ["Object.assign(Input.spec, cfg);"],
  "a function called at the top": ["function setup() { Object.assign(Input.spec, cfg); }", "setup();"],
  "a function called in a declaration": ["function setup() {", "  Object.assign(Input.spec, cfg);", "}", "const done = setup();"],
  "a declaration's own value": ["const done = Object.assign(Input.spec, cfg);"],
  "an arrow function called at the top": ["const setup = () => tune(Input, cfg);", "setup();"],
  "a call after a function on its line": ["function setup() { tune(Input, cfg); } setup();"],
  "a call after a declaration on its line": ["const n = 1; tune(Input, cfg);"],
  "an async function called where it is made": ["const done = (async () => { tune(Input, cfg); })();"],
  "a block": ["if (flag) {", "  tune(Input, cfg);", "}"],
  "a loop": ["for (const k of keys) tune(Input, cfg);"],
};
for (const [what, change] of Object.entries(SPEC_CHANGES)) {
  test(`P3 C2048: strict put on a yup schema at the top of the file fails the cite: ${what}`, async () => {
    assert.deepEqual(await cites([YUP, "const cfg = { strict: true };", `${YUP_INPUT}.stripUnknown();`, ...change]), both("failed"));
  });
}
test("P3 C2048: a yup schema's spec changed by a computed key fails the cite", async () => {
  assert.deepEqual(await cites([YUP, `${YUP_INPUT}.stripUnknown();`, 'Input.spec["strict"] = true;']), both("failed"));
});
const UNREAD_CALLS = {
  "validate?.()": [JOI_INPUT, "Input.validate?.(body).value"],
  "validate.call()": [JOI_INPUT, "Input.validate.call(Input, body).value"],
  "validate.apply()": [JOI_INPUT, "Input.validate.apply(Input, [body]).value"],
  "a quoted validate": [JOI_INPUT, "Input['validate'](body).value"],
  "a quoted validate after ?.": [JOI_INPUT, 'Input?.["validate"](body).value'],
  "validate.bind()": [JOI_INPUT, "Input.validate.bind(Input)(body).value"],
  "validate kept in a name": [JOI_INPUT, "check.call(Input, body).value", ["  const check = Input.validate;"]],
  "validate taken out by name": [JOI_INPUT, "validate.call(Input, body).value", ["  const { validate } = Input;"]],
  "error taken from the result and not used": [JOI_INPUT, "r.value", ["  const r = Input.validate(body);", "  const { error } = r;"]],
  "an empty object of an extended Joi": [['import BaseJoi from "joi";', "const J = BaseJoi.extend(dates);", "const Input = J.object();"], ASYNC],
  "an empty object of a Joi with defaults, twice renamed": [[JOI, "const K = Joi.defaults((s) => s.required());", "const J = K;", "const Input = J.object();"], ASYNC],
};
for (const [what, args] of Object.entries(UNREAD_CALLS)) {
  test(`P3 C2048: a Joi value that may keep unknown keys fails the cite: ${what}`, async () => { assert.equal((await cites(...args)).parse, "failed"); });
}
const WITH_OPTS = "await Input.validateAsync(body, opts)";
const PLAIN_OPTS = "const opts = { abortEarly: false };";
const UNCHANGED = {
  "options nothing changes": [[JOI, PLAIN_OPTS, JOI_A], WITH_OPTS],
  "options with a type, exported": [[JOI, "export const opts: Joi.AsyncValidationOptions = { abortEarly: false };", JOI_A], WITH_OPTS],
  "options exported in a list": [[JOI, PLAIN_OPTS, JOI_A, "export { opts, Input };"], WITH_OPTS],
  "options in module.exports": [[JOI, PLAIN_OPTS, JOI_A, "module.exports = { opts, Input };"], WITH_OPTS],
  "options used by two calls": [[JOI, PLAIN_OPTS, JOI_A, "export async function PUT(req) {", "  return save(await Input.validateAsync(req.body, opts));", "}"], WITH_OPTS],
  "options cast to a type in the call": [[JOI, PLAIN_OPTS, JOI_A], "await Input.validateAsync(body, opts as Joi.AsyncValidationOptions)"],
  "Joi, changed options spread in before stripUnknown: true": [[JOI, "const opts = {};", "tune(opts);", JOI_A], "await Input.validateAsync(body, { ...opts, stripUnknown: true })"],
  "options spread into others": [[JOI, PLAIN_OPTS, "const more = { ...opts, convert: false };", JOI_A], "await Input.validateAsync(body, more)"],
  "options named in a string and in comments": [[JOI, "/* opts are", "   opts for Joi", "*/", PLAIN_OPTS, 'const text = "bad opts";', JOI_A, "// opts"], WITH_OPTS],
  "options one of whose settings is read": [[JOI, PLAIN_OPTS, "log(opts.abortEarly);", JOI_A], WITH_OPTS],
  "options in .prefs()": [[JOI, PLAIN_OPTS, "const Input = Joi.object({ a: Joi.string() }).prefs(opts);"], ASYNC],
  "a router's own options()": [[JOI, 'router.options("/notes", cors());', JOI_A], ASYNC],
  "a key and a member of the same name": [[JOI, PLAIN_OPTS, "setup({ opts: 1 }, app.opts);", JOI_A], WITH_OPTS],
  "validate?.() with its error read": [JOI_INPUT, "r.value", ["  const r = Input.validate?.(body);", "  if (r.error) return bad();"]],
  "a quoted validate with its error read": [JOI_INPUT, "r.value", ["  const r = Input['validate'](body);", "  if (r.error) return bad();"]],
  "an extended Joi's object with keys": [['import BaseJoi from "joi";', "const J = BaseJoi.extend(dates);", "const Input = J.object({ a: J.string() });"], ASYNC],
  "yup, strict: true in a client that a top statement does not name": [[YUP, "const ai = new Client({ strict: true });", `${YUP_INPUT}.stripUnknown();`, "app.use(cors());", "export type Note = yup.InferType<typeof Input>;"]],
  "yup, strict: true in another function and another schema": [[YUP, `${YUP_INPUT}.stripUnknown();`, "const Other = yup.object({ b: yup.string() });", "export async function GET() {", "  return ai.run({ tools: [{ strict: true }] });", "}"]],
};
for (const [what, args] of Object.entries(UNCHANGED)) {
  test(`P3 C2048: a closed schema stays ok: ${what}`, async () => { assert.equal((await cites(...args)).parse, "ok"); });
}

/* P3 T29-C2059 low 1: only a yup or Joi schema's own options(), validate() and the like leave the options they take as
 * they are. A helper's may change them. Each was run on Joi 18.3.2 and keeps an unknown key. */
const HELPER = 'const helper = { options(x) { x["allowUnknown"] = true; } };';
const HELPERS = {
  "options()": [HELPER, "helper.options(opts);"],
  "options?.()": [HELPER, "helper.options?.(opts);"],
  "a quoted options": [HELPER, 'helper["options"](opts);'],
  "validate()": ["const helper = { validate(x) { Object.assign(x, more); } };", "helper.validate(opts);"],
  "prefs()": ['const helper = { prefs(x) { Reflect.set(x, "allowUnknown", true); } };', "helper.prefs(opts);"],
  "a second argument": ["const helper = { validate(a, x) { Object.assign(x, more); } };", "helper.validate(1, opts);"],
  "another file's": ['import { helper } from "./helper";', "helper.options(opts);"],
  "a member": [`const lib = { helper: { options(x) { x["allowUnknown"] = true; } } };`, "lib.helper.options(opts);"],
  "what a call gives": ["const make = () => ({ options(x) { Object.assign(x, more); } });", "make().options(opts);"],
  "a class": ["class Helper { options(x) { Object.assign(x, more); } }", "new Helper().options(opts);"],
  "in brackets": [HELPER, "(helper).options(opts);"],
  "a choice that starts with Joi": [HELPER, "const either = Joi && helper;", "either.options(opts);"],
  "a parameter named as a schema": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "const tune = (Same) => Same.options(opts);", "tune(helper);"],
  "a typed parameter named as a schema": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "function tune(Same: Tuner): void { Same.options(opts); }", "tune(helper);"],
  "a taken out parameter named as a schema": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "const tune = ({ Same }) => { Same.options(opts); };", "tune({ Same: helper });"],
  "a parameter named as a schema, in a template string": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "String(`${((Same) => Same.options(opts))(helper)}`);"],
  "a name that is a schema at first": [HELPER, "let same = Joi.object({ a: Joi.string() });", "if (flag) same = helper;", "same.options(opts);"],
  "a schema whose options() is replaced": ["const Same = Joi.object({ a: Joi.string() });", "Same.options = (x) => Object.assign(x, more);", "Same.options(opts);"],
  "a schema a helper is assigned to": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "Object.assign(Same, helper);", "Same.options(opts);"],
  "a schema a helper is put behind by __proto__": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "Same.__proto__ = helper;", "Same.options(opts);"],
  "a schema a helper is put behind by __proto__ in a condition": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "if (flag) Same.__proto__ ??= helper;", "Same.options(opts);"],
  "a schema a helper is put behind by a quoted __proto__": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "Same['__proto__'] = helper;", "Same.options(opts);"],
  "a schema a helper is put behind by __proto__ in double quotes and spaces": [HELPER, "const Same = Joi.object({ a: Joi.string() });", 'Same [ "__proto__" ] ??= helper;', "Same.options(opts);"],
  "a schema a helper is put behind by __proto__ in a template string": [HELPER, "const Same = Joi.object({ a: Joi.string() });", "Same[`__proto__`] = helper;", "Same.options(opts);"],
  "a schema whose quoted options() is replaced": ["const Same = Joi.object({ a: Joi.string() });", "Same['options'] = (x) => Object.assign(x, more);", "Same.options(opts);"],
  "what Joi.attempt gives back": [HELPER, "Joi.attempt(helper, Joi.any()).options(opts);"],
};
for (const [what, change] of Object.entries(HELPERS)) {
  test(`P3 C2059: Joi options a helper may change fail the cite: ${what}`, async () => {
    const head = [JOI, "const more = { [key]: true };", "const opts = {};", ...change];
    assert.deepEqual(await cites([...head, JOI_A], WITH_OPTS), both("failed"));
    assert.deepEqual(await cites([...head, "const Input = Joi.object({ a: Joi.string() }).prefs(opts);"], ASYNC), both("failed"));
  });
}
const RECEIVERS = {
  "Joi by its own name": ["Joi.object({ a: Joi.string() }).prefs(opts);"],
  "a schema of this file": ["const Other = Joi.object({ b: Joi.string() });", "Other.options(opts);"],
  "a longer chain over lines": ["const Other = Joi", "  .object<Note>({ b: Joi.string() })", "  .required()", "  .prefs(opts);"],
  "through names": ["const Base = Joi.object({ b: Joi.string() }) as Joi.ObjectSchema<Note>;", "const Other = Base.keys({ c: Joi.string() });", "Other.concat(Base).validate(1, opts);"],
  "Joi.attempt": ["Joi.attempt(1, Joi.number(), opts);"],
  "an optional call": ["const Other = Joi.object({ b: Joi.string() });", "Other?.options?.(opts);"],
  "a type of the same name": ["const Other = Joi.object({ b: Joi.string() });", "type Other = Joi.extractType<typeof Other>;", "Other.validate(1, opts);"],
  "in a condition": ["const Other = Joi.object({ b: Joi.string() });", "if (Other.validate(1, opts).error) {", "  stop();", "}"],
  "spread": ["const Other = Joi.object({ b: Joi.string() });", "const all = { ...Other.validate(1, opts) };"],
  "a renamed Joi": ["const J = Joi.extend(dates);", "J.object({ b: J.string() }).options(opts);"],
  "a required Joi": ['const Hapi = require("@hapi/joi");', "Hapi.object({ b: Hapi.string() }).options(opts);"],
};
for (const [what, more] of Object.entries(RECEIVERS)) {
  test(`P3 C2059: options that only Joi schemas take stay ok: ${what}`, async () => {
    assert.deepEqual(await cites([JOI, PLAIN_OPTS, ...more, JOI_A], WITH_OPTS), both("ok"));
  });
}
test("P3 C2059: options that yup's object() by name takes stay ok, a helper's fail", async () => {
  const head = ['import { object, string } from "yup";', PLAIN_OPTS, "const Input = object({ a: string() }).stripUnknown();"];
  assert.equal((await cites([...head, "object({ b: string() }).validate(1, opts);"], "await Input.validate(body, opts)")).parse, "ok");
  assert.equal((await cites([...head, "helper.validate(1, opts);"], "await Input.validate(body, opts)")).parse, "failed");
});

/* P3 T29-C2059 low 2: a name or a key written with an escape is not read, so it fails. Each keeps an unknown key. */
const ESCAPED = {
  "\\u in a string key": ['const opts = { "allow\\u0055nknown": true };'],
  "\\u{} in a string key": ["const opts = { 'allow\\u{55}nknown': true };"],
  "\\u{} with zeros": ["const opts = { 'allow\\u{00055}nknown': true };"],
  "\\x in a string key": ['const opts = { "allow\\x55nknown": true };'],
  "a letter escaped as itself": ['const opts = { "allow\\Unknown": true };'],
  "an octal escape": ['const opts = { "allow\\125nknown": true };'],
  "a string over lines": ['const opts = { "allow\\', 'Unknown": true };'],
  "\\u in a key": ["const opts = { allow\\u0055nknown: true };"],
  "\\u{} in a key": ["const opts = { \\u{61}llowUnknown: true };"],
  "\\u in a member": ["const opts = {};", "opts.allow\\u0055nknown = true;"],
  "in a template string's code": ["const opts = {};", "log(`${opts.allow\\u0055nknown = true}`);"],
};
for (const [what, change] of Object.entries(ESCAPED)) {
  test(`P3 C2059: an escape in a name or a key fails the cite, Joi: ${what}`, async () => {
    assert.deepEqual(await cites([JOI, ...change, JOI_A], WITH_OPTS), both("failed"));
  });
}
const ESCAPED_ELSEWHERE = {
  "yup, a string key": [[YUP, 'const opts = { "stri\\u0063t": true };', `${YUP_INPUT}.stripUnknown();`], "await Input.validate(body, opts)"],
  "yup, .noUnknown() undone": [[YUP, `${YUP_INPUT}.noUnknown().no\\u0055nknown(false);`]],
  "Joi, in the call": [[JOI, JOI_A], 'await Input.validateAsync(body, { "allow\\u0055nknown": true })'],
  "Joi's package": [['const J = require("jo\\u0069");', "const Input = J.object();"], ASYNC],
};
for (const [what, args] of Object.entries(ESCAPED_ELSEWHERE)) {
  test(`P3 C2059: an escape in a name or a key fails the cite: ${what}`, async () => { assert.deepEqual(await cites(...args), both("failed")); });
}
const HARMLESS_ESCAPES = {
  "a message": 'const text = "Caf\\u0065 is \\u201copen\\u201d";',
  "a word with an accent": 'const text = { "caf\\u00e9": 1 };',
  "a line end": 'const text = ["\\n", "\\t", "a\\nb", "\\x1b[31m"];',
  "a regex": "const ok = /^[\\u0041-\\u005a\\x61-\\x7a]+$/;",
  "a regex a function returns": "const ok = (s) => { return /\\u0041llow/.test(s); };",
  "a comment": "const n = 1; // allow\\u0055nknown",
  "a comment over lines": "/* allow\\u0055nknown\n   \"allow\\u0055nknown\" */",
};
for (const [what, line] of Object.entries(HARMLESS_ESCAPES)) {
  test(`P3 C2059: an escape that hides no name stays ok: ${what}`, async () => {
    assert.deepEqual(await cites([JOI, ...line.split("\n"), JOI_A], ASYNC), both("ok"));
    assert.deepEqual(await cites([YUP, ...line.split("\n"), `${YUP_INPUT}.noUnknown();`]), both("ok"));
  });
}
