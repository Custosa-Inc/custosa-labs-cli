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
