/* T29 A1F3 (P3 T29-C1840 med 1): a parser cite says strips_unknown_keys, so it is ok only when no loose schema is
 * parsed there. CH-C10-2 looked up only names declared with z.object(, strictObject( or a class, so a name declared
 * with z.looseObject(...), Base.passthrough() or as an alias of one read ok. Each is failed now; the strict twins stay
 * ok. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { citedFactRows } from "../lib/inspector/cite.mjs";

const key = Buffer.alloc(32, 9);
let n = 0;

/* A route file whose handler parses `used`, after `head` (the schema lines). Gives the parser cite's result: of the
 * parse line, or of line `citeLine` when given. */
async function parserCite(head, used, { citeLine = null, token = `${used}.parse`, extra = [] } = {}) {
  const root = mkdtempSync(join(tmpdir(), "loose-names-"));
  const path = `app/r${n += 1}/route.ts`;
  const lines = [
    'import { z } from "zod";', ...head,
    "export async function POST(req) {",
    ...extra,
    `  const input = ${used}.parse(await req.json());`,
    "  return db.note.create({ data: { ...input, ownerId: (await auth()).user.id } });",
    "}",
  ];
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), `${lines.join("\n")}\n`);
  const start = head.length + 2;
  const parse = start + extra.length + 1;
  const shape = { file: path, line: parse + 1, token: "...input" };
  const rows = await citedFactRows(root, new Map([[path, { path }]]), key, [{
    rule: "write_fields", candidate: `${path}:${start}`,
    handler: { value: "declared", file: path, line: start, token: "export" },
    data_shape: { value: "spread_parsed", ...shape },
    parser: { value: "strips_unknown_keys", file: path, line: citeLine ?? parse, token },
    owner_source: { value: "session", ...shape },
  }]);
  return rows.find((r) => r.field === "parser").cite;
}

const LOOSE = {
  "z.looseObject": ["const Loose = z.looseObject({ title: z.string() });"],
  "exported, over lines": ["export const Loose = z.looseObject({", "  title: z.string(),", "});"],
  "after a line ending in =": ["const Loose =", "  z.looseObject({ title: z.string() });"],
  "an arrow and a JSON.parse inside": ["const Loose = z.looseObject({ title: z.string().transform((v) => JSON.parse(v)) });"],
  "a typed const": ["const Loose: z.ZodTypeAny = z.looseObject({ title: z.string() });"],
  "Base.passthrough()": ["const Base = z.object({ title: z.string() });", "const Loose = Base.passthrough();"],
  "Base.catchall()": ["const Base = z.object({ title: z.string() });", "const Loose = Base.catchall(z.any());"],
  "Base.extend().loose() over lines": ["const Base = z.object({ title: z.string() });", "const Loose = Base", "  .extend({ body: z.string() })", "  .loose();"],
  "an alias of a loose name": ["const Open = z.looseObject({ title: z.string() });", "const Loose = Open;"],
  "a loose name extended": ["const Open = z.object({ title: z.string() }).passthrough();", "const Loose = Open.extend({ body: z.string() });"],
};
for (const [what, head] of Object.entries(LOOSE)) {
  test(`a parse call naming a loose schema is failed: ${what}`, async () => {
    assert.equal(await parserCite(head, "Loose"), "failed");
  });
}

test("a cited strict schema is failed when the handler also uses a loose one the file derives", async () => {
  const head = ["const Input = z.object({ title: z.string() }).strict();", "const Loose = Input.passthrough();"];
  assert.equal(await parserCite(head, "Loose", { citeLine: 2, token: "const Input", extra: ["  Input.safeParse({});"] }), "failed");
});

const STRICT = {
  "z.object": ["const Input = z.object({ title: z.string() });"],
  "z.object after a line ending in =": ["const Input =", "  z.object({ title: z.string() });"],
  "Base.extend()": ["const Base = z.object({ title: z.string() });", "const Input = Base.extend({ body: z.string() });"],
  "a loose name made strict again": ["const Open = z.looseObject({ title: z.string() });", "const Input = Open.strict();"],
  "a loose schema the handler does not use": ["const Input = z.object({ title: z.string() });", "const Loose = Input.passthrough();"],
};
for (const [what, head] of Object.entries(STRICT)) {
  test(`a parse call naming a closed schema stays ok: ${what}`, async () => {
    assert.equal(await parserCite(head, "Input"), "ok");
  });
}

test("a handler that is itself a const with a loose response schema inside is not read as a loose schema", async () => {
  const head = ["const Input = z.object({ title: z.string() });", "export const GET = async () => {", "  return Out.passthrough().parse(await list());", "};"];
  assert.equal(await parserCite(head, "Input", { extra: ["  // GET lists them", "  log(GET.name);"] }), "ok");
});

test("a parse result or a wrapped handler with a loose schema in it is not a loose name", async () => {
  // GET's own input is parsed loosely; POST's input, of the same name, is parsed by the strict schema.
  const get = [
    "const Input = z.object({ title: z.string() });",
    "export async function GET(req) {",
    "  const input = Input.passthrough().parse(await req.json());",
    "  return list(input);",
    "}",
  ];
  const cited = { citeLine: 2, token: "const Input" };
  assert.equal(await parserCite(get, "Input", cited), "ok");
  const wrapped = [
    "const Input = z.object({ title: z.string() });",
    "export const GET = withAuth(async (req) => {",
    "  return Out.passthrough().parse(await list());",
    "});",
  ];
  assert.equal(await parserCite(wrapped, "Input", { ...cited, extra: ["  log(GET.name);"] }), "ok");
});

/* P5 T29-C347 low 1: pydantic copies model_config to a subclass. A Python route file: the model lines, then the handler. */
async function pyCite(model, name) {
  const root = mkdtempSync(join(tmpdir(), "loose-names-"));
  const path = `api/r${n += 1}.py`;
  const lines = [...model, "", "@router.post('/notes')", `def create_note(body: dict, user=Depends(current_user)):`,
    `    data = ${name}(**body)`, "    return db.add(Note(**data.dict(), owner_id=user.id))"];
  mkdirSync(join(root, "api"), { recursive: true });
  writeFileSync(join(root, path), `${lines.join("\n")}\n`);
  const start = lines.length - 2;
  const at = (line, token) => ({ file: path, line, token });
  const rows = await citedFactRows(root, new Map([[path, { path }]]), key, [{
    rule: "write_fields", candidate: `${path}:${start}`,
    handler: { value: "declared", ...at(start, "def create_note") },
    data_shape: { value: "spread_parsed", ...at(start + 2, "**data") },
    parser: { value: "strips_unknown_keys", ...at(start + 1, `${name}(`) },
    owner_source: { value: "session", ...at(start + 2, "**data") },
  }]);
  return rows.find((r) => r.field === "parser").cite;
}
const OPEN = ["class Open(BaseModel):", "    model_config = ConfigDict(extra='allow')", ""];
const PY_LOOSE = {
  "a subclass": [...OPEN, "class NoteIn(Open):", "    title: str"],
  "a subclass of a subclass": [...OPEN, "class Mid(Open):", "    a: str", "", "class NoteIn(Mid):", "    title: str"],
  "a second base": [...OPEN, "class NoteIn(Stamped, Open):", "    title: str"],
  "a header over lines": [...OPEN, "class NoteIn(", "    Open,", "):", "    title: str"],
  "a v1 class Config": ["class Open(BaseModel):", "    class Config:", "        extra = Extra.allow", "", "class NoteIn(Open):", "    title: str"],
  "its own extra=allow, with a .strip() in a method": ["class NoteIn(BaseModel):", "    model_config = ConfigDict(extra='allow')", "    title: str", "    def clean(self):", "        return self.title.strip()"],
  "a config that sets something else": [...OPEN, "class NoteIn(Open):", "    model_config = ConfigDict(frozen=True)", "    title: str"],
};
for (const [what, model] of Object.entries(PY_LOOSE)) {
  test(`a Python model that inherits extra=allow is failed: ${what}`, async () => { assert.equal(await pyCite(model, "NoteIn"), "failed"); });
}
const PY_CLOSED = {
  "its own extra=forbid": [...OPEN, "class NoteIn(Open):", "    model_config = ConfigDict(extra='forbid')", "    title: str"],
  "a closed base": [...OPEN, "class Base(BaseModel):", "    a: str", "", "class NoteIn(Base):", "    title: str"],
  "a field typed with a loose model's name in a comment": [...OPEN, "class NoteIn(BaseModel):  # not Open", "    title: str"],
};
for (const [what, model] of Object.entries(PY_CLOSED)) {
  test(`a Python model that does not keep unknown keys stays ok: ${what}`, async () => { assert.equal(await pyCite(model, "NoteIn"), "ok"); });
}

test("P5 C347 low 2: a schema whose last call is .strict() or .strip() is closed; one opened again after it is not", async () => {
  const open = "const Open = z.looseObject({ title: z.string() });";
  assert.equal(await parserCite([open, "const Input = Open.extend({ body: z.string() }).strict();"], "Input"), "ok");
  assert.equal(await parserCite([open, "const Input = Open", "  .extend({ body: z.string() })", "  .strip();"], "Input"), "ok");
  assert.equal(await parserCite([open, "const Input = Open.strict().extend({ a: z.string() }).passthrough();"], "Input"), "failed");
  assert.equal(await parserCite([open, "const Input = Open.extend({ a: z.object({}).strict() });"], "Input"), "failed");
  assert.equal(await parserCite([open, "const Input = Open.extend({ a: z.object({}).passthrough() }).strict();"], "Input"), "failed");
});

/* P5 T29-C350: zod 3's .strict() and .strip() change only unknownKeys and keep a catchall; Joi's .strict() stops type
 * conversion only. So neither closes these, in one value or through a name. */
const BASE = "const Base = z.object({ title: z.string() });";
const STILL_OPEN = {
  "a catchall, then .strict()": [BASE, "const Input = Base.catchall(z.any()).strict();"],
  "a catchall, then .strip()": [BASE, "const Input = Base.catchall(z.any()).strip();"],
  "a catchall over lines, then .strict()": [BASE, "const Input = Base", "  .catchall(z.any())", "  .strict();"],
  "a catchall on z.object, then .strict()": ["const Input = z.object({ title: z.string() }).catchall(z.any()).strict();"],
  "a catchall through a name": [BASE, "const Open = Base.catchall(z.any());", "const Input = Open.strict();"],
  "a catchall through two names": [BASE, "const Open = Base.catchall(z.any());", "const Mid = Open.extend({ b: z.string() });", "const Input = Mid.strip();"],
  "a catchall built by z.object, through a name": ["const Open = z.object({ title: z.string() }).catchall(z.any());", "const Input = Open.strict();"],
  "a catchall closed twice": [BASE, "const Open = Base.catchall(z.any()).strict();", "const Input = Open.strip();"],
  "a loose schema nested, through a name": ["const Open = z.looseObject({ a: z.looseObject({}) });", "const Input = Open.strict();"],
  "Joi unknown(true), then strict()": ["const Base = Joi.object({ title: Joi.string() });", "const Input = Base.unknown(true).strict();"],
  "Joi unknown() through a name": ["const Open = Joi.object({ title: Joi.string() }).unknown();", "const Input = Open.strict();"],
};
for (const [what, head] of Object.entries(STILL_OPEN)) {
  test(`P5 C350: a closing call does not close it: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const CLOSED_AGAIN = {
  "Joi unknown(false), then strict()": ["const Base = Joi.object({ title: Joi.string() });", "const Input = Base.unknown(false).strict();"],
  "passthrough, then strip": [BASE, "const Input = Base.passthrough().strip();"],
  "a loose name extended, then strict": ["const Open = z.looseObject({ title: z.string() });", "const Input = Open.extend({ b: z.string() }).strict();"],
  "a loose name through two names, then strict": ["const Open = z.looseObject({ title: z.string() });", "const Mid = Open.extend({ b: z.string() });", "const Input = Mid.strict();"],
};
for (const [what, head] of Object.entries(CLOSED_AGAIN)) {
  test(`P5 C350: a closing call closes it: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}

/* A loose schema passed into another schema's call. Checked on zod 3 and 4.6.6, Joi 18, yup 1.7 and
 * valibot 1.6: the extra key comes through each of these. */
const OPEN_ONE = "const Open = z.object({ body: z.string() }).passthrough();";
const CATCHALL = "const Open = z.object({ body: z.string() }).catchall(z.any());";
const PASSED_IN = {
  "Base.merge(Open)": [BASE, OPEN_ONE, "const Input = Base.merge(Open);"],
  "Base.strict().merge(Open)": [BASE, OPEN_ONE, "const Input = Base.strict().merge(Open);"],
  "over lines": [BASE, OPEN_ONE, "const Input = Base", "  .merge(", "    Open,", "  );"],
  "z.object(...).merge(Open)": [OPEN_ONE, "const Input = z.object({ title: z.string() }).merge(Open);"],
  "Base.merge(Open).strict(), Open a catchall": [BASE, CATCHALL, "const Input = Base.merge(Open).strict();"],
  "a merge of a merge": [BASE, OPEN_ONE, "const Mid = Base.merge(Open);", "const Input = Base.merge(Mid);"],
  "a merge inside a merge's argument": [BASE, OPEN_ONE, "const Input = Base.merge(Base.extend({}).merge(Open));"],
  "a merge, then an extend with a closed field": [BASE, OPEN_ONE, "const Input = Base.merge(Open).extend({ a: z.object({}).strict() });"],
  "Open.strict().or(Open)": [OPEN_ONE, "const Input = Open.strict().or(Open);"],
  "Base.and(Open)": [BASE, OPEN_ONE, "const Input = Base.and(Open);"],
  "z.intersection": [BASE, OPEN_ONE, "const Input = z.intersection(Base, Open);"],
  "z.union": [BASE, OPEN_ONE, "const Input = z.union([Base.strict(), Open]);"],
  "z.discriminatedUnion": [BASE, OPEN_ONE, "const Input = z.discriminatedUnion('body', [Base, Open]);"],
  "a union after a regex with a quote in it": [BASE, OPEN_ONE, "const Input = z.union([z.string().regex(/^['\"`/]/), Open]);"],
  "z.lazy": [OPEN_ONE, "const Input = z.lazy(() => Open);"],
  "z.preprocess": [OPEN_ONE, "const Input = z.preprocess((v) => v, Open);"],
  "z.any().pipe(Open)": [OPEN_ONE, "const Input = z.any().pipe(Open);"],
  "z.any().transform(Open.parse)": [OPEN_ONE, "const Input = z.any().transform((v) => Open.parse(v));"],
  "a field, closed outside only": [OPEN_ONE, "const Input = z.object({ meta: Open }).strict();"],
  "a union reached through a closing call": [BASE, OPEN_ONE, "const Mid = z.object({ meta: Base.or(Open) });", "const Input = Mid.strict();"],
  "a name first closed, then passed in open": [BASE, OPEN_ONE, "const Shut = Open.strict();", "const Input = Shut.merge(Open);"],
  "Joi concat": ["const Base = Joi.object({ a: Joi.string() });", "const Open = Joi.object({ b: Joi.string() }).unknown();", "const Input = Base.concat(Open);"],
  "Joi concat, then strict()": ["const Base = Joi.object({ a: Joi.string() });", "const Open = Joi.object({ b: Joi.string() }).unknown();", "const Input = Base.concat(Open).strict();"],
  "Joi alternatives": ["const Base = Joi.object({ a: Joi.string() });", "const Open = Joi.object({ b: Joi.string() }).unknown();", "const Input = Joi.alternatives().try(Base, Open);"],
  "a type argument, with a loose schema parsed in a transform": [OPEN_ONE, "const Input = z.custom<Base>((v) => Open.safeParse(v).success);"],
  "yup concat": ["const Base = yup.object({ a: yup.string() }).noUnknown();", "const Open = yup.object({ b: yup.string() }).unknown();", "const Input = Base.concat(Open);"],
  "valibot intersect": ["const Base = v.object({ a: v.string() });", "const Open = v.looseObject({ b: v.string() });", "const Input = v.intersect([Base, Open]);"],
};
for (const [what, head] of Object.entries(PASSED_IN)) {
  test(`a loose schema passed into another one is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const PASSED_IN_CLOSED = {
  "Base.merge(Closed)": [BASE, OPEN_ONE, "const Closed = z.object({ body: z.string() });", "const Input = Base.merge(Closed);"],
  "Base.merge(Open).strict(), Open a passthrough": [BASE, OPEN_ONE, "const Input = Base.merge(Open).strict();"],
  "Base.merge(Open).strip() over lines": [BASE, OPEN_ONE, "const Input = Base", "  .merge(Open)", "  .strip();"],
  "a merge closed through a name": [BASE, OPEN_ONE, "const Mid = Base.merge(Open);", "const Input = Mid.strict();"],
  "Base.merge(Open.strict())": [BASE, OPEN_ONE, "const Input = Base.merge(Open.strict());"],
  "a merge inside a merge, closed last": [BASE, OPEN_ONE, "const Input = Base.merge(Base.merge(Open)).strict();"],
  "a union of closed ones": [BASE, OPEN_ONE, "const Input = z.union([Base, Open.strict()]);"],
  "only its fields": [BASE, OPEN_ONE, "const Input = z.object({ ...Open.shape, a: Base });"],
  "Base.extend(Open.shape)": [BASE, OPEN_ONE, "const Input = Base.extend(Open.shape);"],
  "a field with a loose schema's name": [OPEN_ONE, "const Input = z.object({ Open: z.string() });"],
  "the name in a string, a comment and a type": [OPEN_ONE, "const Input = z.object({ // Open", "  a: z.string().describe('Open'), /* Open */", "  b: z.custom<Open>((v: Open) => !!v),", "});"],
  "a check that only tests": [BASE, OPEN_ONE, "const Input = Base.refine((v) => Open.safeParse(v).success);"],
};
for (const [what, head] of Object.entries(PASSED_IN_CLOSED)) {
  test(`a closed schema built with calls stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
test("a loose schema passed in on the cited line, or in a schema named inside the handler, is failed", async () => {
  assert.equal(await parserCite([BASE, OPEN_ONE], "Base.merge(Open)", { token: "Base.merge" }), "failed");
  const inside = (value) => parserCite([BASE, OPEN_ONE], "Input", { citeLine: 5, token: "const Input", extra: [`  const Input = z.object({ a: z.string() })${value};`] });
  assert.equal(await inside(".merge(Open)"), "failed");
  assert.equal(await inside(".merge(Open).strict()"), "ok");
  assert.equal(await inside(".merge(Base)"), "ok");
  // The value parsed where it is built, awaited or not.
  const parsed = (value) => parserCite([BASE, OPEN_ONE], "Input", { citeLine: 5, token: "const body", extra: [`  const body = ${value};`] });
  assert.equal(await parsed("z.object({ a: z.string() }).merge(Open).parse(await req.json())"), "failed");
  assert.equal(await parsed("await z.object({ a: z.string() }).merge(Open).parseAsync(await req.json())"), "failed");
  assert.equal(await parsed("await z.object({ a: z.string() }).merge(Open).strict().parseAsync(await req.json())"), "ok");
  // Cited where it is declared, at module level.
  assert.equal(await parserCite([OPEN_ONE, "const Input = z.object({ a: z.string() }).merge(Open);"], "Input", { citeLine: 3, token: "const Input" }), "failed");
});
test("another handler's schema of the same name does not fail one named inside this handler", async () => {
  const get = ["export async function GET(req) {", "  const Input = z.object({}).passthrough();", "  return list(Input.parse(await req.json()));", "}"];
  assert.equal(await parserCite(get, "Input", { citeLine: 7, token: "const Input", extra: ["  const Input = z.object({ a: z.string() });"] }), "ok");
});
test("12,000 schemas chained through merge arguments are read in linear time", async () => {
  const head = [OPEN_ONE.replace("Open", "S0")];
  for (let i = 1; i <= 12_000; i += 1) head.push(`const S${i} = z.object({}).merge(S${i - 1});`);
  const t = Date.now();
  assert.equal(await parserCite(head, "S12000"), "failed");
  assert.ok(Date.now() - t < 20_000, `${Date.now() - t} ms`);
});

// A // inside a regex is not a comment (P5 T29-C368 low 1): it hid the rest of its line, a loose call with it.
const URL_RE = String.raw`z.string().regex(/^https?:\/\//)`;
const AFTER_REGEX = {
  "a merge": [BASE, OPEN_ONE, `const Input = Base.extend({ u: ${URL_RE} }).merge(Open);`],
  "passthrough": [`const Input = z.object({ u: ${URL_RE} }).passthrough();`],
  "a slash in a class": [String.raw`const Input = z.object({ u: z.string().regex(/[/]//* c */) }).passthrough();`],
  "a quote in the regex": [String.raw`const Input = z.object({ u: z.string().regex(/["']\//) }).passthrough();`],
  "a regex held by name": [BASE, OPEN_ONE, String.raw`const Input = z.object({ u: z.string().refine((v) => { return /\/\//.test(v); }) }).merge(Open);`],
  "a slash with no end": ["const Input = z.object({ u: tag(/[ //) }).passthrough();"],
};
for (const [what, head] of Object.entries(AFTER_REGEX)) {
  test(`a loose call after a regex with slashes is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const COMMENT_STAYS = {
  "after a regex": [`const Input = z.object({ u: ${URL_RE} }); // not .passthrough()`],
  "after a regex with a quote": [String.raw`const Input = z.object({ u: z.string().regex(/"/) }); // not .passthrough()`],
  "after a division": ["const Input = z.object({ n: z.number().max(total / 2) }); // a / b, not .passthrough()"],
  "after a string with slashes": ["const Input = z.object({ u: z.string().startsWith('https://') }); // not .passthrough()"],
};
for (const [what, head] of Object.entries(COMMENT_STAYS)) {
  test(`a comment is still dropped: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
test("a 1 MB line of slashes that never close is read in linear time", async () => {
  const cpu = process.cpuUsage();
  await parserCite([`const Input = z.object({ a: [${"(/[".repeat(300_000)} })`, OPEN_ONE], "Input");
  const { user, system } = process.cpuUsage(cpu);
  assert.ok((user + system) / 1000 < 5_000, `used ${Math.round((user + system) / 1000)} ms of CPU`);
});

/* P5 T29-C368 low 2: a value chosen with ?, || or ??, or held in brackets, and a declaration that is not the first on
 * its line, were not read, so a loose schema there read ok. */
const CHOSEN = {
  "the first of two": [BASE, OPEN_ONE, "const Input = flag ? Base.merge(Open) : Base;"],
  "the second of two": [BASE, OPEN_ONE, "const Input = flag ? Base : Open;"],
  "over lines": [BASE, OPEN_ONE, "const Input = flag", "  ? Base", "  : Base.merge(Open);"],
  "over lines, the value after =": [BASE, OPEN_ONE, "const Input =", "  flag === 'a'", "    ? Base", "    : Open;"],
  "a choice in a choice": [BASE, OPEN_ONE, "const Input = a ? Base : b ? Base : Open;"],
  "a choice in the first arm": [BASE, OPEN_ONE, "const Input = a ? b ? Base : Open : Base;"],
  "built in an arm": [BASE, "const Input = flag ? Base : z.object({ a: z.string() }).passthrough();"],
  "built in an arm on its own line": [BASE, "const Input = flag", "  ? Base", "  : z.object({ a: z.string() }).passthrough();"],
  "one arm closed, the other not": [BASE, OPEN_ONE, "const Input = flag ? Open : Open.strict();"],
  "a test in brackets": [BASE, OPEN_ONE, "const Input = (a && b) ? Open : Base;"],
  "||": [BASE, OPEN_ONE, "const Input = custom || Open;"],
  "??": [BASE, OPEN_ONE, "const Input = custom?.schema ?? Open;"],
  "in brackets": [BASE, OPEN_ONE, "const Input = (flag ? Base : Open).extend({ a: z.string() });"],
  "in brackets, opened after": [BASE, "const Input = (flag ? Base : Base).passthrough();"],
  "as a type": [OPEN_ONE, "const Input = Open as z.ZodTypeAny;"],
};
for (const [what, head] of Object.entries(CHOSEN)) {
  test(`P5 C368: a value that may be a loose schema is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const CHOSEN_CLOSED = {
  "two closed schemas": [BASE, OPEN_ONE, "const Input = flag ? Base : Base.extend({ a: z.string() });"],
  "both arms closed": [BASE, OPEN_ONE, "const Input = flag ? Open.strict() : Base.merge(Open).strict();"],
  "closed after the brackets": [BASE, OPEN_ONE, "const Input = (flag ? Base : Open).strict();"],
  "a loose schema only tests": [BASE, OPEN_ONE, "const Input = Open.safeParse(env).success ? Base : Base;"],
  "a string that holds the name": [BASE, OPEN_ONE, "const Input = kind === '? Open : Open' ? Base : Base;"],
  "a loose schema in the next statement": [BASE, "const Input = flag ? Base : Base; const Loose = Base.passthrough();"],
};
for (const [what, head] of Object.entries(CHOSEN_CLOSED)) {
  test(`P5 C368: a value that is closed either way stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
const ONE_LINE = {
  "after another const": [BASE, OPEN_ONE, "const k = 4 / 2; const Input = Base.merge(Open);"],
  "after a comma": [BASE, OPEN_ONE, "const k = f(1, 2), Input = Base.merge(Open);"],
  "after a string with a semicolon": [BASE, OPEN_ONE, "const k = 'a;b, c'; const Input = Open;"],
  "over lines": [BASE, OPEN_ONE, "const k = 1; const Input = Base", "  .merge(Open);"],
  "built there": ["const k = 1; const Input = z.object({ a: z.string() }).passthrough();"],
  "before a closing call": [BASE, OPEN_ONE, "const Input = Open; const Other = Base.strict();"],
  "before a parse": [BASE, OPEN_ONE, "const Input = Open; const env = Base.parse(process.env);"],
  "the value uses the name before": [BASE, OPEN_ONE, "const k = map.Input; const Input = Open;"],
};
for (const [what, head] of Object.entries(ONE_LINE)) {
  test(`P5 C368: a loose schema on a line of two statements is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const ONE_LINE_CLOSED = {
  "closed": [BASE, OPEN_ONE, "const k = 4 / 2; const Input = Base.merge(Open).strict();"],
  "a loose schema before it": [BASE, "const Loose = Base.passthrough(); const Input = Base;"],
  "a closed schema before a loose one": ["const Base = z.object({ a: z.string() }); const Loose = z.object({}).passthrough();", "const Input = Base.extend({ b: z.string() });"],
  "a default in a function's arguments": [BASE, OPEN_ONE, "const Input = Base; const f = (a, Input = Open) => a;"],
};
for (const [what, head] of Object.entries(ONE_LINE_CLOSED)) {
  test(`P5 C368: a closed schema on a line of two statements stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
const LATER_CALL = {
  "in a call": ["const k = 1; const Input = make(z.object({ a: z.string() }).passthrough());"],
  "after a comma": ["const k = 1, Input = make(z.object({ a: z.string() }).passthrough());"],
  "over lines": ["const k = 1; const Input = make(z.object({ a: z.string() })", "  .passthrough());"],
  "on the next line": ["const k = 1; const Input =", "  make(z.object({ a: z.string() }).passthrough());"],
  "Joi": ["const k = 1; const Input = make(Joi.object({ a: Joi.string() }).unknown(true));"],
  "a zod 4 loose object": ["const k = 1; const Input = make(z.object({ a: z.looseObject({}) }));"],
  "on the line that ends the statement before": ["const env = read(", "  1,", "); const Input = make(", "  z.object({ a: z.string() }).passthrough(),", ");"],
  "a chain there": ["const env = read(", "  1,", "); const Input = z.object({ a: z.string() }).passthrough();"],
};
for (const [what, head] of Object.entries(LATER_CALL)) {
  test(`P5 C377: a loose schema built inside a call later on a line is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const CALL_VALUE = {
  "opened after the call": ["const Input = createInsertSchema(notes).passthrough();"],
  "opened after the call, over lines": ["const Input = createInsertSchema(notes, { a: z.string() })", "  .passthrough();"],
  "a catchall stays open after .strict()": ["const Input = createInsertSchema(notes).catchall(z.any()).strict();"],
  "a loose schema merged in": [OPEN_ONE, "const Input = createInsertSchema(notes).merge(Open);"],
  "a loose schema passed in by name": [OPEN_ONE, "const Input = make(Open);"],
  "built inside, over lines": ["const Input = make(", "  z.object({ a: z.string() }).passthrough(),", ");"],
};
for (const [what, head] of Object.entries(CALL_VALUE)) {
  test(`A1F3: a value that starts with a call and keeps unknown keys is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const CALL_VALUE_CLOSED = {
  "plain": ["const Input = createInsertSchema(notes);"],
  "closed by its last call": ["const Input = createInsertSchema(notes).passthrough().strict();"],
  "a loose schema merged in, then closed": [OPEN_ONE, "const Input = createInsertSchema(notes).merge(Open).strict();"],
  "a closed schema merged in": [BASE, "const Input = createInsertSchema(notes).merge(Base);"],
  "a wrapped handler with a loose schema in it": ["const Input = withAuth(async (r) => {", "  const b = z.object({}).passthrough().parse(r);", "  return b;", "});"],
};
for (const [what, head] of Object.entries(CALL_VALUE_CLOSED)) {
  test(`A1F3: a value that starts with a call and is closed stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
const LATER_CALL_CLOSED = {
  "closed by its last call": ["const k = 1; const Input = z.object({ a: z.string() }).passthrough().strict();"],
  "a closed schema in the call": ["const k = 1; const Input = make(z.object({ a: z.string() }));"],
  "the loose one belongs to the declaration before": ["const Loose = make(z.object({}).passthrough()); const Input = make(z.object({ a: z.string() }));"],
  "the loose one belongs to the declaration after": ["const k = 1; const Input = make(z.object({ a: z.string() })); const Loose = make(z.object({}).passthrough());"],
};
for (const [what, head] of Object.entries(LATER_CALL_CLOSED)) {
  test(`P5 C377: a closed schema built inside a call later on a line stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
test("P5 C368: a handler's choice between parsed values, and a type chosen by a type, are not schemas", async () => {
  const get = [BASE, OPEN_ONE, "export async function GET(req) {", "  const input = flag ? Open.parse(await req.json()) : null;", "  return list(input);", "}"];
  assert.equal(await parserCite(get, "Base", { citeLine: 2, token: "const Base" }), "ok");
  assert.equal(await parserCite([BASE, OPEN_ONE, "type Kind = X extends Y ? Open : Base;"], "Base", { extra: ["  let k: Kind;"], citeLine: 2, token: "const Base" }), "ok");
});
test("P5 C368: a second schema built later on a line, also used by the handler, fails the cite of the first", async () => {
  const head = ["const Input = z.object({ a: z.string() });", "const k = 1; const Other = z.object({ b: z.string() });"];
  assert.equal(await parserCite(head, "Other", { citeLine: 2, token: "const Input", extra: ["  Input.safeParse({});"] }), "failed");
});
test("P5 C368: 40,000 chained declarations on one line are read in linear time", async () => {
  let line = OPEN_ONE.replace("Open", "S0");
  for (let i = 1; i <= 40_000; i += 1) line += ` const S${i} = q ? S${i - 1} : B;`;
  const cpu = process.cpuUsage();
  assert.equal(await parserCite([line], "S40000"), "failed");
  const { user, system } = process.cpuUsage(cpu);
  assert.ok((user + system) / 1000 < 10_000, `used ${Math.round((user + system) / 1000)} ms of CPU`);
});

/* P3 T29-C2030: a function among a call's arguments hid the loose schema passed in beside it, or given back by it. */
const SHUT = "const Shut = z.object({ b: z.string() });";
const WITH_FUNCTION = {
  "an arrow beside it": [OPEN_ONE, "const Input = make(Open, (s) => s);"],
  "an arrow before it": [OPEN_ONE, "const Input = make((s) => s, Open);"],
  "drizzle's refinements, then a merge": [OPEN_ONE, "const Input = createInsertSchema(notes, { title: (s) => s.min(1) }).merge(Open);"],
  "a function with a body": [OPEN_ONE, "const Input = make(function (s) { return s; }, Open);"],
  "over lines": [OPEN_ONE, "const Input = createInsertSchema(notes, {", "  title: (s) => s.min(1),", "}).merge(Open);"],
  "later on the line": [OPEN_ONE, "const k = 1; const Input = make(Open, (s) => s);"],
  "through a name": [OPEN_ONE, "const Mid = make(Open, (s) => s);", "const Input = Mid;"],
  "built beside the arrow": ["const Input = make(z.looseObject({}), (s) => s);"],
  "given back by the arrow": [OPEN_ONE, "const Input = lazy(() => Open);"],
  "built in the arrow": ["const Input = lazy(() => z.looseObject({}));"],
  "merged in the arrow": [OPEN_ONE, "const Input = make(Base2, (s) => s.merge(Open));"],
  "given back by a body": [OPEN_ONE, "const Input = lazy(() => { return Open; });"],
  "beside an async function": [OPEN_ONE, "const Input = make(Open, async (s) => { return s; });"],
  "beside an async function with a type": [OPEN_ONE, "const Input = make(async function check(s: Note): Promise<void> { await s; }, Open);"],
};
for (const [what, head] of Object.entries(WITH_FUNCTION)) {
  test(`P3 C2030: a loose schema in a call that also holds a function is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const WITH_FUNCTION_CLOSED = {
  "refinements alone": ["const Input = createInsertSchema(notes, { title: (s) => s.min(1) });"],
  "a closed schema merged in": [SHUT, "const Input = createInsertSchema(notes, { title: (s) => s.min(1) }).merge(Shut);"],
  "a closed schema beside an arrow": [SHUT, OPEN_ONE, "const Input = make(Shut, (s) => s);"],
  "a loose schema merged in, then closed": [OPEN_ONE, "const Input = createInsertSchema(notes, { title: (s) => s.min(1) }).merge(Open).strict();"],
  "a closed schema given back": [SHUT, "const Input = lazy(() => Shut);"],
  "a wrapped handler that names a loose schema": [OPEN_ONE, "const Input = withAuth(async (r) => {", "  return Open.parse(await list(r));", "});"],
  "a wrapped async function": [OPEN_ONE, "const Input = withAuth(async function get(r) {", "  return Open.parse(await list(r));", "});"],
};
for (const [what, head] of Object.entries(WITH_FUNCTION_CLOSED)) {
  test(`P3 C2030: a closed schema in a call that also holds a function stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
const ANY_KEYS = {
  "z.record": ["const Input = z.record(z.string(), z.any());"],
  "z.record over lines": ["const Input = z", "  .record(z.string(), z.any());"],
  "a record through a name": ["const Map = z.record(z.string(), z.any());", "const Input = Map;"],
  "a union with a record": ["const Input = z.union([z.object({ a: z.string() }), z.record(z.string(), z.any())]);"],
  "a union with a record's name": ["const Map = z.record(z.string(), z.any());", "const Input = z.object({ a: z.string() }).or(Map);"],
  "a record given back by a function": ["const Input = lazy(() => { return z.record(z.string(), z.any()); });"],
  "a record's name given back by a function": ["const Map = z.record(z.string(), z.any());", "const Input = lazy(function () { return Map; });"],
  "z.any": ["const Input = z.any();"],
  "z.custom": ["const Input = z.custom<Note>((v) => !!v);"],
};
for (const [what, head] of Object.entries(ANY_KEYS)) {
  test(`P3 C2030: a schema that takes any key by itself is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
test("P3 C2030: z.record(z.string(), z.any()) on the parse line is failed", async () => {
  assert.equal(await parserCite([], "z.record(z.string(), z.any())"), "failed");
});
const ANY_FIELD = {
  "a record in a field": ["const Input = z.object({ a: z.record(z.string(), z.any()) });"],
  "a record's name in a field": ["const Map = z.record(z.string(), z.any());", "const Input = z.object({ a: Map, b: z.array(Map) });"],
  "any in a field": ["const Json = z.any();", "const Input = z.object({ a: Json, b: z.any() });"],
  "a record of listed keys": ["const Input = z.record(z.enum(['a', 'b']), z.string());"],
  "any piped into a closed schema": ["const Input = z.any().pipe(z.object({ a: z.string() }));"],
};
for (const [what, head] of Object.entries(ANY_FIELD)) {
  test(`P3 C2030: a closed schema with a field that takes any key stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
test("P3 C2030: a 2 MB file of calls that never close is failed in bounded time", async () => {
  const line = (i, lead) => `${lead}const a${i} = make(a${i + 1}`;
  for (const lead of ["); ", ""]) {
    const head = [OPEN_ONE, ...Array.from({ length: 60_000 }, (_, i) => line(i, lead))];
    const cpu = process.cpuUsage();
    assert.equal(await parserCite(head, "a0"), "failed");
    const { user, system } = process.cpuUsage(cpu);
    assert.ok((user + system) / 1000 < 10_000, `used ${Math.round((user + system) / 1000)} ms of CPU`);
  }
});

/* P3 T29-C2048 low 5. Each was run on zod 4: these keep unknown keys. */
const STILL_ANY = {
  "z.json()": ["const Input = z.json();"],
  "z.json() in a union": ["const Input = z.object({ a: z.string() }).or(z.json());"],
  "z.any() with a transform": ["const Input = z.any().transform((v) => v);"],
  "z.unknown() with a transform over lines": ["const Input = z.unknown()", "  .transform((v) => ({ ...v }));"],
  "a block comment with an open brace before the union": ["const Input = z.object({ a: z.string() })", "  /* one of", "     { a", "  */", "  .or(z.any());"],
  "a block comment after code, with an open brace, before the union": ["const Input = z.object({ a: z.string() }) /* one", "     { a", "  */ .or(z.any());"],
  "a glob in a page's text, read as a comment": ["const el = <p>src/**</p>;", "const Input = z.object({ a: z.string() }).passthrough();", 'const end = "*/";'],
  "a regex after a bracket, read as a comment": ["if (x) /a/*b/.test(x);", "const Input = z.object({ a: z.string() }).passthrough();", 'const end = "*/";'],
  "a block comment with a closing brace before a field's strict()": ["const Input = z.looseObject({ a: z.object({})", "  /* was", "     } */", "  .strict() });"],
  "a glob in a string before the loose call": ['const glob = "src/**";', "const Input = z.object({ a: z.string() })", "  .passthrough();", 'const other = "**/x";'],
};
for (const [what, head] of Object.entries(STILL_ANY)) {
  test(`P3 C2048: a schema that takes any key by itself is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
const NOT_ANY = {
  "z.json() in a field": ["const Input = z.object({ a: z.json() });"],
  "any transformed, then piped into a closed schema": ["const Input = z.any().transform((v) => fix(v)).pipe(z.object({ a: z.string() }));"],
  "any transformed by a closed schema's parse": [SHUT, "const Input = z.any().transform((v) => Shut.parse(v));"],
  "a block comment that names a loose schema": ["/* before:", "   z.looseObject({}) and Input = Open {", "*/", OPEN_ONE, "const Input = z.object({ a: z.string() });"],
};
for (const [what, head] of Object.entries(NOT_ANY)) {
  test(`P3 C2048: a closed schema stays ok: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "ok"); });
}
test("P3 C2048: a cite of a line inside a block comment is failed", async () => {
  assert.equal(await parserCite([], "z.object({ a: z.string() })", { extra: ["  /* the schema", "     Input.parse strips", "  */"], citeLine: 4, token: "Input.parse" }), "failed");
});

/* P3 T29-C2059 low 2: a name written with an escape is not read, so it fails. Each keeps unknown keys on zod 4. */
const ESCAPED = {
  "a call": ["const Input = z.object({ a: z.string() }).pass\\u0074hrough();"],
  "a call by a quoted name": ['const Input = z.object({ a: z.string() })["passthr\\x6fugh"]();'],
  "z.looseObject": ["const Input = z.loos\\u{65}Object({ a: z.string() });"],
  "a loose schema's name": ["const Input = z.object({ a: z.string() }).merge(\\u004fpen);", OPEN_ONE],
};
for (const [what, head] of Object.entries(ESCAPED)) {
  test(`P3 C2059: a name written with an escape is failed: ${what}`, async () => { assert.equal(await parserCite(head, "Input"), "failed"); });
}
test("P3 C2059: an escape in a message or a regex stays ok", async () => {
  const head = ["const Input = z.object({ a: z.string().regex(/^[\\u0041-\\u005a]+$/, 'Only \\u0041 to \\u005a\\n') });"];
  assert.equal(await parserCite(head, "Input"), "ok");
});
