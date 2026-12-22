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
