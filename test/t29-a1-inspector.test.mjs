/* T29 fix round A1 (T29-P1-C1047), seat P2's false-pass rows in the inspector. Each case is named by its row in
 * lab/T29/a1-rows.md; the evidence is P5's line for the row in lab/T29/review-chunks/p5-check.md. The product rule:
 * never a pass where the truth is fail or unknown, so each case shows a reading that used to say ok or true and now
 * fails closed. Made-up names only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkCitation, citedFactRows } from "../lib/inspector/cite.mjs";
import { policyFields } from "../lib/inspector/policyexpr.mjs";
import { azurePolicyKeeps } from "../lib/inspector/platform.mjs";
import { loadRules, runRules } from "../lib/inspector/rules.mjs";
import { engineAvailable } from "../lib/inspector/parse.mjs";
import { kindAt } from "../lib/inspector/locationkind.mjs";

/* ---------------------------------------------------------------- CH-C10-2: cite.mjs */

const CITE_FILES = {
  "app/indent.ts": "export function f() {\n    return 1;\n}\n",
  // an anonymous schema built inside the handler, made loose on the next line
  "app/anon/route.ts": [
    "export async function POST(req) {",
    "  const session = await auth();",
    "  const input = await parseWith(",
    "    z.object({ title: z.string() })",
    "      .passthrough(),",
    "    await req.json(),",
    "  );",
    "  return db.note.create({ data: { ...input, ownerId: session.user.id } });",
    "}",
  ].join("\n"),
  // .passthrough() after a comment line, and after a blank line
  "app/gap/route.ts": [
    "const Input = z.object({ title: z.string() })",
    "  // extra keys allowed for now",
    "  .passthrough();",
    "export async function POST(req) {",
    "  const input = Input.parse(await req.json());",
    "  return db.note.create({ data: { ...input, ownerId: (await auth()).user.id } });",
    "}",
  ].join("\n"),
  "app/blank/route.ts": [
    "const Input = z.object({ title: z.string() })",
    "",
    "  .passthrough();",
    "export async function POST(req) {",
    "  const input = Input.parse(await req.json());",
    "  return db.note.create({ data: { ...input, ownerId: (await auth()).user.id } });",
    "}",
  ].join("\n"),
  // a // inside a string used to cut the line, and the .passthrough() after it with it
  "app/url/route.ts": [
    "const Input = z.object({",
    '  site: z.string().default("https://example.com") }).passthrough();',
    "export async function POST(req) {",
    "  const input = Input.parse(await req.json());",
    "  return db.note.create({ data: { ...input, ownerId: (await auth()).user.id } });",
    "}",
  ].join("\n"),
  // the parse call inside the handler names a schema declared loose above it
  "app/call/route.ts": [
    "const Loose = z.object({ title: z.string() })",
    "  .passthrough();",
    "const Strict = z.object({ title: z.string() }).strict();",
    "export async function POST(req) {",
    "  const input = Loose.parse(await req.json());",
    "  return db.note.create({ data: { ...input, ownerId: (await auth()).user.id } });",
    "}",
    "export async function PUT(req) {",
    "  const input = Strict.parse(await req.json());",
    "  return db.note.create({ data: { ...input, ownerId: (await auth()).user.id } });",
    "}",
  ].join("\n"),
  // pydantic v2 model_config as a plain dict
  "api/dict.py": [
    "class NoteIn(BaseModel):",
    '    model_config = {"extra": "allow"}',
    "    title: str",
    "",
    "@router.post('/notes')",
    "def create_note(body: NoteIn, user=Depends(current_user)):",
    "    return db.add(Note(**body.dict(), owner_id=user.id))",
  ].join("\n"),
};

const citeRoot = mkdtempSync(join(tmpdir(), "t29-a1-cite-"));
for (const [p, text] of Object.entries(CITE_FILES)) {
  mkdirSync(dirname(join(citeRoot, p)), { recursive: true });
  writeFileSync(join(citeRoot, p), `${text}\n`);
}
const citeFiles = new Map(Object.keys(CITE_FILES).map((p) => [p, { path: p }]));
const citeKey = Buffer.alloc(32, 9);
const cite = (file, line, token) => ({ file, line, token });
function write(candidate, shape, parser) {
  const [file, line] = candidate.split(":");
  return {
    rule: "write_fields", candidate,
    handler: { value: "declared", ...cite(file, Number(line), "export") },
    data_shape: { value: "spread_parsed", ...shape },
    parser: { value: "strips_unknown_keys", ...parser },
    owner_source: { value: "session", ...shape },
  };
}
async function parserCite(record) {
  const rows = await citedFactRows(citeRoot, citeFiles, citeKey, [record]);
  return rows.find((r) => r.field === "parser").cite;
}

test("CH-C10-2: a token of fewer than 3 characters other than white space is failed", async () => {
  for (const token of ["   ", "    ", "  r", "\t\t\t"]) {
    assert.equal((await checkCitation(citeRoot, citeFiles, cite("app/indent.ts", 2, token))).cite, "failed", JSON.stringify(token));
  }
  assert.equal((await checkCitation(citeRoot, citeFiles, cite("app/indent.ts", 2, "return 1"))).cite, "ok");
});

test("CH-C10-2: an anonymous schema made loose inside the handler is failed", async () => {
  const f = "app/anon/route.ts";
  assert.equal(await parserCite(write(`${f}:1`, cite(f, 8, "...input"), cite(f, 4, "z.object("))), "failed");
});

test("CH-C10-2: a .passthrough() after a comment or blank line still belongs to the declaration", async () => {
  for (const f of ["app/gap/route.ts", "app/blank/route.ts"]) {
    assert.equal(await parserCite(write(`${f}:4`, cite(f, 6, "...input"), cite(f, 1, "const Input"))), "failed", f);
  }
});

test("CH-C10-2: a parse call inside the handler that names a schema declared loose is failed", async () => {
  const f = "app/call/route.ts";
  assert.equal(await parserCite(write(`${f}:4`, cite(f, 6, "...input"), cite(f, 5, "Loose.parse"))), "failed");
  assert.equal(await parserCite(write(`${f}:8`, cite(f, 10, "...input"), cite(f, 9, "Strict.parse"))), "ok");
});

test("CH-C10-2: a // inside a string does not cut the .passthrough() after it", async () => {
  const f = "app/url/route.ts";
  assert.equal(await parserCite(write(`${f}:3`, cite(f, 5, "...input"), cite(f, 1, "const Input"))), "failed");
});

test("CH-C10-2: a pydantic v2 model_config dict with extra allow is failed", async () => {
  const f = "api/dict.py";
  assert.equal(await parserCite(write(`${f}:6`, cite(f, 7, "**body"), cite(f, 1, "class NoteIn"))), "failed");
});

/* ---------------------------------------------------------------- CH-C12-1: policyexpr.mjs */

test("CH-C12-1: IS NOT DISTINCT FROM the session's user is not read as an owner filter (NULL owners match a NULL session)", () => {
  for (const using of ["(NOT (user_id IS DISTINCT FROM auth.uid()))", "(user_id IS NOT DISTINCT FROM auth.uid())",
    "(NOT (org_id IS DISTINCT FROM (auth.jwt() ->> 'org_id'::text)))"]) {
    const got = policyFields({ command: "all", using, check: null });
    for (const field of ["owner_comparison", "owner_using", "owner_with_check", "owner_required", "tenant_comparison",
      "tenant_using", "tenant_with_check", "tenant_required"]) {
      assert.notEqual(got[field], true, `${field} for ${using}`);
    }
  }
  const eq = policyFields({ command: "select", using: "(user_id = auth.uid())", check: null });
  assert.equal(eq.owner_required, true); // = is still the owner filter: NULL = NULL keeps no row
});

/* ---------------------------------------------------------------- CH-C14-2: platform.mjs (the part P5 confirmed) */

test("CH-C14-2: an Azure delete rule whose prefixMatch holds a non-string entry is unknown, not skipped", () => {
  const rule = (prefixMatch) => ({ properties: { policy: { rules: [{ enabled: true, type: "Lifecycle", definition: {
    filters: { blobTypes: ["appendBlob"], prefixMatch }, actions: { baseBlob: { delete: { daysAfterModificationGreaterThan: 0 } } } } }] } } });
  for (const prefixMatch of [[123], [null], [{}], ["other-container/", 7]]) {
    assert.equal(azurePolicyKeeps(rule(prefixMatch)), null, JSON.stringify(prefixMatch));
  }
  assert.equal(azurePolicyKeeps(rule("x")), null); // a non-array already gave unknown
  assert.equal(azurePolicyKeeps(rule(["other-container/"])), true); // a rule for another container still doesn't count
});

/* ---------------------------------------------------------------- CH-C15-5: followimport.mjs (the part P5 confirmed) */

// The t28-authz-helper rules: an items rule for GET handlers whose control is auth(), and a follow_import evidence rule.
const FI_ITEMS = "authz-every-handler.typescript-nextjs.route";
const FI_UNOBSERVED = "authz-every-handler.typescript-nextjs.auth-unobserved-import";
const FI_RULES = `id: ${FI_ITEMS}
practice_id: authz-every-handler
language: typescript
frameworks:
- nextjs
kind: items
rule:
  kind: function_declaration
  all:
  - has:
      field: name
      kind: identifier
      regex: '^(GET|POST)$'
  - inside:
      kind: export_statement
control:
  has:
    stopBy: end
    pattern: auth()
min_engine: 0.39.0
---
id: ${FI_UNOBSERVED}
practice_id: authz-every-handler
language: typescript
frameworks:
- nextjs
kind: evidence
follow_import: true
rule:
  kind: call_expression
  all:
  - has:
      field: function
      kind: identifier
  - inside:
      stopBy: end
      kind: function_declaration
      inside:
        kind: export_statement
min_engine: 0.39.0
`;
const fiRoute = (imp, call) => `${imp}
export async function GET(req) {
  const { error } = await ${call};
  if (error) return error;
  return Response.json({});
}
`;
const FI_FILES = {
  "src/lib/auth.ts": "export async function auth() { return null; }\n",
  // only a default export, named requireAuth: import { requireAuth } binds undefined at run time
  "src/lib/defguard.ts": `import { auth } from "@/lib/auth";
export default async function requireAuth(roles) {
  const session = await auth();
  return session ? { session } : { error: new Response(null, { status: 401 }) };
}
`,
  "src/lib/guard.ts": `import { auth } from "@/lib/auth";
export async function requireAuth(roles) {
  const session = await auth();
  return session ? { session } : { error: new Response(null, { status: 401 }) };
}
`,
  // export * never forwards a default export
  "src/lib/defall.ts": 'export * from "./defguard";\n',
  // a type-only re-export binds no value at run time
  "src/lib/typebarrel.ts": 'export type { requireAuth } from "./guard";\n',
  "src/lib/typespec.ts": 'export { type requireAuth } from "./guard";\n',
  "src/lib/typelocal.ts": `import { auth } from "@/lib/auth";
async function gate(roles) {
  const session = await auth();
  return session ? { session } : { error: new Response(null, { status: 401 }) };
}
export type { gate };
`,
  "src/app/api/named-default/route.ts": fiRoute('import { requireAuth } from "@/lib/defguard";', 'requireAuth(["Admin"])'),
  "src/app/api/star-default/route.ts": fiRoute('import requireAuth from "@/lib/defall";', 'requireAuth(["Admin"])'),
  "src/app/api/type-barrel/route.ts": fiRoute('import { requireAuth } from "@/lib/typebarrel";', 'requireAuth(["Admin"])'),
  "src/app/api/type-spec/route.ts": fiRoute('import { requireAuth } from "@/lib/typespec";', 'requireAuth(["Admin"])'),
  "src/app/api/type-local/route.ts": fiRoute('import { gate } from "@/lib/typelocal";', 'gate(["Admin"])'),
  // the shapes that do bind the function still resolve
  "src/app/api/default-ok/route.ts": fiRoute('import requireAuth from "@/lib/defguard";', 'requireAuth(["Admin"])'),
  "src/app/api/named-ok/route.ts": fiRoute('import { requireAuth } from "@/lib/guard";', 'requireAuth(["Admin"])'),
};

async function fiRun() {
  const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  const dir = temp("t29-a1-rules-");
  mkdirSync(join(dir, "authz-every-handler"));
  writeFileSync(join(dir, "authz-every-handler", "typescript-nextjs.yml"), FI_RULES);
  const root = temp("t29-a1-app-");
  const files = [];
  for (const [path, text] of Object.entries(FI_FILES)) {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), text);
    files.push({ path, text });
  }
  return runRules(loadRules(dir), files, { key: Buffer.from("0123456789abcdef0123456789abcdef"), frameworks: ["nextjs"], root });
}
const fiItem = (res, path) => {
  const items = res.matches.filter((m) => m.path === path && m.rule_id === FI_ITEMS);
  assert.equal(items.length, 1, path);
  return items[0];
};
const fiHeld = (res, path) => res.matches.filter((m) => m.path === path && m.rule_id === FI_UNOBSERVED);

test("CH-C15-5: a named import never resolves to a default export, and export * never forwards default", { skip: !engineAvailable() }, async () => {
  const res = await fiRun();
  for (const path of ["src/app/api/named-default/route.ts", "src/app/api/star-default/route.ts"]) {
    assert.equal(fiItem(res, path).has_control, false, path);
    assert.equal(fiHeld(res, path).length, 1, path); // not resolved: held for a person, never a pass
  }
  for (const path of ["src/app/api/default-ok/route.ts", "src/app/api/named-ok/route.ts"]) {
    assert.equal(fiItem(res, path).has_control, true, path);
  }
});

test("CH-C15-5: a type-only re-export or export clause binds no function", { skip: !engineAvailable() }, async () => {
  const res = await fiRun();
  for (const path of ["src/app/api/type-barrel/route.ts", "src/app/api/type-spec/route.ts", "src/app/api/type-local/route.ts"]) {
    assert.equal(fiItem(res, path).has_control, false, path);
    assert.equal(fiHeld(res, path).length, 1, path);
  }
});

/* ---------------------------------------------------------------- CH-C15-7: locationkind.mjs */

const lkKey = Buffer.alloc(32, 1);
const lkAt = (kind, path, text, start, end = start) => kindAt(kind, { path, lang: null, text, start, end, key: lkKey });

test("CH-C15-7: a .properties continuation after a CRLF backslash line is not a key", () => {
  assert.equal(lkAt("config_key", "app.properties", "a=one \\\r\n  b=two\r\nc=3\r\n", 2), false);
  assert.equal(lkAt("config_key", "app.properties", "a=one \\\r\n  b=two\r\nc=3\r\n", 3), true);
  assert.equal(lkAt("config_key", "app.properties", "a=one \\\n  b=two\nc=3\n", 2), false); // LF, as before
});

test("CH-C15-7: words left after a nested SQL block comment are not SQL", () => {
  assert.equal(lkAt("sql_statement", "db/q.sql", "/* outer /* inner */ still comment */\n", 1), false);
  assert.equal(lkAt("sql_statement", "db/q.sql", "/* a\n/* b */\nstill comment\n*/\nselect 1;\n", 3), false);
  assert.equal(lkAt("sql_statement", "db/q.sql", "/* a\n/* b */\nstill comment\n*/\nselect 1;\n", 5), true);
  assert.equal(lkAt("sql_statement", "db/q.sql", "select 1; /* a /* b */ c */ select 2;\n", 1), true);
});

test("CH-C15-7: an escaped quote in a TOML basic string doesn't end it, so a multi-line string's line is no key", () => {
  const toml = 'x = [\n  "a\\"]", """\nb = 1\n""" ]\ny = 2\n';
  assert.equal(lkAt("config_key", "conf.toml", toml, 3), false);
  assert.equal(lkAt("config_key", "conf.toml", toml, 1), true);
  assert.equal(lkAt("config_key", "conf.toml", toml, 5), true);
});

test("CH-C15-7: npm-shrinkwrap.json is a lockfile, never a config key", () => {
  const lock = '{\n  "name": "x",\n  "lockfileVersion": 3\n}\n';
  assert.equal(lkAt("config_key", "npm-shrinkwrap.json", lock, 2), false);
  assert.equal(lkAt("config_key", "sub/npm-shrinkwrap.json", lock, 2), false);
  assert.equal(lkAt("config_key", "settings.json", lock, 2), true);
});
