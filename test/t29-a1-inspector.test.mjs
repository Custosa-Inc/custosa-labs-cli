/* T29 fix round A1 (T29-P1-C1047), seat P2's false-pass rows in the inspector. Each case is named by its row in
 * lab/T29/a1-rows.md; the evidence is P5's line for the row in lab/T29/review-chunks/p5-check.md. The product rule:
 * never a pass where the truth is fail or unknown, so each case shows a reading that used to say ok or true and now
 * fails closed. Made-up names only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkCitation, citedFactRows } from "../lib/inspector/cite.mjs";
import { policyFields } from "../lib/inspector/policyexpr.mjs";
import { azurePolicyKeeps } from "../lib/inspector/platform.mjs";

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
