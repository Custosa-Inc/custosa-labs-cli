/* T29 RS8: an import through the project's own alias (tsconfig.json or jsconfig.json paths, baseUrl) is a local import.
 * The inspector knew only @/ and ~/, guessed at the root or src/. So a route importing the service-role client from
 * "@lib/admin" gave no files.elevated_imports row while the list said it was complete, and a guard imported from
 * "@lib/guard" was dropped as a package's, which left its handler with no control. Made-up names only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scanImports } from "../lib/inspector/imports.mjs";
import { loadRules, runRules } from "../lib/inspector/rules.mjs";
import { engineAvailable, languageOf } from "../lib/inspector/parse.mjs";

const ADMIN = 'import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n';
const use = (spec) => `import { admin } from "${spec}";\nexport async function GET() {\n  return admin.from("notes").select();\n}\n`;
const conf = (compilerOptions, more = {}) => JSON.stringify({ ...more, compilerOptions });

function write(files) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "aliases-")));
  for (const [p, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, p)), { recursive: true });
    writeFileSync(join(root, p), text);
  }
  return { root, list: Object.keys(files).map((p) => ({ path: p, local: p, disk: p, lang: languageOf(p) ?? null })) };
}
async function elevated(files) {
  const { root, list } = write(files);
  const { elevated: e } = await scanImports(root, list);
  return { rows: e.rows.map((r) => `${r.path} -> ${r.module}`), complete: e.complete };
}
const row = (path, module) => ({ rows: [`${path} -> ${module}`], complete: true });

const FOUND = {
  "a paths alias": [{ "tsconfig.json": conf({ paths: { "@lib/*": ["./server/lib/*"] } }),
    "server/lib/admin.ts": ADMIN, "app/r/route.ts": use("@lib/admin") }, "app/r/route.ts", "server/lib/admin.ts"],
  "an exact alias": [{ "tsconfig.json": conf({ paths: { "#admin": ["server/admin.ts"] } }),
    "server/admin.ts": ADMIN, "app/r/route.ts": use("#admin") }, "app/r/route.ts", "server/admin.ts"],
  "@/ in a monorepo app": [{ "apps/web/tsconfig.json": conf({ paths: { "@/*": ["./src/*"] } }),
    "apps/web/src/lib/admin.ts": ADMIN, "apps/web/src/app/route.ts": use("@/lib/admin") }, "apps/web/src/app/route.ts", "apps/web/src/lib/admin.ts"],
  "baseUrl alone": [{ "tsconfig.json": conf({ baseUrl: "./server" }),
    "server/lib/admin.ts": ADMIN, "app/r/route.ts": use("lib/admin") }, "app/r/route.ts", "server/lib/admin.ts"],
  "paths from baseUrl": [{ "tsconfig.json": conf({ baseUrl: "server", paths: { "$lib/*": ["lib/*"] } }),
    "server/lib/admin.ts": ADMIN, "app/r/route.ts": use("$lib/admin") }, "app/r/route.ts", "server/lib/admin.ts"],
  "a later target": [{ "tsconfig.json": conf({ paths: { "@lib/*": ["./gen/*", "./server/*"] } }),
    "server/admin.ts": ADMIN, "app/r/route.ts": use("@lib/admin") }, "app/r/route.ts", "server/admin.ts"],
  "comments and trailing commas": [{ "tsconfig.json": '{ // app\n "compilerOptions": { /* a */ "paths": { "@lib/*": ["./server/*"], }, },\n}\n',
    "server/admin.ts": ADMIN, "app/r/route.ts": use("@lib/admin") }, "app/r/route.ts", "server/admin.ts"],
  "an extended config, its paths from its own folder": [{ "config/base.json": conf({ paths: { "@lib/*": ["../server/*"] } }),
    "tsconfig.json": conf({ strict: true }, { extends: "./config/base" }),
    "server/admin.ts": ADMIN, "app/r/route.ts": use("@lib/admin") }, "app/r/route.ts", "server/admin.ts"],
  "a referenced config": [{ "tsconfig.json": JSON.stringify({ files: [], references: [{ path: "./tsconfig.node.json" }, { path: "./tsconfig.app.json" }] }),
    "tsconfig.node.json": conf({}), "tsconfig.app.json": conf({ paths: { "@lib/*": ["./server/*"] } }),
    "server/admin.ts": ADMIN, "app/r/route.ts": use("@lib/admin") }, "app/r/route.ts", "server/admin.ts"],
  "jsconfig.json": [{ "jsconfig.json": conf({ paths: { "@lib/*": ["./server/*"] } }),
    "server/admin.js": ADMIN, "app/r/route.js": use("@lib/admin") }, "app/r/route.js", "server/admin.js"],
  "the longest matching alias": [{ "tsconfig.json": conf({ paths: { "@/*": ["./web/*"], "@/server/*": ["./api/*"] } }),
    "api/admin.ts": ADMIN, "web/server/admin.ts": "export const admin = null;\n", "app/r/route.ts": use("@/server/admin") }, "app/r/route.ts", "api/admin.ts"],
  "@/ where the config says, not the first guess": [{ "tsconfig.json": conf({ paths: { "@/*": ["./src/*"] } }),
    "lib/admin.ts": "export const admin = null;\n", "src/lib/admin.ts": ADMIN, "src/app/route.ts": use("@/lib/admin") }, "src/app/route.ts", "src/lib/admin.ts"],
};
for (const [what, [files, path, module]] of Object.entries(FOUND)) {
  test(`an elevated client imported through an alias has its row: ${what}`, async () => {
    assert.deepEqual(await elevated(files), row(path, module));
  });
}

const SAME = {
  "no config: @/ is the root or src/": [{ "src/lib/admin.ts": ADMIN, "src/app/route.ts": use("@/lib/admin") }, row("src/app/route.ts", "src/lib/admin.ts")],
  "a config with no paths": [{ "tsconfig.json": conf({ strict: true }), "lib/admin.ts": ADMIN, "app/route.ts": use("@/lib/admin") }, row("app/route.ts", "lib/admin.ts")],
  "a package": [{ "tsconfig.json": conf({ baseUrl: ".", paths: { "@lib/*": ["./server/*"] } }), "server/admin.ts": ADMIN, "app/route.ts": use("@acme/admin") }, { rows: [], complete: true }],
};
for (const [what, [files, want]] of Object.entries(SAME)) {
  test(`unchanged: ${what}`, async () => { assert.deepEqual(await elevated(files), want); });
}

test("a config that can't be read leaves the list incomplete when an import may be its alias", async () => {
  const files = { "tsconfig.json": '{ "compilerOptions": { "paths": ', "server/admin.ts": ADMIN, "app/route.ts": use("@lib/admin") };
  assert.deepEqual(await elevated(files), { rows: [], complete: false });
  // only relative and bare package imports: nothing an alias could hide
  const plain = { ...files, "server/admin.ts": "export const admin = 1;\n", "app/route.ts": use("../server/admin") };
  assert.deepEqual(await elevated(plain), { rows: [], complete: true });
});

/* The follow_import half: the guard's body calls auth(), the control. */
const ITEMS = "authz-every-handler.typescript-nextjs.route";
const RULES = `id: ${ITEMS}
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
id: authz-every-handler.typescript-nextjs.auth-unobserved-import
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
const GUARD = "export async function requireAuth() {\n  return await auth();\n}\n";
const guarded = (spec) => `import { requireAuth } from "${spec}";\nexport async function GET(req) {\n  await requireAuth();\n  return Response.json({});\n}\n`;
const rulesDir = realpathSync(mkdtempSync(join(tmpdir(), "alias-rules-")));
mkdirSync(join(rulesDir, "authz-every-handler"));
writeFileSync(join(rulesDir, "authz-every-handler", "typescript-nextjs.yml"), RULES);
async function follow(files) {
  const { root, list } = write(files);
  const rules = loadRules(rulesDir);
  const out = await runRules(rules, list, { key: Buffer.alloc(32, 7), frameworks: ["nextjs"], root });
  const item = out.matches.find((m) => m.rule_id === ITEMS);
  return { control: item.has_control, held: out.matches.some((m) => m.kind === "evidence") };
}
const PATHS = conf({ paths: { "@lib/*": ["./server/*"] } });
test("a guard imported through an alias is followed", { skip: !engineAvailable() }, async () => {
  assert.deepEqual(await follow({ "tsconfig.json": PATHS, "server/guard.ts": GUARD, "app/api/route.ts": guarded("@lib/guard") }), { control: true, held: false });
});
test("a guard whose alias names nothing walked is held, never a fail", { skip: !engineAvailable() }, async () => {
  assert.deepEqual(await follow({ "tsconfig.json": PATHS, "app/api/route.ts": guarded("@lib/guard") }), { control: false, held: true });
});
test("a guard with no control behind an alias still fails", { skip: !engineAvailable() }, async () => {
  const none = "export async function requireAuth() {\n  return null;\n}\n";
  assert.deepEqual(await follow({ "tsconfig.json": PATHS, "server/guard.ts": none, "app/api/route.ts": guarded("@lib/guard") }), { control: false, held: false });
});
test("a guard from a package is not followed", { skip: !engineAvailable() }, async () => {
  assert.deepEqual(await follow({ "tsconfig.json": PATHS, "app/api/route.ts": guarded("@acme/guard") }), { control: false, held: false });
});

/* T29-P5-C348 low 2: the first target that exists wins, so past a target outside the project nothing is known. */
for (const [what, targets] of Object.entries({
  "above the root": ["../../server/*"],
  "above the root, then a walked one": ["../shared/*", "./server/*"],
  "an absolute path": ["/server/*"],
  "more targets than are looked up, the walked one last": [...Array.from({ length: 20 }, (_, i) => `./none${i}/*`), "./server/*"],
})) {
  const files = { "tsconfig.json": conf({ paths: { "@lib/*": targets } }) };
  test(`a target not known to be absent leaves the list incomplete: ${what}`, async () => {
    assert.deepEqual(await elevated({ ...files, "server/admin.ts": ADMIN, "app/route.ts": use("@lib/admin") }), { rows: [], complete: false });
  });
  test(`and its guard is held: ${what}`, { skip: !engineAvailable() }, async () => {
    assert.deepEqual(await follow({ ...files, "server/guard.ts": GUARD, "app/api/route.ts": guarded("@lib/guard") }), { control: false, held: true });
  });
}
test("the last target looked up still counts", async () => {
  const targets = [...Array.from({ length: 19 }, (_, i) => `./none${i}/*`), "./server/*"];
  assert.deepEqual(await elevated({ "tsconfig.json": conf({ paths: { "@lib/*": targets } }), "server/admin.ts": ADMIN, "app/route.ts": use("@lib/admin") }),
    row("app/route.ts", "server/admin.ts"));
});

/* T29-P5-C348 low 1: a declared package is no alias of a config that can't be read. */
test("where the config can't be read, a declared package's guard is dropped and an undeclared one's is held", { skip: !engineAvailable() }, async () => {
  for (const [what, config] of [["a missing base", conf({}, { extends: "../../tsconfig.base.json" })], ["not parsed", '{ "compilerOptions": { ']]) {
    const files = { "tsconfig.json": config, "app/api/route.ts": guarded("@clerk/nextjs/server") };
    assert.deepEqual(await follow({ ...files, "package.json": JSON.stringify({ dependencies: { "@clerk/nextjs": "6.0.0" } }) }), { control: false, held: false }, what);
    assert.deepEqual(await follow(files), { control: false, held: true }, what);
  }
});

/* T29-P5-C348 med 2: the bound on extends. */
test("a wide, deep extends stops, and its config is unread", async () => {
  const wide = (d) => Array.from({ length: 12 }, (_, i) => `./c${d}-${i}.json`);
  const files = { "tsconfig.json": conf({}, { extends: wide(0) }), "server/admin.ts": ADMIN, "app/route.ts": use("@lib/admin") };
  for (let d = 0; d < 9; d += 1) for (let i = 0; i < 12; i += 1) files[`c${d}-${i}.json`] = conf({}, { extends: d < 8 ? wide(d + 1) : [] });
  assert.deepEqual(await elevated(files), { rows: [], complete: false });
});
