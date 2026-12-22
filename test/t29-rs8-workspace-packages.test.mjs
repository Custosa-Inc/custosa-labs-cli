/* T29 RS8 slice 2: a monorepo's own package ("@acme/db") and a package.json imports key ("#db") are local imports. The
 * inspector read both as npm packages, so a service-role client kept there gave no files.elevated_imports row while the
 * list said it was complete, and a guard kept there left its handler with no control. Made-up names only. */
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
const pkg = (name, more = {}) => JSON.stringify({ name, ...more });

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

const APP = "apps/web/app/route.ts";
const FOUND = {
  "main": [{ "packages/db/package.json": pkg("@acme/db", { main: "./lib/client.ts" }), "packages/db/lib/client.ts": ADMIN }, "@acme/db", "packages/db/lib/client.ts"],
  "main without ./": [{ "packages/db/package.json": pkg("@acme/db", { main: "client.ts" }), "packages/db/client.ts": ADMIN }, "@acme/db", "packages/db/client.ts"],
  "a built main, read from src": [{ "packages/db/package.json": pkg("@acme/db", { main: "./dist/index.js" }), "packages/db/src/index.ts": ADMIN }, "@acme/db", "packages/db/src/index.ts"],
  "no entry field": [{ "packages/db/package.json": pkg("@acme/db"), "packages/db/index.ts": ADMIN }, "@acme/db", "packages/db/index.ts"],
  "an unscoped name": [{ "packages/db/package.json": pkg("acme-db"), "packages/db/src/index.ts": ADMIN }, "acme-db", "packages/db/src/index.ts"],
  "exports as a string": [{ "packages/db/package.json": pkg("@acme/db", { exports: "./src/client.ts" }), "packages/db/src/client.ts": ADMIN }, "@acme/db", "packages/db/src/client.ts"],
  "exports with conditions": [{ "packages/db/package.json": pkg("@acme/db", { exports: { ".": { types: "./dist/a.d.ts", import: { default: "./src/client.ts" } } } }), "packages/db/src/client.ts": ADMIN }, "@acme/db", "packages/db/src/client.ts"],
  "an exports subpath": [{ "packages/db/package.json": pkg("@acme/db", { exports: { "./admin": "./src/server/admin.ts" } }), "packages/db/src/server/admin.ts": ADMIN }, "@acme/db/admin", "packages/db/src/server/admin.ts"],
  "an exports pattern": [{ "packages/db/package.json": pkg("@acme/db", { exports: { "./*": "./src/*.ts" } }), "packages/db/src/admin.ts": ADMIN }, "@acme/db/admin", "packages/db/src/admin.ts"],
  "a built exports pattern, read from src": [{ "packages/db/package.json": pkg("@acme/db", { exports: { "./*": "./dist/*.js" } }), "packages/db/src/admin.ts": ADMIN }, "@acme/db/admin", "packages/db/src/admin.ts"],
  "a subpath with no exports": [{ "packages/db/package.json": pkg("@acme/db"), "packages/db/src/admin.ts": ADMIN }, "@acme/db/src/admin", "packages/db/src/admin.ts"],
  "package.json imports": [{ "apps/web/package.json": pkg("web", { imports: { "#db": "./server/admin.ts" } }), "apps/web/server/admin.ts": ADMIN }, "#db", "apps/web/server/admin.ts"],
  "a package.json imports pattern": [{ "apps/web/package.json": pkg("web", { imports: { "#lib/*": { default: "./server/*.ts" } } }), "apps/web/server/admin.ts": ADMIN }, "#lib/admin", "apps/web/server/admin.ts"],
  "beside a tsconfig alias": [{ "tsconfig.json": JSON.stringify({ compilerOptions: { paths: { "@/*": ["./src/*"] } } }), "packages/db/package.json": pkg("@acme/db"), "packages/db/src/index.ts": ADMIN }, "@acme/db", "packages/db/src/index.ts"],
};
for (const [what, [files, spec, module]] of Object.entries(FOUND)) {
  test(`an elevated client in the repo's own package has its row: ${what}`, async () => {
    assert.deepEqual(await elevated({ ...files, [APP]: use(spec) }), row(APP, module));
  });
}

test("the repo's own package whose file isn't walked leaves the list incomplete", async () => {
  const files = { "packages/db/package.json": pkg("@acme/db", { main: "./gen/client.js" }), [APP]: use("@acme/db") };
  assert.deepEqual(await elevated(files), { rows: [], complete: false });
});

const SAME = {
  "an npm package": { "package.json": pkg("web", { dependencies: { "@acme/db": "1.0.0" } }), "db/index.ts": ADMIN },
  "a package named only in a test fixture": { "tests/fixtures/db/package.json": pkg("@acme/db"), "tests/fixtures/db/index.ts": ADMIN },
  "a package.json that can't be read": { "packages/db/package.json": "{", "packages/db/index.ts": ADMIN },
};
for (const [what, files] of Object.entries(SAME)) {
  test(`read as before: ${what}`, async () => {
    assert.deepEqual(await elevated({ ...files, [APP]: use("@acme/db") }), { rows: [], complete: true });
  });
}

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
const PACKAGE = { "packages/auth/package.json": pkg("@acme/auth"), "apps/web/app/api/route.ts": guarded("@acme/auth") };
test("a guard in the repo's own package is followed", { skip: !engineAvailable() }, async () => {
  assert.deepEqual(await follow({ ...PACKAGE, "packages/auth/src/index.ts": GUARD }), { control: true, held: false });
});
test("a guard in the repo's own package whose file isn't walked is held, never a fail", { skip: !engineAvailable() }, async () => {
  assert.deepEqual(await follow(PACKAGE), { control: false, held: true });
});
test("a guard with no control in the repo's own package still fails", { skip: !engineAvailable() }, async () => {
  const none = "export async function requireAuth() {\n  return null;\n}\n";
  assert.deepEqual(await follow({ ...PACKAGE, "packages/auth/src/index.ts": none }), { control: false, held: false });
});
test("a guard from an npm package is not followed", { skip: !engineAvailable() }, async () => {
  assert.deepEqual(await follow({ ...PACKAGE, "apps/web/app/api/route.ts": guarded("@other/auth") }), { control: false, held: false });
});

/* P5 T29-C352 low 3: a copy of an npm package in the repo is not what runs. A guard in it passed the handler. */
const COPY = { "server/index.ts": "export async function requireAuth() {\n  return await auth();\n}\n" };
const copyAt = (dir, name = "@clerk/nextjs") => ({ [`${dir}/package.json`]: pkg(name, { exports: { "./server": "./server/index.ts" } }), [`${dir}/server/index.ts`]: COPY["server/index.ts"] });
const ROUTE = { "app/api/route.ts": guarded("@clerk/nextjs/server") };
const deps = (spec, more = {}) => ({ "package.json": pkg("web", { dependencies: { "@clerk/nextjs": spec }, ...more }) });
const NOT_OWN = {
  "in vendor/": copyAt("vendor/clerk"),
  "in third_party/": copyAt("libs/third_party/clerk"),
  "in examples/": copyAt("examples/clerk"),
  "declared from the registry": { ...copyAt("copies/clerk"), ...deps("^6.0.0") },
  "declared from the registry, the workspaces list elsewhere": { ...copyAt("copies/clerk"), ...deps("^6.0.0", { workspaces: ["packages/*"] }) },
  "taken out of the workspaces list": { ...copyAt("packages/clerk"), ...deps("^6.0.0", { workspaces: ["packages/*", "!packages/clerk"] }) },
  "one folder too deep for the list": { ...copyAt("packages/a/clerk"), ...deps("^6.0.0", { workspaces: ["packages/*"] }) },
};
for (const [what, files] of Object.entries(NOT_OWN)) {
  test(`a guard in a copy of an npm package is not followed: ${what}`, { skip: !engineAvailable() }, async () => {
    assert.deepEqual(await follow({ ...files, ...ROUTE }), { control: false, held: false });
  });
}
const OWN = {
  "npm workspaces, declared by a plain version": { ...copyAt("packages/clerk"), ...deps("6.0.0", { workspaces: ["packages/*"] }) },
  "yarn's workspaces object": { ...copyAt("packages/clerk"), ...deps("6.0.0", { workspaces: { packages: ["./packages/*"] } }) },
  "a workspaces list that names vendor/": { ...copyAt("vendor/clerk"), ...deps("6.0.0", { workspaces: ["vendor/clerk/"] }) },
  "** over folders": { ...copyAt("packages/a/b/clerk"), ...deps("6.0.0", { workspaces: ["packages/**"] }) },
  "a * inside a name": { ...copyAt("packages/my-clerk-fork"), ...deps("6.0.0", { workspaces: ["packages/my-*-fork"] }) },
  "pnpm-workspace.yaml": { ...copyAt("packages/clerk"), ...deps("6.0.0"), "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n" },
  "lerna.json": { ...copyAt("packages/clerk"), ...deps("6.0.0"), "lerna.json": JSON.stringify({ packages: ["packages/*"] }) },
  "a list in a folder of its own": { ...copyAt("js/packages/clerk"), ...deps("6.0.0"), "js/package.json": pkg("js", { workspaces: ["packages/*"] }) },
  "declared as workspace:": { ...copyAt("copies/clerk"), ...deps("workspace:*") },
  "declared as file:, in vendor/": { ...copyAt("vendor/clerk"), ...deps("file:./vendor/clerk") },
};
for (const [what, files] of Object.entries(OWN)) {
  test(`a guard in the repo's own package is followed: ${what}`, { skip: !engineAvailable() }, async () => {
    assert.deepEqual(await follow({ ...files, ...ROUTE }), { control: true, held: false });
  });
}
