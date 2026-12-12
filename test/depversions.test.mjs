/* files.dependency_versions (T29 NC2, work-map I-7): the versions npm lockfiles and package.json give the packages
 * core's auth-bypass table lists (the schema's enum), one entry per file. Lockfile formats: package-lock v1 and v3,
 * npm-shrinkwrap, pnpm-lock v5, v6 and v9, yarn.lock v1 and berry, bun.lock; bun.lockb is unsupported_format. A git,
 * file, link or URL copy is non_registry with no versions; a manifest sends its range only when no lockfile resolves
 * the package. Unlisted packages never appear. Absent when the walk could hide a file. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { dependencyVersionsOf, ENTRIES_MAX, LISTED, PACKAGES_MAX, VERSIONS_MAX, globMatches, parseLockYaml } from "../lib/inspector/depversions.mjs";
import { buildFactDocuments, checkDocument } from "../lib/inspector/factdoc.mjs";
import { FACT_SCHEMA, validateFactDocument } from "../lib/inspector/schema.mjs";

const repo = (files) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nc2-dv-")));
  for (const [p, t] of Object.entries(files)) {
    mkdirSync(dirname(join(root, p)), { recursive: true });
    writeFileSync(join(root, p), t);
  }
  return root;
};
const walkOf = (files, notAnalyzed = []) => ({ files: Object.keys(files).map((path) => ({ path })), notAnalyzed });
const same = (p) => p;
async function versions(files, opts = {}) {
  const root = repo(files);
  return dependencyVersionsOf(root, walkOf(files), same, null, opts);
}
const pkgs = (entry) => entry.packages.map((p) => [p.name, p.versions, p.declared, p.non_registry]);
const byPath = (entries) => Object.fromEntries(entries.map((e) => [e.path, e]));
const TGZ = (n, v) => `https://registry.npmjs.org/${n}/-/${n.split("/").pop()}-${v}.tgz`;

test("the listed names, caps and shape come from the synced schema", () => {
  const field = FACT_SCHEMA.properties.files.properties.dependency_versions;
  assert.deepEqual([...LISTED], field.items.properties.packages.items.properties.name.enum);
  assert.deepEqual([...LISTED], ["fastify", "hono", "next", "nuxt"]);
  assert.equal(ENTRIES_MAX, 2000);
  assert.equal(PACKAGES_MAX, 50);
  assert.equal(VERSIONS_MAX, 50);
});

test("package-lock v3: registry versions, a nested node_modules copy, an unlisted package never sent", async () => {
  const lock = { name: "app", lockfileVersion: 3, packages: {
    "": { dependencies: { next: "^14.0.0", express: "^4" } },
    "node_modules/next": { version: "14.2.24", resolved: TGZ("next", "14.2.24") },
    "node_modules/express": { version: "4.19.2", resolved: TGZ("express", "4.19.2") },
    "node_modules/some-lib/node_modules/next": { version: "15.5.18", resolved: TGZ("next", "15.5.18") },
    "node_modules/hono": { version: "4.11.4" },
  } };
  const [e] = await versions({ "package-lock.json": JSON.stringify(lock) });
  assert.deepEqual(e, { path: "package-lock.json", ecosystem: "npm", source: "lockfile", status: "ok", reason: null,
    packages: [{ name: "hono", versions: ["4.11.4"], declared: null, non_registry: false },
      { name: "next", versions: ["14.2.24", "15.5.18"], declared: null, non_registry: false }] });
  assert.ok(!JSON.stringify(e).includes("express"));
});

test("package-lock v1 and npm-shrinkwrap: the dependencies tree, nested copies and an npm: alias", async () => {
  const lock = { lockfileVersion: 1, dependencies: {
    next: { version: "13.5.8", resolved: TGZ("next", "13.5.8"), dependencies: { fastify: { version: "4.28.1" } } },
    "my-hono": { version: "npm:hono@4.10.1" },
    express: { version: "4.19.2" },
  } };
  const got = byPath(await versions({ "package-lock.json": JSON.stringify(lock), "sub/npm-shrinkwrap.json": JSON.stringify(lock) }));
  for (const p of ["package-lock.json", "sub/npm-shrinkwrap.json"]) {
    assert.deepEqual(pkgs(got[p]), [["fastify", ["4.28.1"], null, false], ["hono", ["4.10.1"], null, false], ["next", ["13.5.8"], null, false]]);
  }
});

test("lockfile copies from git, a file, a link or a URL are non_registry with no versions, beside a registry copy", async () => {
  const lock = { lockfileVersion: 3, packages: {
    "": {},
    "node_modules/next": { version: "14.2.24", resolved: "git+ssh://git@github.com/vercel/next.js.git#abc123" },
    "node_modules/a/node_modules/next": { version: "16.2.6", resolved: TGZ("next", "16.2.6") },
    "node_modules/hono": { version: "4.11.4", resolved: "file:../hono" },
    "node_modules/nuxt": { resolved: "packages/nuxt", link: true },
    "node_modules/fastify": { version: "5.12.2", resolved: "https://example.com/fastify.tgz" },
  } };
  const [e] = await versions({ "package-lock.json": JSON.stringify(lock) });
  assert.deepEqual(pkgs(e), [["fastify", [], null, true], ["hono", [], null, true], ["next", ["16.2.6"], null, false],
    ["next", [], null, true], ["nuxt", [], null, true]]);
});

test("pnpm-lock v9 with importers, a git package and a link; v6 peers; v5 keys", async () => {
  const v9 = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      next:
        specifier: ^14.0.0
        version: 14.2.24(react@18.2.0)
      hono:
        specifier: workspace:*
        version: link:packages/hono

  apps/web:
    dependencies:
      express:
        specifier: ^4
        version: 4.19.2

packages:

  next@14.2.24:
    resolution: {integrity: sha512-abc==}
    engines: {node: '>=18.17.0'}
    hasBin: true

  '@next/env@14.2.24':
    resolution: {integrity: sha512-def==}

  fastify@https://codeload.github.com/fastify/fastify/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/fastify/fastify/tar.gz/abc}
    version: 5.0.0

  express@4.19.2:
    resolution: {integrity: sha512-ghi==}
    os: [darwin, linux]

snapshots:

  next@14.2.24(react@18.2.0):
    dependencies:
      '@next/env': 14.2.24
    transitivePeerDependencies:
      - supports-color
`;
  const v6 = `lockfileVersion: '6.0'

dependencies:
  next:
    specifier: ^15.0.0
    version: 15.2.2(react-dom@18.2.0)(react@18.2.0)

packages:

  /next@15.2.2(react-dom@18.2.0)(react@18.2.0):
    resolution: {integrity: sha512-x==}
    dev: false

  /@scope/thing@1.0.0:
    resolution: {integrity: sha512-y==}
`;
  const v5 = `lockfileVersion: 5.4

specifiers:
  nuxt: ^3.11.0

dependencies:
  nuxt: 3.21.9_vue@3.4.0

packages:

  /nuxt/3.21.9_vue@3.4.0:
    resolution: {integrity: sha512-z==}
    dev: false

  registry.example.com/hono/4.10.1:
    resolution: {integrity: sha512-w==}

  github.com/vercel/next.js/abc123:
    resolution: {tarball: https://codeload.github.com/vercel/next.js/tar.gz/abc123}
    name: next
    version: 14.0.0
`;
  const got = byPath(await versions({ "pnpm-lock.yaml": v9, "b/pnpm-lock.yaml": v6, "c/pnpm-lock.yaml": v5 }));
  assert.deepEqual(pkgs(got["pnpm-lock.yaml"]), [["fastify", [], null, true], ["hono", [], null, true], ["next", ["14.2.24"], null, false]]);
  assert.deepEqual(pkgs(got["b/pnpm-lock.yaml"]), [["next", ["15.2.2"], null, false]]);
  assert.deepEqual(pkgs(got["c/pnpm-lock.yaml"]), [["hono", ["4.10.1"], null, false], ["next", [], null, true], ["nuxt", ["3.21.9"], null, false]]);
});

test("pnpm 10's two-document lockfile reads both documents", async () => {
  const text = `---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 10.0.0
        version: 10.0.0

packages:

  pnpm@10.0.0:
    resolution: {integrity: sha512-p==}

---
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      hono:
        specifier: ^4
        version: 4.11.3

packages:

  hono@4.11.3:
    resolution: {integrity: sha512-h==}
`;
  const [e] = await versions({ "pnpm-lock.yaml": text });
  assert.equal(e.status, "ok");
  assert.deepEqual(pkgs(e), [["hono", ["4.11.3"], null, false]]);
});

test("yarn.lock v1: specifier lists, quoted scoped names, a git copy and an alias", async () => {
  const text = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@next/env@14.2.24":
  version "14.2.24"
  resolved "${TGZ("@next/env", "14.2.24")}#abc"

next@^14.0.0, next@^14.2.0:
  version "14.2.24"
  resolved "${TGZ("next", "14.2.24")}#def"
  integrity sha512-abc
  dependencies:
    "@next/env" "14.2.24"

"fastify@https://github.com/fastify/fastify.git#v5":
  version "5.0.0"
  resolved "https://codeload.github.com/fastify/fastify/tar.gz/abc"

my-hono@npm:hono@^4:
  version "4.11.3"
  resolved "${TGZ("hono", "4.11.3")}"

express@^4:
  version "4.19.2"
`;
  const [e] = await versions({ "yarn.lock": text });
  assert.deepEqual(pkgs(e), [["fastify", [], null, true], ["hono", ["4.11.3"], null, false], ["next", ["14.2.24"], null, false]]);
});

test("yarn.lock berry: npm: resolutions, a git resolution, workspaces", async () => {
  const text = `# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    next: "npm:^15.0.0"
  languageName: unknown
  linkType: soft

"next@npm:^15.0.0, next@npm:^15.2.0":
  version: 15.2.2
  resolution: "next@npm:15.2.2"
  dependencies:
    "@next/env": "npm:15.2.2"
  peerDependenciesMeta:
    sass:
      optional: true
  bin:
    next: dist/bin/next
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"nuxt@https://github.com/nuxt/nuxt.git#commit=abc":
  version: 3.21.9
  resolution: "nuxt@https://github.com/nuxt/nuxt.git#commit=abc"
  languageName: node
  linkType: hard

"web@workspace:apps/web":
  version: 0.0.0-use.local
  resolution: "web@workspace:apps/web"
  languageName: unknown
  linkType: soft
`;
  const [e] = await versions({ "yarn.lock": text });
  assert.deepEqual(pkgs(e), [["next", ["15.2.2"], null, false], ["nuxt", [], null, true]]);
});

test("bun.lock (JSONC with trailing commas): versions, a workspace and a github copy; bun.lockb is unsupported_format", async () => {
  const text = `{
  "lockfileVersion": 1,
  // a comment
  "workspaces": {
    "": { "name": "app", "dependencies": { "next": "^14", }, },
    "apps/api": { "name": "api", "dependencies": { "fastify": "github:fastify/fastify", }, },
  },
  "packages": {
    "next": ["next@14.2.24", "", { "dependencies": {} }, "sha512-abc"],
    "x/next": ["next@16.2.6", "", {}, "sha512-def"],
    "fastify": ["fastify@github:fastify/fastify#abc", {}],
    "express": ["express@4.19.2", "", {}, "sha512-ghi"],
  },
}
`;
  const got = byPath(await versions({ "bun.lock": text, "old/bun.lockb": "\u0000binary" }));
  assert.deepEqual(pkgs(got["bun.lock"]), [["fastify", [], null, true], ["next", ["14.2.24", "16.2.6"], null, false]]);
  assert.deepEqual(got["old/bun.lockb"], { path: "old/bun.lockb", ecosystem: "npm", source: "lockfile", status: "not_read",
    reason: "unsupported_format", packages: [] });
});

test("an ok file with none of the listed packages is an ok entry with packages []", async () => {
  const got = await versions({ "package.json": JSON.stringify({ dependencies: { express: "^4" } }),
    "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/express": { version: "4.19.2" } } }) });
  assert.deepEqual(got.map((e) => [e.path, e.status, e.reason, e.packages]), [["package-lock.json", "ok", null, []], ["package.json", "ok", null, []]]);
});

test("parse_error on bad text, too_large past the read cap, and a listed package's bad version", async () => {
  const lock = (v) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/next": { version: v } } });
  const got = byPath(await versions({ "a/package-lock.json": "{not json", "b/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  a: &x 1\n",
    "c/yarn.lock": "next@^14:\nversion 14\n", "d/package-lock.json": lock("14.2"), "e/package.json": "[1]",
    "f/package-lock.json": lock("14.2.24") + " ".repeat(100) }, { readMax: 120 }));
  for (const p of ["a/package-lock.json", "b/pnpm-lock.yaml", "c/yarn.lock", "d/package-lock.json", "e/package.json"]) {
    assert.deepEqual([got[p].status, got[p].reason, got[p].packages], ["not_read", "parse_error", []], p);
  }
  assert.deepEqual([got["f/package-lock.json"].status, got["f/package-lock.json"].reason], ["not_read", "too_large"]);
  // an unlisted package's odd version is no error
  const [ok] = await versions({ "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/x": { version: "weird" } } }) });
  assert.equal(ok.status, "ok");
});

test("more versions than the schema takes makes the entry not_read, never a cut list", async () => {
  const packages = { "": {} };
  for (let i = 0; i <= VERSIONS_MAX; i++) packages[`node_modules/a${i}/node_modules/next`] = { version: `14.0.${i}` };
  const [e] = await versions({ "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages }) });
  assert.deepEqual([e.status, e.reason, e.packages], ["not_read", "too_large", []]);
});

test("package.json: its range only when no lockfile resolves the package; git, file, workspace and alias specs send no text", async () => {
  const manifest = { dependencies: { next: "^14.0.0", express: "^4" }, devDependencies: { hono: "github:honojs/hono" },
    peerDependencies: { nuxt: "npm:nuxt@3" }, optionalDependencies: { fastify: "5.12.1" } };
  const alone = await versions({ "package.json": JSON.stringify(manifest) });
  assert.deepEqual(alone.map((e) => [e.path, e.source, e.status]), [["package.json", "manifest", "ok"]]);
  assert.deepEqual(pkgs(alone[0]), [["fastify", [], "5.12.1", false], ["hono", [], null, true], ["next", [], "^14.0.0", false],
    ["nuxt", [], null, true]]);
  const lock = { lockfileVersion: 3, packages: { "": {}, "node_modules/next": { version: "14.2.30", resolved: TGZ("next", "14.2.30") } } };
  const both = byPath(await versions({ "package.json": JSON.stringify(manifest), "package-lock.json": JSON.stringify(lock) }));
  // next is resolved by the lockfile beside it; fastify isn't in it, so its range is still sent
  assert.deepEqual(pkgs(both["package.json"]), [["fastify", [], "5.12.1", false], ["hono", [], null, true], ["next", [], null, false],
    ["nuxt", [], null, true]]);
  for (const spec of ["file:../next", "link:../next", "workspace:*", "https://x.example/next.tgz", "vercel/next.js", "git+https://g.example/n.git"]) {
    const [e] = await versions({ "package.json": JSON.stringify({ dependencies: { next: spec } }) });
    assert.deepEqual(pkgs(e), [["next", [], null, true]], spec);
    assert.ok(!JSON.stringify(e).includes(spec), spec);
  }
  // a spec the schema's declared pattern refuses, when it is needed, is a parse_error (never dropped)
  const [bad] = await versions({ "package.json": JSON.stringify({ dependencies: { next: "^14.0.0, ^15" } }) });
  assert.deepEqual([bad.status, bad.reason], ["not_read", "parse_error"]);
});

test("a workspace manifest is resolved by the root lockfile that records it, or yarn v1's workspaces globs", async () => {
  const web = JSON.stringify({ dependencies: { next: "^14.0.0" } });
  const npmLock = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "apps/web": { name: "web" }, "node_modules/next": { version: "14.2.30" } } });
  const a = byPath(await versions({ "package.json": "{}", "package-lock.json": npmLock, "apps/web/package.json": web, "tools/x/package.json": web }));
  assert.deepEqual(pkgs(a["apps/web/package.json"]), [["next", [], null, false]]);
  assert.deepEqual(pkgs(a["tools/x/package.json"]), [["next", [], "^14.0.0", false]]); // not a workspace the lockfile records
  const yarn = `next@^14.0.0:\n  version "14.2.30"\n  resolved "${TGZ("next", "14.2.30")}"\n`;
  const b = byPath(await versions({ "package.json": JSON.stringify({ workspaces: ["apps/*", "!apps/legacy"] }), "yarn.lock": yarn,
    "apps/web/package.json": web, "apps/legacy/package.json": web }));
  assert.deepEqual(pkgs(b["apps/web/package.json"]), [["next", [], null, false]]);
  assert.deepEqual(pkgs(b["apps/legacy/package.json"]), [["next", [], "^14.0.0", false]]);
  assert.ok(globMatches("packages/**", "packages/a/b") && globMatches("pkg-*", "pkg-a") && !globMatches("apps/*", "apps/a/b"));
});

test("a lockfile the walk skipped as too large is still read, at the larger cap", async () => {
  const files = { "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/next": { version: "15.5.18" } } }) };
  const root = repo(files);
  const walk = { files: [], notAnalyzed: [{ path: "package-lock.json", kind: "file", reason: "too_large", tracked: null }] };
  const [e] = await dependencyVersionsOf(root, walk, (p) => `s/${p}`, null);
  assert.deepEqual([e.path, e.status, pkgs(e)], ["s/package-lock.json", "ok", [["next", ["15.5.18"], null, false]]]);
});

test("absent when the walk could hide a file, past the entry cap, or past the time budget", async () => {
  const root = repo({ "package.json": "{}" });
  assert.equal(await dependencyVersionsOf(root, walkOf({ "package.json": "" }), same, "file_limit"), null);
  assert.equal(await dependencyVersionsOf(root, walkOf({ "package.json": "" }, [{ path: "vendor", kind: "directory", reason: "unreadable", tracked: "not_checked" }]), same, null), null);
  assert.equal(await dependencyVersionsOf(root, null, same, null), null);
  const many = { files: Array.from({ length: ENTRIES_MAX + 1 }, (_, i) => ({ path: `p${i}/package.json` })), notAnalyzed: [] };
  assert.equal(await dependencyVersionsOf(root, many, same, null), null);
  assert.equal(await dependencyVersionsOf(root, walkOf({ "package.json": "" }), same, null, { until: Date.now() - 1 }), null);
  assert.deepEqual(await dependencyVersionsOf(root, walkOf({ "src/a.js": "" }), same, null), []);
});

test("the YAML subset refuses anchors, aliases, block scalars and bad indents", () => {
  for (const t of ["a: &x 1\n", "a: *x\n", "a: |\n  x\n", "a:\n  b: 1\n   c: 2\n", "a: 1\na: 2\n"]) {
    assert.throws(() => parseLockYaml(t), undefined, t);
  }
  assert.deepEqual(parseLockYaml("a:\n  'b c': {d: 'e''f', g: [h, \"i\"]}\n  j:\n    - k\n    - l\n"), { a: { "b c": { d: "e'f", g: ["h", "i"] }, j: ["k", "l"] } });
});

// --- the fact document -----------------------------------------------------------------------------------------------

async function documentFor(files) {
  const root = repo(files);
  const runRules = async () => ({ matches: [], links: [], notAnalyzed: [], analyzed: 1, analyzedPaths: ["src/index.js"],
    languages: ["javascript"], status: "ok", count: 0 });
  const out = await buildFactDocuments([root], { configDir: mkdtempSync(join(tmpdir(), "nc2-dv-cfg-")), runRules,
    ruleset: { id: "2026-10-20.0123abcd", rules: [], queries: [] },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) });
  return out.documents[0].document;
}

test("the fact document sends files.dependency_versions and validates against the schema", async () => {
  const doc = await documentFor({
    "package.json": JSON.stringify({ dependencies: { next: "^14.0.0", express: "^4" } }),
    "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/next": { version: "14.2.24", resolved: TGZ("next", "14.2.24") },
      "node_modules/express": { version: "4.19.2" } } }),
    "docs/demo/bun.lockb": "\u0000",
    "src/index.js": "export const a = 1;\n",
  });
  assert.deepEqual(doc.files.dependency_versions, [
    { path: "docs/demo/bun.lockb", ecosystem: "npm", source: "lockfile", status: "not_read", reason: "unsupported_format", packages: [] },
    { path: "package-lock.json", ecosystem: "npm", source: "lockfile", status: "ok", reason: null,
      packages: [{ name: "next", versions: ["14.2.24"], declared: null, non_registry: false }] },
    { path: "package.json", ecosystem: "npm", source: "manifest", status: "ok", reason: null,
      packages: [{ name: "next", versions: [], declared: null, non_registry: false }] },
  ]);
  assert.equal(validateFactDocument(doc), null);
  assert.equal(checkDocument(doc), null);
});

test("the fact document leaves files.dependency_versions out on a walk gap, with files.manifests", async () => {
  // node_modules outside git: an excluded folder whose tracked state isn't known could hide a lockfile
  const doc = await documentFor({ "package.json": JSON.stringify({ dependencies: { next: "14.2.24" } }),
    "node_modules/x/package.json": "{}", "src/index.js": "export const a = 1;\n" });
  assert.equal(doc.files.manifests, undefined);
  assert.equal(doc.files.dependency_versions, undefined);
  assert.equal(validateFactDocument(doc), null);
});

test("package.json: an npm alias of a listed package under another key sends that package's range (C1208 med 3)", async () => {
  const manifest = { dependencies: { "x-hono": "npm:hono@4.0.0", express: "npm:express@4" }, devDependencies: { n: "npm:next@^16.2.11" } };
  const [alone] = await versions({ "package.json": JSON.stringify(manifest) });
  assert.deepEqual(pkgs(alone), [["hono", [], "4.0.0", false], ["next", [], "^16.2.11", false]]);
  const lock = { lockfileVersion: 3, packages: { "": {}, "node_modules/x-hono": { name: "hono", version: "4.0.0", resolved: TGZ("hono", "4.0.0") } } };
  const both = byPath(await versions({ "package.json": JSON.stringify(manifest), "package-lock.json": JSON.stringify(lock) }));
  assert.deepEqual(pkgs(both["package.json"]), [["hono", [], null, false], ["next", [], "^16.2.11", false]]);
  assert.deepEqual(pkgs(both["package-lock.json"]), [["hono", ["4.0.0"], null, false]]);
});
