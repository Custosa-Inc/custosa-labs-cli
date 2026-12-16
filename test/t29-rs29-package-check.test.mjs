/* T29 RS29 (T29-P1-C705, option b of C1163): files.imports[].package names only real packages.
 * - An SDK table pattern with an open suffix (@sentry/.+, cordova-.+, langchain-.+) would also fit a local module, so a
 *   package that matches only through such an alternative is listed only when the app's manifest declares it.
 * - An exact-name match (openai) is listed as before, with or without a manifest.
 * - An undeclared open-suffix import sends no import row (a row must name its package), but its fingerprint kind is
 *   kept in files.fingerprints: the kind is structure, not a name, and core's use_fingerprints needs it to keep an
 *   assistant's not_applicable open (T29-P1-C859). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildFactDocuments, loadRuleset } from "../lib/inspector/factdoc.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";

const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));

function repo(files) {
  const root = temp("rs29-pkg-");
  for (const [p, t] of Object.entries(files)) {
    mkdirSync(join(root, p, ".."), { recursive: true });
    writeFileSync(join(root, p), t);
  }
  return root;
}
async function filesOf(files) {
  const out = await buildFactDocuments([repo(files)], {
    configDir: temp("rs29-cfg-"),
    ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const d = out.documents[0];
  assert.equal(d.problem, null, JSON.stringify(d.problem));
  return d.document.files;
}
const rows = (f) => f.imports.map((i) => [i.fingerprint, i.package]);

test("RS29: an open-suffix JS import declared in package.json is listed", async () => {
  const f = await filesOf({ "package.json": JSON.stringify({ devDependencies: { "@sentry/node": "8" } }),
    "src/app.ts": "import * as Sentry from '@sentry/node';\n" });
  assert.deepEqual(rows(f), [["error_tracking_sdk", "@sentry/node"]]);
  assert.deepEqual(f.fingerprints, ["error_tracking_sdk"]);
});

test("RS29: an open-suffix Python import declared in requirements.txt is listed", async () => {
  const f = await filesOf({ "requirements.txt": "langchain_community>=0.2\n", "app/chain.py": "from langchain_community.chat_models import ChatOllama\n" });
  assert.deepEqual(rows(f), [["ai_sdk", "langchain-community"]]);
});

test("RS29: the same open-suffix imports with no manifest entry send no row, but keep the fingerprint kind (C859)", async () => {
  let f = await filesOf({ "package.json": JSON.stringify({ dependencies: { express: "4" } }), "src/app.ts": "import * as Sentry from '@sentry/node';\n" });
  assert.deepEqual([rows(f), f.fingerprints], [[], ["error_tracking_sdk"]]);
  assert.ok(!JSON.stringify(f).includes("@sentry/node"));
  f = await filesOf({ "app/chain.py": "from langchain_community.chat_models import ChatOllama\n" });
  assert.deepEqual([rows(f), f.fingerprints], [[], ["ai_sdk"]]);
  assert.ok(!JSON.stringify(f).includes("langchain"));
});

test("RS29: a nameless fingerprint does not take the row from a later declared import of the same kind (C859)", async () => {
  const f = await filesOf({ "package.json": JSON.stringify({ dependencies: { "@bugsnag/js": "7" } }),
    "src/a.ts": "import * as Sentry from '@sentry/node';\n", "src/b.ts": "import Bugsnag from '@bugsnag/js';\n" });
  assert.deepEqual([rows(f), f.fingerprints], [[["error_tracking_sdk", "@bugsnag/js"]], ["error_tracking_sdk"]]);
});

test("RS29: an exact-name import with no manifest is still listed", async () => {
  const f = await filesOf({ "src/ai.ts": "import OpenAI from 'openai';\n" });
  assert.deepEqual(rows(f), [["ai_sdk", "openai"]]);
  assert.deepEqual(f.fingerprints, ["ai_sdk"]);
});

test("RS29: a local module that fits an open suffix is never sent as a package", async () => {
  const f = await filesOf({ "package.json": JSON.stringify({ dependencies: { cordova: "12" } }),
    "src/notes.js": "const notes = require('cordova-patient-notes');\nimport { x } from '@anthropic-ai/patient-intake';\n",
    "app/rag.py": "import llama_index_hiv_registry\nfrom llama_index.vector_stores.patient_charts import Store\n" });
  const sent = JSON.stringify(f);
  for (const name of ["cordova-patient-notes", "@anthropic-ai/patient-intake", "llama-index-hiv-registry", "llama-index-vector-stores-patient-charts"]) {
    assert.ok(!sent.includes(name), name);
  }
  // llama-index is an exact name, so its row stands; the store module under it is open-suffix and undeclared
  assert.deepEqual(rows(f), [["ai_sdk", "llama-index"]]);
});
