// T29 narrow plan build 1, the dry-run option (T29-P1-C581 item 3, proposed in T29-P3-C858, design in T29-P3-C863).
// Off by default. With it (options.skipCodeRules, or CUSTOSA_SKIP_CODE_RULES=1) the inspector skips the code rules and
// runs only the config rules (json, yaml). The rules collector then reads truncated with code_rules_skipped, so core
// reads every practice with a code rule as if the rules did not run (its lines become assistant review lines), and a
// practice whose rules are all config rules as with the rules on.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const RULES = [
  { id: "authz-every-handler.typescript-nextjs.items-handler", language: "typescript" },
  { id: "session-cookie-flags.python-flask.cookie", language: "python" },
  { id: "dependency-scanning-ci.json-generic.app-root", language: "json" },
  { id: "dependency-scanning-ci.yaml-generic.workspace-declared", language: "yaml" },
].map((r) => Object.freeze({ ...r, practice_id: r.id.split(".")[0], kind: "evidence" }));

function tree(files) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "t29-dry-")));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

async function build(options = {}) {
  const { buildFactDocuments, checkDocument } = await import("../lib/inspector/factdoc.mjs");
  const root = tree({ "package.json": '{"name":"x","version":"1.0.0"}\n', "src/a.ts": "export const a = 1;\n" });
  const seen = [];
  const runRules = async (rules) => {
    seen.push(rules.map((r) => r.id));
    return { matches: [], links: [], notAnalyzed: [], analyzed: 2, analyzedPaths: ["package.json", "src/a.ts"],
      languages: ["json", "typescript"], status: "ok", count: rules.length };
  };
  const out = await buildFactDocuments([root], { configDir: mkdtempSync(join(tmpdir(), "t29-dry-cfg-")), runRules,
    ruleset: { id: "2026-10-20.0123abcd", rules: RULES, queries: [] },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }), ...options });
  const doc = out.documents[0].document;
  return { doc, seen, check: checkDocument(doc), rules: doc.collection.find((c) => c.collector === "rules") };
}

test("off by default: every rule runs and the rules collector reads as before", async () => {
  const prior = process.env.CUSTOSA_SKIP_CODE_RULES;
  delete process.env.CUSTOSA_SKIP_CODE_RULES;
  try {
    const { seen, rules, check } = await build();
    assert.deepEqual(seen, [RULES.map((r) => r.id)]);
    assert.deepEqual([rules.status, rules.reason], ["ok", null]);
    assert.equal(check, null);
  } finally {
    if (prior !== undefined) process.env.CUSTOSA_SKIP_CODE_RULES = prior;
  }
});

test("with the option only the config rules run and the rules collector says the code rules were skipped", async () => {
  const { seen, rules, check } = await build({ skipCodeRules: true });
  assert.deepEqual(seen, [["dependency-scanning-ci.json-generic.app-root", "dependency-scanning-ci.yaml-generic.workspace-declared"]]);
  assert.deepEqual([rules.status, rules.reason, rules.count], ["truncated", "code_rules_skipped", 2]);
  assert.equal(check, null);
});

test("the environment variable turns the option on", async () => {
  const prior = process.env.CUSTOSA_SKIP_CODE_RULES;
  process.env.CUSTOSA_SKIP_CODE_RULES = "1";
  try {
    const { rules } = await build();
    assert.deepEqual([rules.status, rules.reason], ["truncated", "code_rules_skipped"]);
  } finally {
    if (prior === undefined) delete process.env.CUSTOSA_SKIP_CODE_RULES; else process.env.CUSTOSA_SKIP_CODE_RULES = prior;
  }
});

test("a rules run cut for another reason keeps that reason", async () => {
  const { buildFactDocuments } = await import("../lib/inspector/factdoc.mjs");
  const root = tree({ "package.json": "{}\n" });
  const runRules = async () => ({ matches: [], links: [], notAnalyzed: [], analyzed: 0, analyzedPaths: [],
    languages: [], status: "truncated", reason: "timeout", count: 1 });
  const out = await buildFactDocuments([root], { configDir: mkdtempSync(join(tmpdir(), "t29-dry-cfg-")), runRules,
    skipCodeRules: true, ruleset: { id: "2026-10-20.0123abcd", rules: RULES, queries: [] },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) });
  const rules = out.documents[0].document.collection.find((c) => c.collector === "rules");
  assert.deepEqual([rules.status, rules.reason], ["truncated", "timeout"]);
});
