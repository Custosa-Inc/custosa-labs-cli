// T29 RS13 slice 1: the git history read hands each blob to the secret scan and drops it, so history is never held
// in memory as a whole. Before, readHistory kept every history blob (up to HISTORY_LIMITS.totalBytes, 512 MB of
// inflated text, about 1 GB of heap) and the scan ran afterwards; a big repository's history read as truncated
// size_limit, or ran the MCP server out of memory first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildFactDocuments, loadRuleset } from "../lib/inspector/factdoc.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { locateGitdir } from "../lib/inspector/gitread.mjs";
import { readHistory, HISTORY_LIMITS } from "../lib/inspector/githistory.mjs";

const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const put = (root, path, text) => { mkdirSync(join(root, path, ".."), { recursive: true }); writeFileSync(join(root, path), text); };
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const g = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: ENV, stdio: ["ignore", "pipe", "pipe"] }).toString();
// Built at run time, so no literal credential sits in the repository.
const pgUrl = (n) => `postgresql://app:${["Zq7w", "Vm2K", String(n).padStart(4, "0")].join("")}@db.example.org:5432/app`;

function repo(steps) {
  const root = temp("rs13-");
  g(root, "init", "-q", "-b", "main");
  steps.forEach((files, i) => {
    for (const [p, t] of Object.entries(files)) {
      if (t === null) rmSync(join(root, p));
      else put(root, p, t);
    }
    g(root, "add", "-A");
    g(root, "commit", "-q", "--allow-empty", "-m", `c${i}`);
  });
  return root;
}

test("with onBlob, every history blob goes to the caller as it is read, none is kept, and the total byte cap doesn't apply", async () => {
  const root = repo([
    { "a.js": `const a = "${"x".repeat(200)}";\n`, "b.js": `const b = "${"y".repeat(200)}";\n` },
    { "a.js": "const a = 1;\n", "b.js": "const b = 2;\n" },
    { "a.js": "const a = 3;\n", "b.js": null },
  ]);
  const kept = await readHistory(await locateGitdir(root));
  assert.equal(kept.status, "ok");
  const want = kept.blobs.map((b) => `${b.path}\0${b.text.toString()}\0${b.commit}`).sort();
  assert.equal(want.length, 4); // a.js and b.js in c0 and c1, b.js isn't in c2 at all

  // A total cap far below the history's size: when blobs are kept, it cuts the read.
  const tiny = { ...HISTORY_LIMITS, totalBytes: 64 };
  assert.equal((await readHistory(await locateGitdir(root), { limits: tiny })).reason, "size_limit");

  const seen = [];
  const streamed = await readHistory(await locateGitdir(root), {
    limits: tiny,
    onBlob: async (b) => { seen.push(`${b.path}\0${b.text.toString()}\0${b.commit}`); },
  });
  assert.equal(streamed.status, "ok", JSON.stringify({ status: streamed.status, reason: streamed.reason }));
  assert.equal(streamed.reason, null);
  assert.deepEqual(streamed.blobs, []);
  assert.deepEqual(seen.sort(), want);
  assert.equal(streamed.blobCount, 4);
});

test("with onBlob, a cut still says why, and the blobs read before it were already handed over", async () => {
  const root = repo([{ "a.js": "const a = 0;\n" }, { "a.js": "const a = 1;\n" }, { "a.js": "const a = 2;\n" }]);
  const seen = [];
  const cut = await readHistory(await locateGitdir(root), {
    limits: { ...HISTORY_LIMITS, commits: 2 },
    onBlob: (b) => { seen.push(b.text.toString()); },
  });
  assert.equal(cut.status, "truncated");
  assert.equal(cut.reason, "item_limit");
  assert.deepEqual(seen, ["const a = 1;\n"]); // the HEAD commit's a.js is the working file; c1's is history
  assert.deepEqual(cut.blobs, []);
});

test("an onBlob that throws fails the read closed, never an ok history", async () => {
  const root = repo([{ "a.js": "const a = 0;\n" }, { "a.js": "const a = 1;\n" }]);
  const r = await readHistory(await locateGitdir(root), { onBlob: () => { throw new Error("scan broke"); } });
  assert.equal(r.status, "failed");
  assert.equal(r.reason, "unreadable");
});

test("the fact document finds a secret in each of 300 history versions, across scan batches", async () => {
  // One commit adds 300 files, the next deletes them all: 300 history blobs and nothing current.
  const files = {};
  for (let i = 0; i < 300; i++) files[`cfg/f${i}.js`] = `export const url = "${pgUrl(i)}";\n`;
  const gone = Object.fromEntries(Object.keys(files).map((p) => [p, null]));
  const root = repo([files, gone]);
  const configDir = temp("rs13-cfg-");
  const out = await buildFactDocuments([root], {
    configDir,
    ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const [d] = out.documents;
  assert.equal(d.problem, null, JSON.stringify(d.problem));
  const secrets = d.document.secrets;
  assert.equal(secrets.length, 300);
  assert.ok(secrets.every((s) => s.rule_id === "secrets.postgres-url-password" && s.in_history === "yes"));
  assert.equal(new Set(secrets.map((s) => s.path)).size, 300);
  assert.equal(d.document.collection.find((c) => c.collector === "secrets").status, "ok");
});
