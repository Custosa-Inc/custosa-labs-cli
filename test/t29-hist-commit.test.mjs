/* T29-P1-C702 item 1 (a), from T29-P3-C1152: a secret found only in git history keeps the commit of the blob it was
 * read from, so the fact document can name where it is. Before, secrets.mjs dropped the commit githistory.mjs gives
 * each blob, and the only place sent was path:line, which may not exist in the working tree. A working-tree finding
 * has no commit. Fake secrets are made at run time. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const rand = (n) => Array.from({ length: n }, () => ALNUM[randomInt(ALNUM.length)]).join("");
const stripe = () => ["sk", "live", rand(32)].join("_");
const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-hist-commit-")));
const C1 = "a1".repeat(20), C2 = "b2".repeat(32);

test("a history finding carries the commit of the blob it came from", () => {
  const { secrets } = scanSecrets([], { configDir, historyBlobs: [
    { path: ".env", text: `STRIPE_SECRET_KEY=${stripe()}\n`, commit: C1 },
    { path: "old/config.js", text: `const k = "${stripe()}";\n`, commit: C2 }] });
  assert.deepEqual(secrets.map((s) => [s.path, s.in_history, s.commit]), [[".env", true, C1], ["old/config.js", true, C2]]);
});

test("a working-tree finding has no commit", () => {
  const { secrets } = scanSecrets([{ path: "src/pay.js", text: `const k = "${stripe()}";\n` }], { configDir });
  assert.equal(secrets.length, 1);
  assert.equal(Object.hasOwn(secrets[0], "commit"), false);
});

test("the same secret at the same place in two commits is one finding, with one of its commits", () => {
  const text = `STRIPE_SECRET_KEY=${stripe()}\n`;
  const { secrets } = scanSecrets([], { configDir, historyBlobs: [
    { path: ".env", text, commit: C2 }, { path: ".env", text, commit: C1 }] });
  assert.equal(secrets.length, 1);
  assert.ok([C1, C2].includes(secrets[0].commit), String(secrets[0].commit));
});

test("a history blob with no usable commit gives a finding with no commit", () => {
  for (const commit of [undefined, "", "main", "A1".repeat(20)]) {
    const { secrets } = scanSecrets([], { configDir, historyBlobs: [{ path: ".env", text: `K=${stripe()}\n`, commit }] });
    assert.equal(secrets.length, 1, String(commit));
    assert.equal(Object.hasOwn(secrets[0], "commit"), false, String(commit));
  }
});

/* The whole document: a secret committed and then removed names the commit that added it, in SHA-1 and SHA-256
 * repositories, and the document still meets the contract (build checks it: problem null). */
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
const { buildFactDocuments, loadRuleset } = await import("../lib/inspector/factdoc.mjs");
const { loadRules } = await import("../lib/inspector/rules.mjs");
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const GIT_ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const git = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: GIT_ENV, stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
const URL_PW = ["postgresql://app:", "Zq7wVm2Kp9", "@db.example.org:5432/app"].join("");

async function documentOf(steps, format) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "hist-commit-")));
  git(root, "init", "-q", "-b", "main", `--object-format=${format}`);
  const commits = [];
  for (const [i, files] of steps.entries()) {
    for (const [p, t] of Object.entries(files)) { mkdirSync(join(root, p, ".."), { recursive: true }); writeFileSync(join(root, p), t); }
    git(root, "add", "-A"); git(root, "commit", "-q", "-m", `c${i}`);
    commits.push(git(root, "rev-parse", "HEAD"));
  }
  const out = await buildFactDocuments([root], {
    configDir: realpathSync(mkdtempSync(join(tmpdir(), "hist-commit-cfg-"))),
    ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const [d] = out.documents;
  assert.equal(d.problem, null, JSON.stringify(d.problem));
  return { doc: d.document, commits };
}

for (const format of ["sha1", "sha256"]) {
  test(`the document names the commit of a secret found only in history (${format})`, async () => {
    const { doc, commits } = await documentOf([{ "config/db.js": `export const url = "${URL_PW}";\n` },
      { "config/db.js": "export const url = process.env.DB;\n" }], format);
    assert.deepEqual(doc.secrets.map((s) => [s.path, s.in_history, s.commit]), [["config/db.js", "yes", commits[0]]]);
  });
}

test("the document sends no commit for a secret in the current files", async () => {
  const { doc } = await documentOf([{ "db.js": `const url = "${URL_PW}";\n` }], "sha1");
  assert.deepEqual(doc.secrets.map((s) => [s.path, s.in_history, Object.hasOwn(s, "commit")]), [["db.js", "not_checked", false]]);
});
