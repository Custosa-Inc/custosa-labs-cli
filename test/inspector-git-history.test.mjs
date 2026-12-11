// Git history in the secret scan (T29-P1-C641, redesign phase 3): a secret committed and later removed is found;
// history that can't be read in full never lets the scan read as clean. Repositories are built with the real git
// binary here; the inspector itself reads them in plain JS (githistory.mjs) and runs nothing.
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
import { readHistory, applyDelta, HISTORY_LIMITS } from "../lib/inspector/githistory.mjs";

const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const put = (root, path, text) => { mkdirSync(join(root, path, ".."), { recursive: true }); writeFileSync(join(root, path), text); };
const quietCatalog = async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] });
const quietPlatform = async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} });
const URL_PW = "postgresql://app:Zq7wVm2Kp9@db.example.org:5432/app\n";
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const g = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: ENV, stdio: ["ignore", "pipe", "pipe"] }).toString();

/* A repository whose commits are `steps`: each a map of path -> text (null deletes the path). */
function repo(steps, { format = null } = {}) {
  const root = temp("hist-");
  g(root, "init", "-q", "-b", "main", ...(format ? [`--object-format=${format}`] : []));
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

async function build(root) {
  const configDir = temp("hist-cfg-");
  const out = await buildFactDocuments([root], {
    configDir, ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: quietCatalog, collectPlatform: quietPlatform,
  });
  const [d] = out.documents;
  assert.equal(d.problem, null, JSON.stringify(d.problem));
  return d.document;
}
const col = (doc) => doc.collection.find((c) => c.collector === "secrets");
const history = async (root) => readHistory(await locateGitdir(root));

test("a secret committed and removed later is found in history, in_history yes, at its old path", async () => {
  const root = repo([{ "config/db.js": `export const url = "${URL_PW.trim()}";\n` }, { "config/db.js": "export const url = process.env.DB;\n" }]);
  const doc = await build(root);
  assert.deepEqual(doc.secrets.map((s) => [s.rule_id, s.path, s.in_history]), [["secrets.postgres-url-password", "config/db.js", "yes"]]);
  assert.equal(col(doc).status, "ok");
});

test("the same history read from packs with deltas (git gc) as from loose objects", async () => {
  const lines = Array.from({ length: 200 }, (_, i) => `export const v${i} = ${i};`).join("\n");
  const root = repo([
    { "app.js": `${lines}\nconst url = "${URL_PW.trim()}";\n` },
    { "app.js": `${lines}\nconst url = process.env.DB;\n` },
    { "app.js": `${lines}\nconst url = process.env.DB_URL;\n` },
  ]);
  const loose = await history(root);
  g(root, "gc", "-q", "--aggressive");
  const packed = await history(root);
  assert.equal(packed.status, "ok");
  assert.deepEqual(packed.blobs.map((b) => b.text.toString()).sort(), loose.blobs.map((b) => b.text.toString()).sort());
  assert.equal(packed.blobs.length, 2); // the two older versions; the current one is the working file's
  const doc = await build(root);
  assert.equal(doc.secrets.length, 1);
  assert.equal(doc.secrets[0].in_history, "yes");
});

test("a secret only in another branch's history is found (every ref is read, not only HEAD)", async () => {
  const root = repo([{ "a.js": "1\n" }]);
  g(root, "checkout", "-q", "-b", "side");
  put(root, "side.js", `const url = "${URL_PW.trim()}";\n`);
  g(root, "add", "-A"); g(root, "commit", "-q", "-m", "side");
  g(root, "checkout", "-q", "main");
  const doc = await build(root);
  assert.deepEqual(doc.secrets.map((s) => [s.path, s.in_history]), [["side.js", "yes"]]);
});

test("a secret in the current files is sent once, not again as history", async () => {
  const root = repo([{ "db.js": `const url = "${URL_PW.trim()}";\n` }]);
  const doc = await build(root);
  assert.deepEqual(doc.secrets.map((s) => [s.path, s.in_history]), [["db.js", "not_checked"]]);
});

test("a shallow clone's history isn't all here: the scan is truncated, never clean", async () => {
  const src = repo([{ "a.js": "1\n" }, { "a.js": "2\n" }, { "a.js": "3\n" }]);
  const root = temp("hist-shallow-");
  execFileSync("git", ["clone", "-q", "--depth", "1", `file://${src}`, root], { env: ENV });
  const h = await history(root);
  assert.equal(h.status, "truncated");
  assert.equal(h.reason, "shallow");
  const doc = await build(root);
  assert.deepEqual(col(doc), { collector: "secrets", status: "truncated", count: 0, reason: "unreadable" });
});

test("objects kept in another repository (alternates) aren't followed: truncated", async () => {
  const src = repo([{ "a.js": "1\n" }, { "a.js": "2\n" }]);
  const root = temp("hist-alt-");
  execFileSync("git", ["clone", "-q", "--shared", src, root], { env: ENV });
  const h = await history(root);
  assert.equal(h.status, "truncated");
  assert.equal(col(await build(root)).status, "truncated");
});

test("a binary key file in history holds the scan; other binary files are skipped", async () => {
  const bin = Buffer.from([0x30, 0x82, 0x00, 0x01, 0x00, 0x00, 0x02]);
  const img = repo([{ "logo.png": bin }, { "logo.png": null, "a.js": "1\n" }]);
  const hi = await history(img);
  assert.equal(hi.status, "ok");
  assert.equal(hi.skippedBinary, 1);
  const key = repo([{ "certs/server.p12": bin }, { "certs/server.p12": null, "a.js": "1\n" }]);
  const hk = await history(key);
  assert.equal(hk.status, "truncated");
  assert.equal(hk.reason, "binary_key_file");
  assert.equal(col(await build(key)).status, "truncated");
});

test("history over the commit limit, or past the time budget, is truncated with the reason", async () => {
  const root = repo([{ "a.js": "1\n" }, { "a.js": "2\n" }, { "a.js": "3\n" }]);
  const cut = await readHistory(await locateGitdir(root), { limits: { ...HISTORY_LIMITS, commits: 2 } });
  assert.deepEqual([cut.status, cut.reason], ["truncated", "item_limit"]);
  const late = await readHistory(await locateGitdir(root), { deadline: Date.now() - 1 });
  assert.deepEqual([late.status, late.reason], ["truncated", "time_limit"]);
});

test("a corrupt loose object fails the read, never an empty history", async () => {
  const root = repo([{ "a.js": "1\n" }, { "a.js": "2\n" }]);
  const oid = g(root, "rev-parse", "HEAD~1:a.js").trim();
  const path = join(root, ".git", "objects", oid.slice(0, 2), oid.slice(2));
  rmSync(path, { force: true });
  writeFileSync(path, "not zlib");
  const h = await history(root);
  assert.equal(h.status, "truncated");
  assert.equal(h.reason, "unreadable");
});

test("a repository with no commits is empty; a folder with no git directory is not_run", async () => {
  const empty = temp("hist-empty-");
  g(empty, "init", "-q");
  assert.equal((await history(empty)).status, "empty");
  assert.equal((await history(temp("hist-none-"))).status, "not_run");
});

test("SHA-256 repositories are read too", async (t) => {
  let root;
  try { root = repo([{ "db.js": `const url = "${URL_PW.trim()}";\n` }, { "db.js": "x\n" }], { format: "sha256" }); } catch {
    t.skip("this git can't make SHA-256 repositories"); return;
  }
  g(root, "gc", "-q");
  const h = await history(root);
  assert.equal(h.status, "ok");
  assert.equal(h.blobs.length, 1);
});

test("applyDelta refuses a delta that reads past its base", () => {
  const base = Buffer.from("hello");
  assert.throws(() => applyDelta(base, Buffer.from([5, 3, 0x90, 9])));
  assert.equal(applyDelta(base, Buffer.from([5, 3, 0x91, 1, 3])).toString(), "ell");
});

test("a HEAD version the working copy changed is history: an uncommitted edit that took a secret out still fails", async () => {
  const root = repo([{ "db.js": `const url = "${URL_PW.trim()}";\n` }]);
  writeFileSync(join(root, "db.js"), "const url = process.env.DB;\n"); // not committed
  const doc = await build(root);
  assert.deepEqual(doc.secrets.map((s) => [s.path, s.in_history]), [["db.js", "yes"]]);
});

test("an enclosing repository: history under the root's folder is read even when the same file was first met outside it", async () => {
  const outer = repo([
    { "aaa/db.js": `const url = "${URL_PW.trim()}";\n`, "app/a.js": "1\n" }, // "aaa" is walked before "app"
    { "app/db.js": `const url = "${URL_PW.trim()}";\n` }, // the same blob, now inside the folder
    { "app/db.js": null, "aaa/db.js": null },
  ]);
  const h = await readHistory(await locateGitdir(join(outer, "app")));
  assert.equal(h.status, "ok");
  assert.deepEqual(h.blobs.map((b) => b.path), ["db.js"]);
  const only = repo([{ "other/db.js": `const url = "${URL_PW.trim()}";\n`, "app/a.js": "1\n" }, { "other/db.js": null }]);
  assert.deepEqual((await readHistory(await locateGitdir(join(only, "app")))).blobs, []); // outside the folder: not ours
});

test("an object bigger than the inflate limit is a size_limit, read neither in full nor as empty", async () => {
  const root = repo([{ "big.txt": "a".repeat(200_000) }, { "big.txt": "b\n" }]);
  const loose = await readHistory(await locateGitdir(root), { limits: { ...HISTORY_LIMITS, objectBytes: 50_000 } });
  assert.deepEqual([loose.status, loose.reason], ["truncated", "size_limit"]);
  g(root, "gc", "-q");
  const packed = await readHistory(await locateGitdir(root), { limits: { ...HISTORY_LIMITS, objectBytes: 50_000 } });
  assert.deepEqual([packed.status, packed.reason], ["truncated", "size_limit"]);
  assert.throws(() => applyDelta(Buffer.from("hello"), Buffer.from([5, 200, 1, 0x91, 1, 3]), 100));
});
