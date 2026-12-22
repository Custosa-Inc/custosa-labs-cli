// T29 tracker NE4 (FP11, owner ruling T29-P1-C80): the history walk the secret scan makes also checks every file name
// in committed history against the data file name rules (rule_bundle.md section 8). A data file found there that the
// tree doesn't show as tracked is sent in files.data_files with tracked "history", and files.data_files_history says
// whether every name in history was checked (read), the walk stopped early (cut) or none ran (not_read). The blob is
// opened only for its size, never for its rows.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync, rmSync, renameSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildFactDocuments, dataFileKind, loadRuleset } from "../lib/inspector/factdoc.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { locateGitdir } from "../lib/inspector/gitread.mjs";
import { readHistory } from "../lib/inspector/githistory.mjs";

const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const put = (root, path, data) => { mkdirSync(join(root, path, ".."), { recursive: true }); writeFileSync(join(root, path), data); };
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const g = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: ENV, stdio: ["ignore", "pipe", "pipe"] }).toString();
const dataName = (p) => dataFileKind(p, null) !== null;

function repo(steps, root = temp("ne4-")) {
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

async function doc(root) {
  const out = await buildFactDocuments([root], {
    configDir: temp("ne4-cfg-"),
    ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const [d] = out.documents;
  assert.equal(d.problem, null, JSON.stringify(d.problem));
  return d.document;
}

const BIG_SQL = `${"insert into t values (1, 'x');\n".repeat(40_000)}`; // about 1.2 MB: a .sql this size is a dump

test("a clean history is read in full: no data file, data_files_history read", async () => {
  const root = repo([{ "src/a.js": "export const a = 1;\n" }, { "src/a.js": "export const a = 2;\n" }]);
  const h = await readHistory(await locateGitdir(root), { dataName });
  assert.equal(h.status, "ok");
  assert.equal(h.namesComplete, true);
  assert.equal(h.dataPaths.size, 0);
  const d = await doc(root);
  assert.deepEqual(d.files.data_files, []);
  assert.equal(d.files.data_files_history, "read");
});

test("a dump committed and later removed is sent with tracked history; its rows are never sent", async () => {
  const root = repo([
    { "src/a.js": "export const a = 1;\n", "backups/prod.dump": "PGDMP patient rows\n" },
    { "backups/prod.dump": null },
  ]);
  const d = await doc(root);
  assert.deepEqual(d.files.data_files, [{ path: "backups/prod.dump", kind: "sql_dump", bytes_bucket: "under_10kb", tracked: "history" }]);
  assert.equal(d.files.data_files_history, "read");
  assert.ok(!JSON.stringify(d).includes("patient rows"));
});

test("a .sql is a dump by its largest version in history, and a small one is not a data file", async () => {
  const root = repo([
    { "db/seed.sql": BIG_SQL, "db/schema.sql": "create table t (a int);\n" },
    { "db/seed.sql": "insert into t values (1);\n" },
  ]);
  const d = await doc(root);
  // seed.sql is small in the tree (no data file there), but a 1.2 MB version is in history
  assert.deepEqual(d.files.data_files, [{ path: "db/seed.sql", kind: "sql_dump", bytes_bucket: "1mb_to_100mb", tracked: "history" }]);
  // the large version was skipped by the secret scan (size_limit), but every name was checked first
  assert.equal(d.files.data_files_history, "read");
  assert.equal(d.collection.find((c) => c.collector === "secrets").reason, "size_limit");
});

test("a file still tracked keeps tracked yes, and a renamed export is found at its old name", async () => {
  const csv = "id,name\n1,a\n";
  const root = repo([
    { "data/now.csv": csv, "exports/old.csv": "id\n2\n" },
    { "exports/old.txt": "id\n2\n", "exports/old.csv": null },
  ]);
  const d = await doc(root);
  assert.deepEqual(d.files.data_files.map((f) => [f.path, f.kind, f.tracked]),
    [["data/now.csv", "csv", "yes"], ["exports/old.csv", "csv", "history"]]);
});

test("an untracked data file whose path was committed before reads history, the stronger fact", async () => {
  const root = repo([{ "exports/p.csv": "id\n1\n", ".gitignore": "" }, { "exports/p.csv": null, ".gitignore": "exports/\n" }]);
  put(root, "exports/p.csv", "id\n1\n2\n");
  const d = await doc(root);
  assert.deepEqual(d.files.data_files.map((f) => [f.path, f.tracked]), [["exports/p.csv", "history"]]);
});

test("a shallow clone's history is cut: what it found is sent, absence is not shown", async () => {
  const src = repo([{ "old.csv": "a\n" }, { "old.csv": null, "src/a.js": "1;\n" }, { "src/a.js": "2;\n" }]);
  const root = temp("ne4-shallow-");
  rmSync(root, { recursive: true });
  execFileSync("git", ["clone", "-q", "--depth", "1", `file://${src}`, root], { env: ENV, stdio: "ignore" });
  const h = await readHistory(await locateGitdir(root), { dataName });
  assert.equal(h.status, "truncated");
  assert.equal(h.namesComplete, false);
  const d = await doc(root);
  assert.equal(d.files.data_files_history, "cut");
  assert.deepEqual(d.files.data_files, []);
});

test("no git directory: history not read", async () => {
  const root = temp("ne4-nogit-");
  put(root, "src/a.js", "1;\n");
  const d = await doc(root);
  assert.equal(d.files.data_files_history, "not_read");
});

test("a moved git directory's history is read under the root's folder only (an enclosing repository)", async () => {
  const outer = repo([{ "app/x.csv": "a\n", "other/y.csv": "b\n" }, { "app/x.csv": null, "other/y.csv": null, "app/a.js": "1;\n" }]);
  const h = await readHistory(await locateGitdir(join(outer, "app")), { dataName });
  assert.deepEqual([...h.dataPaths.keys()], ["x.csv"]);
  assert.equal(h.namesComplete, true);
});

// keep renameSync used: a rename in the working tree only (not committed) changes nothing in history
test("an uncommitted rename leaves history as it was", async () => {
  const root = repo([{ "a.csv": "a\n" }]);
  renameSync(join(root, "a.csv"), join(root, "a.txt"));
  const d = await doc(root);
  assert.deepEqual(d.files.data_files.map((f) => [f.path, f.tracked]), [["a.csv", "history"]]);
});

// T29-P5-C333 low 1: a stash is never pushed, so a data file only in a stash is not in "every clone". The data-name
// walk leaves refs/stash out (packed or loose); the secret scan still reads it.
test("a data file only in a stash is not sent; one on a branch still is, and the secret scan still reads the stash", async () => {
  const root = repo([{ "src/a.js": "export const a = 1;\n" }]);
  g(root, "checkout", "-q", "-b", "side");
  put(root, "old/seed.dump", "PGDMP rows\n");
  g(root, "add", "-A");
  g(root, "commit", "-q", "-m", "side dump");
  g(root, "checkout", "-q", "main");
  put(root, "exports/patients.csv", "id,name\n1,x\n");        // untracked, then stashed with -u
  put(root, "src/a.js", "export const a = 2;\n");             // a tracked change, so the stash has an index commit
  put(root, "backups/stash.dump", "PGDMP stash rows\n");
  g(root, "stash", "push", "-q", "-u");
  const seen = [];
  const h = await readHistory(await locateGitdir(root), { dataName, onBlob: async (b) => { seen.push(b.path); } });
  assert.equal(h.namesComplete, true);
  assert.deepEqual([...h.dataPaths.keys()].sort(), ["old/seed.dump"]);
  assert.ok(seen.includes("exports/patients.csv") && seen.includes("backups/stash.dump"), seen.join(","));
  g(root, "pack-refs", "--all");                               // refs/stash packed: still left out
  const packed = await readHistory(await locateGitdir(root), { dataName });
  assert.deepEqual([...packed.dataPaths.keys()].sort(), ["old/seed.dump"]);
});
