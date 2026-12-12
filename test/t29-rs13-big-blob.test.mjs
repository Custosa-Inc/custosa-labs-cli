// T29 RS13 slice 2 (T29-P2-C1079, P3 agreed in C1140): one history blob over HISTORY_LIMITS.blobBytes (1 MB) ended the
// whole history read with size_limit, so every older version went unscanned: a secret committed before a large file
// was never found. The size check also ran before the binary check, so a large image or archive anywhere in history did
// the same, though a binary file is skipped either way. Now a large text blob is skipped and the read goes on, ending
// truncated size_limit (history still not read in full, so the scan never reads clean); a large binary blob is skipped
// as a small one is when it is a media file (an image, font, audio, video or PDF), and any other large binary blob
// (a database file, UTF-16 text, an archive) is skipped with the read ending size_limit, as a large text one is
// (T29-P3-C1150 low 1); a large binary blob named like a key file still holds the scan (binary_key_file).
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
const put = (root, path, data) => { mkdirSync(join(root, path, ".."), { recursive: true }); writeFileSync(join(root, path), data); };
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const g = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: ENV, stdio: ["ignore", "pipe", "pipe"] }).toString();
// Built at run time, so no literal credential sits in the repository.
const PG_URL = `postgresql://app:${["Zq7w", "Vm2K", "p9"].join("")}@db.example.org:5432/app`;
const BIG_TEXT = `${"// generated\n".repeat(90_000)}`; // about 1.2 MB of text
const bigBinary = () => { const b = Buffer.alloc(1_200_000, 7); b[10] = 0; return b; };

function repo(steps) {
  const root = temp("rs13b-");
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

// c0 commits a secret, c1 takes it out and adds a large file, c2 removes the large file. The walk meets c1's large
// file before c0's secret.
const withLarge = (large) => repo([
  { "config/db.js": `export const url = "${PG_URL}";\n` },
  { "config/db.js": "export const url = process.env.DB;\n", [large.path]: large.data },
  { [large.path]: null },
]);

test("a large text blob in history is skipped and the read goes on: older versions are still read, and the read says size_limit", async () => {
  const root = withLarge({ path: "data/dump.sql", data: BIG_TEXT });
  const h = await readHistory(await locateGitdir(root));
  assert.equal(h.status, "truncated");
  assert.equal(h.reason, "size_limit");
  assert.equal(h.commits, 3, "every commit is walked");
  assert.ok(h.blobs.some((b) => b.text.toString().includes("postgresql://app:")), "c0's version was read");
  assert.ok(!h.blobs.some((b) => b.path === "data/dump.sql"), "the large blob itself is not kept");
});

test("a large binary blob in history is skipped as a small one is, and the read is ok", async () => {
  const root = withLarge({ path: "public/hero.png", data: bigBinary() });
  const h = await readHistory(await locateGitdir(root));
  assert.equal(h.status, "ok", JSON.stringify({ status: h.status, reason: h.reason }));
  assert.equal(h.skippedBinary, 1);
  assert.ok(h.blobs.some((b) => b.text.toString().includes("postgresql://app:")));
});

test("a large binary blob named like a key file still holds the scan", async () => {
  const root = withLarge({ path: "certs/server.p12", data: bigBinary() });
  const h = await readHistory(await locateGitdir(root));
  assert.equal(h.status, "truncated");
  assert.equal(h.reason, "binary_key_file");
});

test("streamed, the skipped large text blob is not handed over either", async () => {
  const root = withLarge({ path: "data/dump.sql", data: BIG_TEXT });
  const seen = [];
  const h = await readHistory(await locateGitdir(root), { onBlob: (b) => { seen.push(b.path); } });
  assert.equal(h.reason, "size_limit");
  assert.ok(seen.includes("config/db.js") && !seen.includes("data/dump.sql"));
});

test("the fact document fails on the secret committed before the large file, and the scan reads truncated size_limit", async () => {
  const root = withLarge({ path: "data/dump.sql", data: BIG_TEXT });
  const out = await buildFactDocuments([root], {
    configDir: temp("rs13b-cfg-"),
    ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
  });
  const [d] = out.documents;
  assert.equal(d.problem, null, JSON.stringify(d.problem));
  assert.deepEqual(d.document.secrets.map((s) => [s.rule_id, s.path, s.in_history]),
    [["secrets.postgres-url-password", "config/db.js", "yes"]]);
  const col = d.document.collection.find((c) => c.collector === "secrets");
  assert.equal(col.status, "truncated");
  assert.equal(col.reason, "size_limit");
});

test("the per-blob limit is the one that applies: under a higher limit the same blob is read", async () => {
  const root = withLarge({ path: "data/dump.sql", data: BIG_TEXT });
  const h = await readHistory(await locateGitdir(root), { limits: { ...HISTORY_LIMITS, blobBytes: 4 * 1024 * 1024 } });
  assert.equal(h.status, "ok");
  assert.ok(h.blobs.some((b) => b.path === "data/dump.sql"));
});

test("a large binary that isn't a media file (a database file, UTF-16 text) still ends the read size_limit, as before, but the walk goes on (T29-P3-C1150 low 1)", async () => {
  for (const path of ["data/app.sqlite", "notes/keys.txt"]) {
    const data = path.endsWith(".txt")
      ? Buffer.from(`\ufeff${"export const KEY = 'x';\n".repeat(30_000)}`, "utf16le") // UTF-16: a zero in every other byte
      : bigBinary();
    const root = withLarge({ path, data });
    const h = await readHistory(await locateGitdir(root));
    assert.equal(h.status, "truncated", path);
    assert.equal(h.reason, "size_limit", path);
    assert.equal(h.commits, 3, `${path}: every commit is walked`);
    assert.ok(h.blobs.some((b) => b.text.toString().includes("postgresql://app:")), `${path}: c0's version was read`);
  }
});

test("large media files are skipped clean: images, fonts, audio, video and PDF", async () => {
  for (const path of ["public/a.jpg", "fonts/b.woff2", "media/c.mp4", "docs/d.pdf"]) {
    const h = await readHistory(await locateGitdir(withLarge({ path, data: bigBinary() })));
    assert.equal(h.status, "ok", `${path}: ${h.reason}`);
  }
});
