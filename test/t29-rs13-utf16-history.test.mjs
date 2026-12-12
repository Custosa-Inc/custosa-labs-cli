// T29 RS13 slice 3 (from T29-P3-C1150 low 1): UTF-16 text in git history reached the secret scan as binary. The
// history read skipped any blob with a zero byte in its first 8,000 bytes, and UTF-16 text has one in every other
// byte, so a .env written as UTF-16 (PowerShell 5's `>` does that) and later removed was skipped clean, and a secret
// in it was never seen. The scan itself reads UTF-16 (a byte-order mark, or NUL-interleaved ASCII), as it does for
// the working tree's files, so the history read now hands such a blob over as text.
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
import { readHistory } from "../lib/inspector/githistory.mjs";

const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const RULESET_ID = "2026-10-20.0123abcd";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const put = (root, path, data) => { mkdirSync(join(root, path, ".."), { recursive: true }); writeFileSync(join(root, path), data); };
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const g = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: ENV, stdio: ["ignore", "pipe", "pipe"] }).toString();
// Built at run time, so no literal credential sits in the repository.
const PG_URL = `postgresql://app:${["Zq7w", "Vm2K", "p9"].join("")}@db.example.org:5432/app`;
const TEXT = `DATABASE_URL=${PG_URL}\nLOG_LEVEL=info\n`;
const swap = (buf) => { const out = Buffer.from(buf); out.swap16(); return out; };
const FORMS = {
  "UTF-16 LE with a byte-order mark": Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(TEXT, "utf16le")]),
  "UTF-16 BE with a byte-order mark": Buffer.concat([Buffer.from([0xfe, 0xff]), swap(Buffer.from(TEXT, "utf16le"))]),
  "UTF-16 LE without a byte-order mark": Buffer.from(TEXT, "utf16le"),
};

// c0 commits the file in config/app.js (a code path the walk scans, not an env file name), c1 removes it.
function repo(data) {
  const root = temp("rs13c-");
  g(root, "init", "-q", "-b", "main");
  put(root, "config/app.js", data);
  put(root, "README.md", "x\n");
  g(root, "add", "-A"); g(root, "commit", "-q", "-m", "c0");
  rmSync(join(root, "config/app.js"));
  g(root, "add", "-A"); g(root, "commit", "-q", "-m", "c1");
  return root;
}

for (const [name, data] of Object.entries(FORMS)) {
  test(`history hands a ${name} file to the scan as text, not as a skipped binary`, async () => {
    const h = await readHistory(await locateGitdir(repo(data)));
    assert.equal(h.status, "ok");
    assert.equal(h.skippedBinary, 0);
    assert.deepEqual(h.blobs.map((b) => b.path), ["config/app.js"]);
  });

  test(`the fact document finds the secret in a removed ${name} file`, async () => {
    const out = await buildFactDocuments([repo(data)], {
      configDir: temp("rs13c-cfg-"),
      ruleset: { id: RULESET_ID, rules: RULES, queries: loadRuleset({ bundleDir: "/nonexistent", rulesetId: RULESET_ID }).queries },
      collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
    });
    const [d] = out.documents;
    assert.equal(d.problem, null, JSON.stringify(d.problem));
    assert.deepEqual(d.document.secrets.map((s) => [s.rule_id, s.path, s.in_history]),
      [["secrets.postgres-url-password", "config/app.js", "yes"]]);
  });
}

test("a real binary file in history is still skipped, not handed over", async () => {
  const png = Buffer.alloc(4000);
  for (let i = 0; i < png.length; i++) png[i] = (i * 37 + 11) % 256; // zeros at no fixed parity
  png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const h = await readHistory(await locateGitdir(repo(png)));
  assert.equal(h.status, "ok");
  assert.equal(h.skippedBinary, 1);
  assert.deepEqual(h.blobs, []);
});

// T29-P3-C1159 low 1: zeros on one parity alone don't make UTF-16 text. A binary blob whose other bytes are not ASCII
// (all 0x80 and up here) passed that test, and the scan then read it truncated unreadable, so no-committed-secrets
// held. Without a byte-order mark, the non-zero bytes must also be mostly printable ASCII, as the scan's own
// NUL-interleaved reading needs; such a blob is skipped as binary again.
for (const [name, zeroAt] of [["odd", 1], ["even", 0]]) {
  test(`a binary blob with zeros on the ${name} bytes and non-ASCII bytes between is still skipped as binary`, async () => {
    const blob = Buffer.alloc(4000);
    for (let i = 0; i < blob.length; i++) blob[i] = i % 2 === zeroAt ? 0 : 0x80 + ((i * 29) % 128);
    const h = await readHistory(await locateGitdir(repo(blob)));
    assert.equal(h.status, "ok");
    assert.equal(h.skippedBinary, 1);
    assert.deepEqual(h.blobs, []);
  });
}

test("UTF-16 text without a byte-order mark that holds a few non-ASCII characters is still read as text", async () => {
  const text = `# Paramètres de l'app (café, über)\n${TEXT}`;
  const h = await readHistory(await locateGitdir(repo(Buffer.from(text, "utf16le"))));
  assert.equal(h.status, "ok");
  assert.equal(h.skippedBinary, 0);
  assert.deepEqual(h.blobs.map((b) => b.path), ["config/app.js"]);
});
