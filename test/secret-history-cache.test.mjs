/* What the secret scan of git history keeps between a server's checks (secrets.mjs scanSecrets kept, the WarmPool's
 * secrets). A second check in the same process scans only file versions it has no complete result for; the document
 * is the same, byte for byte, as one built with nothing kept. Work is counted by the texts a pattern is run on,
 * never by time. Secrets are made up at run time. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomInt } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildFactDocuments } from "../lib/inspector/factdoc.mjs";
import { HISTORY_LIMITS } from "../lib/inspector/githistory.mjs";
import { WarmPool } from "../lib/inspector/rules.mjs";
import { DEFAULT_SECRET_PATTERNS, scanSecrets } from "../lib/inspector/secrets.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const put = (root, path, text) => { mkdirSync(join(root, path, ".."), { recursive: true }); writeFileSync(join(root, path), text); };
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_SYSTEM: "/dev/null", GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
const g = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { env: ENV, stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const rand = (n) => Array.from({ length: n }, () => ALNUM[randomInt(ALNUM.length)]).join("");
const stripe = () => ["sk", "live", rand(32)].join("_");
const pgUrl = (n) => `postgresql://app:${["Zq7w", "Vm2K", String(n).padStart(4, "0")].join("")}@db.example.org:5432/app`;

function repo(steps) {
  const root = temp("history-cache-");
  g(root, "init", "-q", "-b", "main");
  steps.forEach((files) => commit(root, files));
  return root;
}
function commit(root, files) {
  for (const [p, t] of Object.entries(files)) if (t === null) rmSync(join(root, p)); else put(root, p, t);
  g(root, "add", "-A");
  g(root, "commit", "-q", "--allow-empty", "-m", "c");
}

/* The default patterns and one more that finds nothing and notes each text it is run on. */
let seen = [];
const probe = () => Object.freeze({ rule_id: "probe", regex: /^[\s\S]/, validate: (_, ctx) => { if (!ctx.text.includes("\0")) seen.push(ctx.path); return false; } });
const COUNTED = Object.freeze([...DEFAULT_SECRET_PATTERNS, probe()]);

const CONFIG = temp("history-cache-cfg-");
const NO_RULES = async () => ({ matches: [], links: [], notAnalyzed: [], analyzed: 0, languages: [], status: "empty", reason: null, count: 0 });
async function build(root, { warm = null, configDir = CONFIG, onScan = null, ...rest } = {}) {
  const scanned = [], options = [];
  const out = await buildFactDocuments([root], { configDir, ruleset: { id: "2026-10-20.0123abcd", rules: [], queries: [] },
    timeBudgetMs: 300_000, runRules: NO_RULES, ...(warm ? { warm } : {}),
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
    scanSecrets: (files, opts) => {
      seen = [];
      const res = scanSecrets(files, { ...opts, patterns: COUNTED });
      if (opts.historyBlobs) { scanned.push(...seen); options.push(opts); onScan?.(); }
      return res;
    }, ...rest });
  assert.equal(out.documents[0].problem, null, JSON.stringify(out.documents[0].problem));
  const doc = out.documents[0].document;
  return { doc, json: JSON.stringify(doc), scanned: scanned.sort(), options, secrets: doc.collection.find((c) => c.collector === "secrets") };
}
/* A build with the pool, compared with one that has none. */
async function check(root, warm, opts = {}) {
  const got = await build(root, { warm, ...opts });
  assert.equal(got.json, (await build(root, opts)).json, "the same as a check with nothing kept");
  return got;
}

test("a second check scans no history version again and gives the same document", async () => {
  const warm = new WarmPool();
  const key = stripe();
  // over one scan batch, clean versions and ones with a secret; one secret stays on its line through three versions
  const many = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`cfg/f${i}.js`, i % 3 ? `export const n = ${i};\n` : `export const url = "${pgUrl(i)}";\n`]));
  const root = repo([{ ...many, "pay.js": `const k = "${key}";\n// 1\n` }, { "pay.js": `const k = "${key}";\n// 2\n` },
    { "pay.js": `const k = "${key}";\n// 3\n` }, { ...Object.fromEntries(Object.keys(many).map((p) => [p, null])), "pay.js": "const k = 1;\n" }]);
  const first = await check(root, warm);
  assert.equal(first.scanned.length, 303);
  assert.equal(first.doc.secrets.length, 101);
  assert.equal(first.secrets.status, "ok");
  const second = await check(root, warm);
  assert.deepEqual(second.scanned, []);
  assert.equal(second.json, first.json);
});

test("what git holds is read anew: a new version, a deleted branch and a rewritten history are all seen", async () => {
  const warm = new WarmPool();
  const root = repo([{ "a.js": `const k = "${stripe()}";\n`, "b.js": "const b = 1;\n" }, { "a.js": "const a = 2;\n", "b.js": "const b = 2;\n" }]);
  const first = await check(root, warm);
  assert.deepEqual(first.doc.secrets.map((s) => s.path), ["a.js"]);

  g(root, "checkout", "-q", "-b", "side");
  commit(root, { "c.js": `const k = "${stripe()}";\n` });
  g(root, "checkout", "-q", "main");
  const added = await check(root, warm);
  assert.deepEqual(added.scanned, ["c.js"]);
  assert.deepEqual(added.doc.secrets.map((s) => s.path), ["a.js", "c.js"]);

  g(root, "branch", "-q", "-D", "side");
  const deleted = await check(root, warm);
  assert.deepEqual(deleted.scanned, []);
  assert.equal(deleted.json, first.json, "a kept finding of a version no ref reaches is never reported");

  // the same file versions under new commit ids: the finding names a commit of this history
  const tree = g(root, "rev-parse", "main~1^{tree}"), top = g(root, "rev-parse", "main^{tree}");
  const c1 = g(root, "commit-tree", tree, "-m", "rewritten"), c2 = g(root, "commit-tree", top, "-p", c1, "-m", "rewritten");
  g(root, "update-ref", "refs/heads/main", c2);
  const rewritten = await check(root, warm);
  assert.deepEqual(rewritten.scanned, []);
  assert.equal(rewritten.doc.secrets[0].commit, c1);
  assert.notEqual(first.doc.secrets[0].commit, c1);
});

test("a check cut by time keeps what it scanned, and the next check goes on from there", async () => {
  const warm = new WarmPool();
  const files = Object.fromEntries(Array.from({ length: 700 }, (_, i) => [`f${i}.js`, i === 5 ? `const u = "${pgUrl(i)}";\n` : `const n = ${i};\n`]));
  const root = repo([files, Object.fromEntries(Object.keys(files).map((p) => [p, null]))]);
  const now = Date.now;
  let cut;
  try {
    cut = await build(root, { warm, onScan: () => { const late = now() + 3_600_000; Date.now = () => late; } });
  } finally { Date.now = now; }
  assert.deepEqual([cut.secrets.status, cut.secrets.reason], ["truncated", "timeout"]);
  assert.equal(cut.scanned.length, 256);
  const next = await check(root, warm);
  assert.equal(next.scanned.length, 700 - 256);
  assert.ok(!next.scanned.some((p) => cut.scanned.includes(p)));
  assert.equal(next.secrets.status, "ok");
  assert.equal(next.doc.secrets.length, 1);
});

test("a history that is not whole still reads truncated when every version it has is kept", async () => {
  const warm = new WarmPool();
  const root = repo([{ "a.js": "const a = 1;\n" }, { "a.js": "const a = 2;\n" }]);
  assert.equal((await check(root, warm)).secrets.status, "empty");
  writeFileSync(join(root, ".git", "shallow"), `${g(root, "rev-parse", "main~1")}\n`);
  const shallow = await check(root, warm);
  assert.deepEqual(shallow.scanned, []);
  assert.equal(shallow.secrets.status, "truncated");
});

/* scanSecrets on one history blob with the pool's kept results: how many texts it scanned, and the result, compared
 * with a scan that has nothing kept. */
const COMMIT = "a1".repeat(20);
function one(kept, blob, opts = {}) {
  const o = { patterns: COUNTED, configDir: CONFIG, ...opts, historyBlobs: [{ commit: COMMIT, ...blob }] };
  const plain = scanSecrets([], o);
  seen = [];
  const res = scanSecrets([], { ...o, kept });
  assert.deepEqual(res, plain);
  return { ran: seen.length, res };
}

test("another text, path, install key or pattern list is scanned again", () => {
  const { secrets: kept } = new WarmPool();
  const text = Buffer.from("database:\n  password: Vm2KZq7wTr9\n");
  const blob = { path: "deploy/app.yml", text };
  const first = one(kept, blob);
  assert.equal(first.ran, 1);
  assert.equal(first.res.secrets.length, 1);
  assert.equal(one(kept, blob).ran, 0);
  assert.equal(one(kept, { ...blob, text: Buffer.from("database:\n  password: Vm2KZq7wTr8\n") }).ran, 1, "another text of the same length");
  // a path the rule does not read, and another it does: its fingerprint is of the path and line
  const notes = one(kept, { ...blob, path: "deploy/notes.txt" });
  assert.deepEqual([notes.ran, notes.res.secrets.length], [1, 0]);
  const moved = one(kept, { ...blob, path: "other/app.yml" });
  assert.equal(moved.ran, 1);
  assert.notEqual(moved.res.secrets[0].fingerprint, first.res.secrets[0].fingerprint);
  assert.equal(one(kept, blob, { configDir: temp("history-cache-other-") }).ran, 1, "another install key");
  const fewer = Object.freeze([probe()]);
  assert.deepEqual([one(kept, blob, { patterns: fewer }).ran, one(kept, blob, { patterns: fewer }).res.secrets.length], [1, 0], "another pattern list");
  assert.equal(one(kept, blob).ran, 0);
  // the commit is this scan's
  const later = one(kept, { ...blob, commit: "b2".repeat(20) });
  assert.deepEqual([later.ran, later.res.secrets[0].commit], [0, "b2".repeat(20)]);
});

test("a pattern list that can still change keeps nothing", () => {
  const { secrets: kept } = new WarmPool();
  const word = rand(24), blob = { path: "a.txt", text: Buffer.from(`${word}\n`) };
  const found = (patterns) => one(kept, blob, { patterns }).res.secrets.length;
  const added = () => ({ rule_id: "added", regex: new RegExp(word, "g") });
  const open = [probe()];
  assert.equal(found(open), 0);
  open.push(added());
  assert.equal(found(open), 1, "a rule added in place is run");
  const entry = { ...added(), regex: /zzzz/g }, list = Object.freeze([entry]);
  assert.equal(found(list), 0);
  entry.regex = added().regex;
  assert.equal(found(list), 1, "a rule changed in place is run");
});

test("a text that was not scanned in full is scanned again every time", () => {
  const { secrets: kept } = new WarmPool();
  const pem = `-----BEGIN ${"PRIVATE"} KEY-----\n${`${rand(64)}\n`.repeat(4)}`; // no END line
  const strings = `x = [${'"a",'.repeat(200_001)}]\n`;
  for (const [reason, text] of [["match_cut_at_window", pem], ["joined_view_budget", strings]]) {
    const blob = { path: "old/file.txt", text: Buffer.from(text) };
    for (const time of ["first", "second"]) {
      const { ran, res } = one(kept, blob);
      assert.deepEqual([ran, res.truncated.map((t) => t.reason)], [1, [reason]], `${reason}, ${time} time`);
    }
  }
  const binary = { path: "old/file.bin", text: Buffer.concat([Buffer.alloc(60), Buffer.from("abc")]) };
  for (let i = 0; i < 2; i++) assert.deepEqual(one(kept, binary).res.truncated.map((t) => t.reason), ["unreadable"]);
  assert.equal(kept.kept.size, 0);
  // a scan that failed once, on bytes that scan well the next time
  const text = Buffer.from(`K=${stripe()}\n`), bad = Buffer.from(text);
  Object.defineProperty(bad, "byteOffset", { get() { throw new Error("no"); } });
  assert.deepEqual(one(kept, { path: "a.sh", text: bad }).res.truncated.map((t) => t.reason), ["scan_error"]);
  const good = one(kept, { path: "a.sh", text });
  assert.deepEqual([good.ran, good.res.secrets.length], [1, 1]);
});

test("nothing kept holds a secret, a text or a path, and a returned finding can be changed safely", () => {
  const { secrets: kept } = new WarmPool();
  const key = stripe();
  const blob = { path: "src/named/pay.js", text: Buffer.from(`const wording = "${key}";\n`) };
  const { res } = one(kept, blob);
  const [[id, value]] = [...kept.kept];
  assert.deepEqual(JSON.parse(value), [{ rule_id: res.secrets[0].rule_id, line: 1, fingerprint: res.secrets[0].fingerprint }]);
  for (const part of [key, key.slice(8, 20), "wording", "named", createHash("sha256").update(blob.text).digest("hex")]) {
    assert.ok(!id.includes(part) && !value.includes(part));
  }
  res.secrets[0].rule_id = "spoiled"; res.secrets[0].line = 9;
  assert.equal(one(kept, blob).ran, 0); // compared with a fresh scan
});

test("only history is kept: the working tree's files are scanned on every check", () => {
  const { secrets: kept } = new WarmPool();
  const file = { path: "a.js", text: Buffer.from(`const k = "${stripe()}";\n`) };
  for (let i = 0; i < 2; i++) {
    seen = [];
    assert.equal(scanSecrets([file], { patterns: COUNTED, configDir: CONFIG, kept }).secrets.length, 1);
    assert.equal(seen.length, 1);
  }
  assert.equal(kept.kept.size, 0);
});

test("the kept results are bounded, with room for the longest history a check reads", () => {
  const { secrets: full } = new WarmPool();
  for (let i = 0; i < HISTORY_LIMITS.blobs; i++) full.put(createHash("sha256").update(String(i)).digest("hex"), []);
  assert.equal(full.kept.size, HISTORY_LIMITS.blobs, "one whole history fits, so a repeat check never evicts what it is about to read");
  assert.ok(full.bytes <= full.maxBytes);
  for (let i = 0; full.kept.size === HISTORY_LIMITS.blobs + i; i++) full.put(createHash("sha256").update(`more${i}`).digest("hex"), []);
  assert.ok(full.bytes <= full.maxBytes);
  // an evicted version is scanned again, with the same result
  const { secrets: small } = new WarmPool();
  const blobs = ["a", "b"].map((n) => ({ path: `${n}.js`, text: Buffer.from(`const k = "${stripe()}";\n`) }));
  one(small, blobs[0]);
  small.maxBytes = small.bytes;
  assert.deepEqual([one(small, blobs[0]).ran, one(small, blobs[1]).ran, one(small, blobs[0]).ran], [0, 1, 1]);
});

test("a check with no server pool is given nothing to keep in", async () => {
  const root = repo([{ "a.js": "const a = 1;\n" }, { "a.js": "const a = 2;\n" }]);
  for (let i = 0; i < 2; i++) {
    const { scanned, options } = await build(root);
    assert.deepEqual(scanned, ["a.js"]);
    assert.deepEqual(Object.keys(options[0]).sort(), ["configDir", "historyBlobs"]);
  }
  assert.equal(existsSync(join(root, ".custosa")), false);
});
