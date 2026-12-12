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
