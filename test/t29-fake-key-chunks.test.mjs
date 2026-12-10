// T29 weak-spots section 2, made-up keys (P2 C829): a provider token whose tail is short ascending runs side by side
// (abc123def456..., abcd1234efgh5678..., ABCD1234EFGH5678) is hand-typed, not drawn at random. isShapePlaceholder took
// one ascending run broken at most once per 8 characters, so runs of 3 or 4 broke it every few characters and the fake
// was a finding; on the C234 rules and Stripe in runtime code it failed the app. A run beside random text, or one
// short run inside a random key, is still a finding.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");
const { isShapePlaceholder } = await import("../lib/inspector/secret-patterns.mjs");

const KEY = Buffer.alloc(32, 7);
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = LOWER.toUpperCase();
const DIGITS = "1234567890";
const ALNUM = UPPER + LOWER + DIGITS;
const HEX = "0123456789abcdef";
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const rand = (n, set = ALNUM) => Array.from({ length: n }, () => set[randomInt(set.length)]).join("");
// Letter runs and digit runs of n side by side, cut to total: abc123def456... Built here, so no literal in this file
// reads as a key to a secret scanner.
function chunks(n, total, letters = LOWER) {
  let s = "", li = 0, di = 0;
  for (let i = 0; s.length < total; i++) {
    if (i % 2 === 0) { s += letters.slice(li, li + n); li = (li + n) % (26 - n); }
    else { s += DIGITS.slice(di, di + n); di = (di + n) % (10 - n); }
  }
  return s.slice(0, total);
}
const found = (line, path = "src/config.js") =>
  scanSecrets([{ path, text: Buffer.from(line + "\n") }], { key: KEY }).secrets.map((s) => s.rule_id);

const FAKES = [
  `OPENAI_API_KEY="sk-proj-${chunks(3, 48)}"`,
  `OPENAI_API_KEY="sk-${chunks(3, 48)}"`,
  `OPENAI_API_KEY="sk-proj-${chunks(4, 48)}"`,
  `const stripe = new Stripe("sk\x5flive_${chunks(3, 30)}");`,
  `SENDGRID_API_KEY="SG.${chunks(3, 22)}.${chunks(3, 43)}"`,
  `aws_access_key_id = AKIA${chunks(4, 16, UPPER)}`,
  `aws_secret_access_key = ${chunks(3, 40)}`,
  `token = "ghp\x5f${chunks(3, 36)}"`,
  `ANTHROPIC_API_KEY="sk-ant-api03-${chunks(3, 93)}AA"`,
];

test("a key typed as short ascending runs side by side gives no finding", () => {
  for (const line of FAKES) assert.deepEqual(found(line), [], line);
});

test("random keys, a run beside random text and one short run inside a random key are still findings", () => {
  const real = [
    [`OPENAI_API_KEY="sk-proj-${rand(48)}"`, "openai-api-key"],
    [`OPENAI_API_KEY="sk-proj-${chunks(3, 24)}${rand(24)}"`, "openai-api-key"],
    [`OPENAI_API_KEY="sk-proj-${rand(24)}${chunks(3, 24)}"`, "openai-api-key"],
    [`OPENAI_API_KEY="sk-proj-${rand(20)}abc123${rand(22)}"`, "openai-api-key"],
    [`aws_access_key_id = AKIA${chunks(4, 8, UPPER)}${rand(8, BASE32)}`, "aws-access-key-id"],
    [`SENDGRID_API_KEY="SG.${rand(22)}.${chunks(3, 21)}${rand(22)}"`, "sendgrid-api-key"],
  ];
  for (const [line, rule] of real) assert.deepEqual(found(line), [rule], line);
});

test("a random tail reads as runs almost never: none in 20,000 per alphabet", () => {
  for (const [set, n] of [[ALNUM, 40], [HEX, 32], [BASE32, 16], [LOWER, 24]]) {
    for (let i = 0; i < 20_000; i++) {
      const s = rand(n, set);
      assert.equal(isShapePlaceholder(s), false, s);
    }
  }
});
