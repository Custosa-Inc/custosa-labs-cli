// T29 RS14 slice 2 (P2, C1030): context-keyed provider keys that no rule read, so a committed one gave no finding and
// no-committed-secrets could pass: Datadog API and application keys, Mailgun API keys, Postmark server tokens, Resend
// API keys and Auth0 client secrets. Each needs its provider named in the file (as the Twilio rules do), since the
// value alone (32 hex, a UUID, 64 characters) is not unambiguous. Each gives a finding now, which holds. Values are
// built at run time so no key-shaped literal sits in the repo.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX = "0123456789abcdef";
let seed = 1032;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length];
}).join("");
const uuid = () => [8, 4, 4, 4, 12].map((n) => rand(n, HEX)).join("-");
const mgKey = () => ["key", rand(32, HEX)].join("-");
const mgNew = () => [rand(32, HEX), rand(8, HEX), rand(8, HEX)].join("-");
const resend = () => ["re", rand(8, ALNUM), rand(24, ALNUM)].join("_");
const auth0 = () => rand(64, ALNUM + "_-");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14b-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each context-keyed provider key gives a finding in code and in config text", () => {
  const positives = [
    ["datadog-api-key", `DD_API_KEY=${rand(32, HEX)}`],
    ["datadog-api-key", `DATADOG_APP_KEY=${rand(40, HEX)}`],
    ["datadog-api-key", `const datadogApiKey = "${rand(32, HEX)}";`],
    ["datadog-api-key", `  dd_application_key: "${rand(40, HEX)}"`],
    ["mailgun-api-key", `MAILGUN_API_KEY=${mgKey()}`],
    ["mailgun-api-key", `MAILGUN_API_KEY=${mgNew()}`],
    ["mailgun-api-key", `const mg = mailgun.client({ username: "api", key: "${mgKey()}" });`],
    ["postmark-server-token", `POSTMARK_SERVER_TOKEN=${uuid()}`],
    ["postmark-server-token", `const client = new postmark.ServerClient("${uuid()}");`],
    ["postmark-server-token", `  postmarkApiToken: '${uuid()}',`],
    ["resend-api-key", `RESEND_API_KEY=${resend()}`],
    ["resend-api-key", `const resend = new Resend("${resend()}");`],
    ["auth0-client-secret", `AUTH0_CLIENT_SECRET=${auth0()}`],
    ["auth0-client-secret", `  clientSecret: "${auth0()}", // auth0`],
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses give no finding", () => {
  const negatives = [
    "DD_API_KEY=process.env.DD_API_KEY",
    `DD_API_KEY=${rand(31, HEX)}`, // one short
    `DD_API_KEY=${"0".repeat(32)}`, // placeholder
    `DD_API_KEY=${rand(32, HEX)}0`, // too long for either key
    `MAILGUN_API_KEY=${["pubkey", rand(32, HEX)].join("-")}`, // the public validation key
    "MAILGUN_API_KEY=${MAILGUN_API_KEY}",
    `POSTMARK_SERVER_TOKEN=POSTMARK_API_TEST`, // Postmark's documented test token
    `POSTMARK_SERVER_TOKEN=${"0".repeat(8)}-0000-0000-0000-${"0".repeat(12)}`,
    `RESEND_API_KEY=${["re", "123456789"].join("_")}`, // the docs' placeholder, built so gitleaks' generic rule doesn't read it
    `AUTH0_CLIENT_SECRET=${auth0().slice(0, 40)}`, // too short
    `AUTH0_CLIENT_SECRET=${"x".repeat(64)}`,
  ];
  // T29 FP2: a random value under a secret-shaped name that misses the provider's shape is generic-named-secret's
  // finding (an unknown key reads as a secret, never a pass). The provider rules still give none.
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const found = scan(path, negatives.join("\n") + "\n");
    assert.deepEqual(found.filter(([, r]) => r !== "generic-named-secret"), [], path);
    assert.deepEqual(found.filter(([, r]) => r === "generic-named-secret").map(([l]) => l), [2, 4, 10], path);
  }
});

test("without the provider named in the file, the bare value shapes give no finding", () => {
  const lines = [
    `const checksum = "${rand(32, HEX)}";`,
    `const id = "${uuid()}";`,
    `key: "${["key", rand(32, HEX)].join("-")}"`,
    `const token = "${resend()}";`,
    `clientSecret: "${auth0()}",`,
  ];
  // T29 FP2: a random value under a secret-shaped name that misses the provider's shape is generic-named-secret's
  // finding (an unknown key reads as a secret, never a pass). The provider rules still give none.
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const found = scan(path, lines.join("\n") + "\n");
    assert.deepEqual(found.filter(([, r]) => r !== "generic-named-secret"), [], path);
    assert.deepEqual(found.filter(([, r]) => r === "generic-named-secret").map(([l]) => l), [5], path);
  }
});
