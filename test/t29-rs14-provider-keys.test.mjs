// T29 RS14 slice 1 (P2, C1030): provider keys with an unambiguous shape that no rule read, so a committed one gave no
// finding and no-committed-secrets could pass: Hugging Face (hf_, api_org_), npm (npm_), Sentry auth tokens (sntryu_,
// sntrys_) and an Azure connection string's AccountKey= or SharedAccessKey=. Each now gives a finding, which holds
// (none is on core's fail list). Tokens are built at run time so no key-shaped literal sits in the repo.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ALNUM = LETTERS + "0123456789";
const HEX = "0123456789abcdef";
const B64 = ALNUM + "+/";
let seed = 1030;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length]; // high bits: an LCG's low bits repeat on a short period
}).join("");
const j = (...parts) => parts.join("_");
const hf = (n = 34) => j("hf", rand(n, LETTERS));
const npm = (n = 36) => j("npm", rand(n, ALNUM));
const sentryUser = (n = 64) => j("sntryu", rand(n, HEX));
// An org token: base64 of {"iat":...,"url":...,"region_url":...,"org":...}, then _ and a 43-character secret.
const sentryOrg = () => j("sntrys", "eyJpYXQiOjE3MDAwMDAwMDAuMCwidXJsIjoiaHR0cHM6Ly9zZW50cnkuaW8iLCJyZWdpb25fdXJsIjoiaHR0cHM6" +
  "Ly91cy5zZW50cnkuaW8iLCJvcmciOiJhY21lIn0=", rand(43, B64));
const accountKey = () => rand(86, B64) + "==";
// Azurite's published development key (the storage emulator's default): split so the file never holds it whole.
const AZURITE = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq" + "/K1SZFPTOtr/KBHBeksoGMGw==";

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each new provider key shape gives a finding in code and in config text", () => {
  const positives = [
    ["huggingface-token", `const client = new InferenceClient("${hf()}");`],
    ["huggingface-token", `HF_TOKEN=${hf()}`],
    ["huggingface-token", `token = "${j("api", "org", rand(34, LETTERS))}"`],
    ["npm-token", `//registry.npmjs.org/:_authToken=${npm()}`],
    ["npm-token", `const publishToken = '${npm()}';`],
    ["sentry-token", `SENTRY_AUTH_TOKEN=${sentryUser()}`],
    ["sentry-token", `  authToken: "${sentryUser()}",`],
    ["sentry-token", `SENTRY_AUTH_TOKEN=${sentryOrg()}`],
    ["azure-connection-key",
      `AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=${accountKey()};EndpointSuffix=core.windows.net"`],
    ["azure-connection-key", `const conn = "DefaultEndpointsProtocol=https;AccountName=acme;accountkey=${accountKey()}";`],
    ["azure-connection-key",
      `SERVICEBUS="Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=send;SharedAccessKey=${rand(43, B64)}="`],
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses of the new shapes give no finding", () => {
  const negatives = [
    `HF_TOKEN=${hf(33)}`, // one short
    `HF_TOKEN=${j("hf", rand(30, LETTERS) + "1234")}`, // a digit: not a token's letters-only body
    `x${hf()}`, // glued to a word
    `HF_TOKEN=${j("hf", "x".repeat(34))}`, // placeholder
    "HF_TOKEN=process.env.HF_TOKEN",
    `NPM_TOKEN=${npm(35)}`,
    `NPM_TOKEN=${j("npm", "X".repeat(36))}`,
    "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
    `SENTRY_AUTH_TOKEN=${sentryUser(63)}`,
    `SENTRY_AUTH_TOKEN=${j("sntryu", "0".repeat(64))}`,
    "SENTRY_DSN=https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/1", // a DSN is public
    `"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=${AZURITE};"`,
    `AccountKey=${rand(80, B64)}==;`, // too short
    "AccountKey=${AZURE_STORAGE_KEY};",
    `AccountKey=${"x".repeat(86)}==;`,
  ];
  // T29 FP2: a random value under a secret-shaped name that misses the provider's shape is generic-named-secret's
  // finding (an unknown key reads as a secret, never a pass). The provider rules still give none.
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const found = scan(path, negatives.join("\n") + "\n");
    assert.deepEqual(found.filter(([, r]) => r !== "generic-named-secret"), [], path);
    assert.deepEqual(found.filter(([, r]) => r === "generic-named-secret").map(([l]) => l), [9], path);
  }
});
