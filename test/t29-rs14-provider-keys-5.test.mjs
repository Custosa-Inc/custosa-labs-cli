// T29 RS14 slice 5 (P2, C1030; lab/T29/rs14/gitleaks-gap.md): more fixed-prefix provider keys that no rule read, so a
// committed one gave no finding and no-committed-secrets could pass: Groq, Replicate and xAI API keys, New Relic user
// keys, Airtable personal access tokens, Shippo and Duffel API tokens, and Sourcegraph access tokens. The regexes
// follow each provider's documented format. Each gives a finding now, which holds. Values are built at run time.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ALNUM = "abcdefghijklmnopqrstuvwxyz" + UPPER + "0123456789";
const HEX = "0123456789abcdef";
let seed = 1058;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length];
}).join("");
const c = (...parts) => parts.join("");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14e-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each fixed-prefix provider key gives a finding in code and in config text", () => {
  const positives = [
    ["groq-api-key", `const groq = new Groq({ apiKey: "${c("gsk", "_", rand(52, ALNUM))}" });`],
    ["replicate-api-token", `REPLICATE_API_TOKEN=${c("r8", "_", rand(37, ALNUM))}`],
    ["xai-api-key", `XAI_API_KEY=${c("xai", "-", rand(80, ALNUM))}`],
    ["newrelic-user-api-key", `NEW_RELIC_API_KEY=${c("NRAK", "-", rand(27, UPPER + "0123456789"))}`],
    ["airtable-pat", `const airtable = "${c("pat", rand(14, ALNUM), ".", rand(64, HEX))}";`],
    ["shippo-api-token", `SHIPPO_TOKEN=${c("shippo", "_live_", rand(40, HEX))}`],
    ["duffel-api-token", `DUFFEL_TOKEN=${c("duffel", "_live_", rand(43, ALNUM + "_-"))}`],
    ["sourcegraph-token", `SRC_ACCESS_TOKEN=${c("sgp", "_", rand(16, HEX), "_", rand(40, HEX))}`],
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses of the new shapes give no finding", () => {
  const negatives = [
    `T=${c("gsk", "_", rand(40, ALNUM))}`, // short
    `T=x${c("gsk", "_", rand(52, ALNUM))}`, // glued
    `T=${c("r8", "_", "x".repeat(37))}`, // placeholder
    `T=${c("xai", "-", rand(60, ALNUM))}`,
    `T=${c("NRAK", "-", rand(20, UPPER))}`,
    `T=${c("pat", rand(14, ALNUM), ".", rand(40, HEX))}`,
    `T=${c("shippo", "_live_", rand(30, HEX))}`,
    `T=${c("duffel", "_live_", rand(20, ALNUM))}`,
    `T=${c("sgp", "_", rand(30, HEX))}`,
    "GROQ_API_KEY=${GROQ_API_KEY}",
    "const pat = patient.id;",
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) assert.deepEqual(scan(path, negatives.join("\n") + "\n"), [], path);
});
