// T29 RS14 slice 4 (P2, C1030; lab/T29/rs14/gitleaks-gap.md): more fixed-prefix provider keys that no rule read, so a
// committed one gave no finding and no-committed-secrets could pass: Postman, Brevo (Sendinblue), Dynatrace, Atlassian,
// Cloudflare origin CA, Perplexity, EasyPost, RubyGems, Prefect and age secret keys. The regexes follow each
// provider's documented format. Each gives a finding now, which holds. Values are built at run time so no key-shaped
// literal sits in the repo.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ALNUM = "abcdefghijklmnopqrstuvwxyz" + UPPER + "0123456789";
const HEX = "0123456789abcdef";
const BECH32 = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
let seed = 1053;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length];
}).join("");
const c = (...parts) => parts.join("");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14d-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each fixed-prefix provider key gives a finding in code and in config text", () => {
  const positives = [
    ["postman-api-key", `POSTMAN_KEY=${c("PMAK", "-", rand(24, HEX), "-", rand(34, HEX))}`],
    ["brevo-api-key", `const brevo = "${c("xkeysib", "-", rand(64, HEX), "-", rand(16, ALNUM))}";`],
    ["dynatrace-token", `DT_TOKEN=${c("dt0c01", ".", rand(24, UPPER + "0123456789"), ".", rand(64, UPPER + "0123456789"))}`],
    ["atlassian-api-token", `JIRA_TOKEN=${c("ATATT3", "xFfGF0", rand(170, ALNUM + "_-"), "=", rand(8, HEX.toUpperCase()))}`],
    ["cloudflare-origin-ca-key", `CF_ORIGIN_CA_KEY=${c("v1.0", "-", rand(24, HEX), "-", rand(146, HEX))}`],
    ["perplexity-api-key", `const pplx = "${c("pplx", "-", rand(48, ALNUM))}";`],
    ["easypost-api-key", `EASYPOST_API_KEY=${c("EZAK", rand(54, ALNUM))}`],
    ["rubygems-api-key", `:rubygems_api_key: ${c("rubygems", "_", rand(48, HEX))}`],
    ["prefect-api-key", `PREFECT_API_KEY=${c("pnu", "_", rand(36, ALNUM))}`],
    ["age-secret-key", `${c("AGE-SECRET", "-KEY-1", rand(58, BECH32))}`],
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses of the new shapes give no finding", () => {
  const negatives = [
    `T=${c("PMAK", "-", rand(24, HEX), "-", rand(30, HEX))}`, // second part short
    `T=${c("xkeysib", "-", rand(64, HEX))}`, // no tail
    `T=${c("dt0c01", ".", rand(24, UPPER), ".", rand(40, UPPER))}`,
    `T=${c("ATATT3", "xFfGF0", rand(40, ALNUM))}`, // far too short
    `T=${c("v1.0", "-", rand(24, HEX), "-", rand(100, HEX))}`,
    `T=${c("pplx", "-", rand(40, ALNUM))}`,
    `T=${c("pplx", "-", "x".repeat(48))}`, // placeholder
    `T=${c("EZAK", rand(40, ALNUM))}`,
    `T=${c("rubygems", "_", rand(40, HEX))}`,
    `T=x${c("pnu", "_", rand(36, ALNUM))}`, // glued to a word
    `T=${c("AGE-SECRET", "-KEY-1", rand(40, BECH32))}`,
    "PREFECT_API_KEY=${PREFECT_API_KEY}",
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) assert.deepEqual(scan(path, negatives.join("\n") + "\n"), [], path);
});
