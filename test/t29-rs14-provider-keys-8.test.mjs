// T29 RS14 slice 8 (P2, C1030; lab/T29/rs14/gitleaks-gap.md): the last fixed-prefix provider keys in the gap file that
// no rule read, so a committed one gave no finding and no-committed-secrets could pass: 1Password account secret keys,
// ClickHouse Cloud, Flutterwave, Frame.io, Harness, 42 intra, Octopus Deploy, Scalingo and SettleMint. The regexes
// follow each provider's documented format and name their literals (slice 7). Each gives a finding now, which holds.
// Values are built at run time.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const ALNUM = LOWER + UPPER + DIGITS;
const HEX = "0123456789abcdef";
let seed = 1069;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length];
}).join("");
const c = (...parts) => parts.join("");
const U = UPPER + DIGITS;

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14h-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each fixed-prefix provider key gives a finding in code and in config text", () => {
  const positives = [
    ["onepassword-secret-key", `OP_ACCOUNT=${c("A3", "-", rand(6, U), "-", rand(11, U), "-", rand(5, U), "-", rand(5, U), "-", rand(5, U))}`],
    ["onepassword-secret-key", `OP_ACCOUNT=${c("A3", "-", rand(6, U), "-", rand(6, U), "-", rand(5, U), "-", rand(5, U), "-", rand(5, U), "-", rand(5, U))}`],
    ["clickhouse-cloud-key", `CLICKHOUSE_KEY_SECRET=${c("4b1d", rand(38, ALNUM))}`],
    ["flutterwave-key", `FLW_KEY=${c("FLWSECK", "_TEST-", rand(32, HEX), "-X")}`],
    ["flutterwave-key", `FLW_ENCRYPTION_KEY=${c("FLWSECK", "_TEST", rand(12, HEX))}`],
    ["frameio-api-token", `FRAMEIO_TOKEN=${c("fio", "-u-", rand(64, ALNUM + "_-"))}`],
    ["harness-api-key", `HARNESS_API_KEY=${c("pat", ".", rand(22, ALNUM + "_-"), ".", rand(24, ALNUM), ".", rand(20, ALNUM))}`],
    ["harness-api-key", `HARNESS_SAT=${c("sat", ".", rand(22, ALNUM + "_-"), ".", rand(24, ALNUM), ".", rand(20, ALNUM))}`],
    ["intra42-client-secret", `FT_SECRET=${c("s-s4t2", "ud-", rand(64, HEX))}`],
    ["octopus-deploy-api-key", `OCTOPUS_API_KEY=${c("API", "-", rand(26, U))}`],
    ["scalingo-api-token", `SCALINGO_TOKEN=${c("tk-us", "-", rand(48, ALNUM + "_-"))}`],
    ["settlemint-token", `SETTLEMINT_TOKEN=${c("sm_", "pat_", rand(16, ALNUM))}`],
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses of the new shapes give no finding", () => {
  const negatives = [
    `T=${c("A3", "-", rand(6, U), "-", rand(11, U), "-", rand(5, U), "-", rand(5, U))}`, // a group short
    `T=${c("4b1d", rand(20, ALNUM))}`,
    `T=x${c("4b1d", rand(38, ALNUM))}`, // glued
    `T=${c("FLWSECK", "_TEST-", rand(20, HEX), "-X")}`,
    `T=${c("FLWPUBK", "_TEST-", rand(32, HEX), "-X")}`, // a public key
    `T=${c("fio", "-u-", rand(30, ALNUM))}`,
    `T=${c("pat", ".", rand(22, ALNUM), ".", rand(10, ALNUM))}`,
    `T=${c("s-s4t2", "ud-", rand(40, HEX))}`,
    `T=${c("API", "-", rand(26, LOWER))}`, // lower case
    `T=${c("API", "-", "X".repeat(26))}`, // placeholder
    `T=${c("tk-us", "-", rand(20, ALNUM))}`,
    `T=${c("sm_", "pat_", rand(8, ALNUM))}`,
    "OCTOPUS_API_KEY=${OCTOPUS_API_KEY}",
    "const route = `/API-${version}`;",
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) assert.deepEqual(scan(path, negatives.join("\n") + "\n"), [], path);
});
