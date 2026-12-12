// T29 RS14 slice 3 (P2, C1030; scope in lab/T29/rs14/gitleaks-gap.md): fixed-prefix provider keys that no rule read,
// so a committed one gave no finding and no-committed-secrets could pass: PlanetScale, DigitalOcean, Doppler, Vault,
// Shopify, Linear, PyPI, Databricks, Pulumi, Grafana, 1Password service accounts, Square and Heroku. The regexes
// follow each provider's documented token format (none is copied from another tool). Each gives a finding now, which
// holds. Values are built at run time so no key-shaped literal sits in the repo.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { scanSecrets } = await import("../lib/inspector/secrets.mjs");

const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX = "0123456789abcdef";
const URLSAFE = ALNUM + "_-";
let seed = 1035;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length];
}).join("");
const c = (...parts) => parts.join("");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14c-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each fixed-prefix provider key gives a finding in code and in config text", () => {
  const positives = [
    ["planetscale-token", `const pscaleSecret = "${c("pscale", "_pw_", rand(43, URLSAFE))}";`],
    ["planetscale-token", `const t = "${c("pscale", "_tkn_", rand(43, URLSAFE))}";`],
    ["planetscale-token", `PLANETSCALE_OAUTH=${c("pscale", "_oauth_", rand(43, URLSAFE))}`],
    ["digitalocean-token", `DIGITALOCEAN_TOKEN=${c("dop", "_v1_", rand(64, HEX))}`],
    ["digitalocean-token", `refresh: "${c("dor", "_v1_", rand(64, HEX))}"`],
    ["doppler-token", `DOPPLER_TOKEN=${c("dp.", "st.", rand(43, ALNUM))}`],
    ["vault-token", `VAULT_TOKEN=${c("hvs.", rand(95, URLSAFE))}`],
    ["shopify-token", `const shopifyToken = "${c("shpat", "_", rand(32, HEX))}";`],
    ["shopify-token", `SHOPIFY_API_SECRET=${c("shpss", "_", rand(32, HEX))}`],
    ["linear-api-key", `LINEAR_API_KEY=${c("lin", "_api_", rand(40, ALNUM))}`],
    ["pypi-token", `password = ${c("pypi-", "AgEIcHlwaS5vcmc", rand(70, URLSAFE))}`],
    ["databricks-token", `DATABRICKS_TOKEN=${c("dapi", rand(32, HEX))}`],
    ["pulumi-token", `PULUMI_ACCESS_TOKEN=${c("pul-", rand(40, HEX))}`],
    ["grafana-token", `GRAFANA_TOKEN=${c("glsa", "_", rand(32, ALNUM), "_", rand(8, HEX))}`],
    ["grafana-token", `GRAFANA_CLOUD=${c("glc", "_", rand(120, ALNUM))}`],
    ["onepassword-service-token", `OP_SERVICE_ACCOUNT_TOKEN=${c("ops", "_eyJ", rand(300, ALNUM))}`],
    ["square-token", `SQUARE_TOKEN=${c("sq0", "atp-", rand(22, URLSAFE))}`],
    ["heroku-api-key", `HEROKU_API_KEY=${c("HRKU", "-AA", rand(58, URLSAFE))}`],
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses of the new shapes give no finding", () => {
  const negatives = [
    `x${c("pscale", "_pw_", rand(43, URLSAFE))}`, // glued to a word
    `T=${c("pscale", "_pw_", rand(20, URLSAFE))}`, // too short
    `T=${c("dop", "_v1_", rand(63, HEX))}`,
    `T=${c("dop", "_v1_", "0".repeat(64))}`, // placeholder
    `T=${c("dp.", "pt.", rand(30, ALNUM))}`,
    `T=${c("hvs.", rand(40, URLSAFE))}`, // too short for a service token
    `T=${c("shpat", "_", rand(31, HEX))}`,
    `T=${c("lin", "_api_", "x".repeat(40))}`,
    `T=${c("pypi-", rand(70, URLSAFE))}`, // no PyPI macaroon header
    `T=${c("dapi", rand(31, HEX))}`,
    `T=${c("pul-", rand(39, HEX))}`,
    `T=${c("glsa", "_", rand(32, ALNUM))}`, // no checksum part
    `T=${c("ops", "_eyJ", rand(100, ALNUM))}`,
    `T=${c("sq0", "atp-", rand(10, URLSAFE))}`,
    `T=${c("HRKU", "-", rand(60, URLSAFE))}`,
    "DIGITALOCEAN_TOKEN=${DIGITALOCEAN_TOKEN}",
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) assert.deepEqual(scan(path, negatives.join("\n") + "\n"), [], path);
});
