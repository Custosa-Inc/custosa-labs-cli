// T29 RS14 slice 6 (P2, C1030; lab/T29/rs14/gitleaks-gap.md): more fixed-prefix provider keys that no rule read, so a
// committed one gave no finding and no-committed-secrets could pass: Notion, Terraform Cloud, Fly.io, OpenShift,
// Microsoft Teams webhooks, Facebook, Adobe, Artifactory, Clojars, Infracost, MaxMind and ReadMe. The regexes follow
// each provider's documented format. Each gives a finding now, which holds. Values are built at run time. Also
// Sourcegraph's older sgp_ form with no instance id (C1128 low 1).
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
let seed = 1061;
const rand = (n, alphabet) => Array.from({ length: n }, () => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return alphabet[(seed >>> 12) % alphabet.length];
}).join("");
const c = (...parts) => parts.join("");
const uuid = () => [rand(8, HEX), rand(4, HEX), rand(4, HEX), rand(4, HEX), rand(12, HEX)].join("-");

const configDir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-rs14f-")));
const scan = (path, text) => {
  const result = scanSecrets([{ path, text }], { configDir });
  assert.deepEqual(result.truncated, []);
  return result.secrets.map((s) => [s.line, s.rule_id]);
};

test("each fixed-prefix provider key gives a finding in code and in config text", () => {
  const teams = c("https://contoso", ".webhook.office.com/webhookb2/", uuid(), "@", uuid(), "/IncomingWebhook/", rand(32, HEX), "/", uuid());
  const positives = [
    ["notion-api-token", `const notion = new Client({ auth: "${c("ntn", "_", rand(11, DIGITS), rand(35, ALNUM))}" });`],
    ["terraform-cloud-token", `TFE_TOKEN=${c(rand(14, ALNUM), ".atlas", "v1.", rand(67, ALNUM))}`],
    ["flyio-token", `FLY_API_TOKEN=${c("fo1", "_", rand(43, ALNUM + "_-"))}`],
    ["flyio-token", `FLY_API_TOKEN="${c("fm2", "_", rand(120, ALNUM + "+/"), "==")}"`],
    ["openshift-user-token", `OC_TOKEN=${c("sha256", "~", rand(43, ALNUM + "_-"))}`],
    ["microsoft-teams-webhook", `TEAMS_WEBHOOK=${teams}`],
    ["facebook-access-token", `FB_TOKEN=${c("EAA", "G", rand(150, ALNUM))}`],
    ["adobe-client-secret", `ADOBE_SECRET=${c("p8e", "-", rand(32, ALNUM + "_-"))}`],
    ["artifactory-token", `ARTIFACTORY_API_KEY=${c("AKCp", rand(69, ALNUM))}`],
    ["artifactory-token", `ARTIFACTORY_TOKEN=${c("cmVmd", "Gtu", rand(56, ALNUM))}`],
    ["clojars-api-token", `CLOJARS_PASS=${c("CLOJARS", "_", rand(60, LOWER + DIGITS))}`],
    ["infracost-api-key", `INFRACOST_API_KEY=${c("ico", "-", rand(32, ALNUM))}`],
    ["maxmind-license-key", `MAXMIND_LICENSE_KEY=${c(rand(6, ALNUM), "_", rand(29, ALNUM), "_mmk")}`],
    ["readme-api-key", `README_API_KEY=${c("rdme", "_", rand(70, LOWER + DIGITS))}`],
    ["sourcegraph-token", `SRC_ACCESS_TOKEN=${c("sgp", "_", rand(40, HEX))}`], // the older form (C1128 low 1)
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) {
    const text = positives.map(([, l]) => l).join("\n") + "\n";
    assert.deepEqual(scan(path, text), positives.map(([r], i) => [i + 1, r]), path);
  }
});

test("near-misses of the new shapes give no finding", () => {
  const negatives = [
    `T=${c("ntn", "_", rand(11, DIGITS), rand(20, ALNUM))}`, // short
    `T=x${c("ntn", "_", rand(11, DIGITS), rand(35, ALNUM))}`, // glued
    `T=${c("ntn", "_", "1".repeat(11), "x".repeat(35))}`, // placeholder
    `T=${c(rand(14, ALNUM), ".atlas", "v1.", rand(30, ALNUM))}`,
    `T=${c("fo1", "_", rand(30, ALNUM))}`,
    `T=${c("fm2", "_", rand(40, ALNUM))}`,
    `T=${c("sha256", "~", rand(30, ALNUM))}`,
    `T=${c("sha256", ":", rand(43, ALNUM))}`, // a digest, not a token
    `T=${c("https://contoso", ".webhook.office.com/webhookb2/", uuid())}`,
    `T=${c("EAA", "G", rand(60, ALNUM))}`,
    `T=${c("p8e", "-", rand(20, ALNUM))}`,
    `T=${c("AKCp", rand(40, ALNUM))}`,
    `T=${c("cmVmd", "Gtu", rand(30, ALNUM))}`,
    `T=${c("CLOJARS", "_", rand(40, LOWER))}`,
    `T=${c("ico", "-", rand(20, ALNUM))}`,
    `T=${c(rand(6, ALNUM), "_", rand(29, ALNUM), "_mm")}`,
    `T=${c("rdme", "_", rand(40, LOWER))}`,
    `T=${c("sgp", "_", rand(39, HEX))}`,
    "NOTION_TOKEN=${NOTION_TOKEN}",
    "const fresh = isNewToken(token);",
  ];
  for (const path of ["src/client.ts", "config/app.txt"]) assert.deepEqual(scan(path, negatives.join("\n") + "\n"), [], path);
});

test("a base64 run holding a Facebook or Artifactory prefix gives no finding", () => {
  const blob = c(rand(40, ALNUM), "/", "EAA", "G", rand(150, ALNUM), "+", "AKCp", rand(69, ALNUM), "/", "cmVmd", rand(59, ALNUM), "==");
  for (const path of ["src/logo.ts", "config/app.txt"]) assert.deepEqual(scan(path, `const logo = "data:image/png;base64,${blob}";\n`), [], path);
});

test("a 1 MB run of letters after each new prefix scans in linear time", () => {
  const MB = 1024 * 1024;
  for (const head of [" ", " EAA", " AKCp", " fm2_", " ntn_", " sgp_", ".webhook.office.com/webhookb2/"]) {
    const text = head + "a".repeat(MB) + "+\n";
    const start = process.cpuUsage();
    scanSecrets([{ path: "big.txt", text }], { configDir });
    const used = process.cpuUsage(start);
    const ms = (used.user + used.system) / 1000;
    assert.ok(ms < 2000, `${JSON.stringify(head)} took ${ms} ms of CPU`);
  }
});
