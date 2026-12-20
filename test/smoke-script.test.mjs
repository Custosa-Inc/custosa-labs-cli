/* T29 A1 CH-C26-9: .github/scripts/smoke.mjs must fail closed. It runs here against a fake install: a stub `custosa`
 * that answers --version, inspect --document and a JSON-RPC session on inspect --stdio, with a tools-list.sha256 for
 * the stub's own list. The good stub passes; each broken stub must make the smoke exit 1:
 *   - a stdio server that ignores the end of stdin and has to be killed;
 *   - tools/list that adds or drops a tool but still names check_schema (the digest no longer matches);
 *   - a fixture whose git add or git commit failed. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SMOKE = fileURLToPath(new URL("../.github/scripts/smoke.mjs", import.meta.url));
const VERSION = "9.9.9-smoke";
const TOOLS = { tools: [{ name: "check_schema", description: "c", inputSchema: { type: "object" } },
  { name: "get_result", description: "g", inputSchema: { type: "object" } }] };
const DIGEST = createHash("sha256").update(JSON.stringify(TOOLS)).digest("hex");

/* The stub reads STUB_MODE: good, hang (ignores stdin end), hang-hard (also ignores SIGTERM), extra-tool, missing-tool. */
const STUB = String.raw`#!/usr/bin/env node
const mode = process.env.STUB_MODE || "good";
const VERSION = ${JSON.stringify(VERSION)};
const TOOLS = ${JSON.stringify(TOOLS)};
const DOC = { inspector_version: VERSION, collection: [{ collector: "files", status: "ok" }, { collector: "rules", status: "ok" }],
  files: { analyzed: 1 }, catalog: { source: "migrations", replay: { files: 1, applied: 1, outcome: "applied" } } };
const argv = process.argv.slice(2);
if (argv[0] === "--version") { console.log(VERSION); process.exit(0); }
if (argv[0] === "inspect" && argv[1] === "--document") { process.stdout.write(JSON.stringify({ document: DOC })); process.exit(0); }
if (!(argv[0] === "inspect" && argv[1] === "--stdio")) process.exit(3);
const send = (m) => process.stdout.write(JSON.stringify(m) + "\n");
let buf = "";
process.stdin.on("data", (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
    if (m.id === undefined) continue;
    if (m.method === "initialize") send({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "custosa", version: VERSION } } });
    else if (m.method === "tools/list") {
      let tools = TOOLS.tools;
      if (mode === "extra-tool") tools = [...tools, { name: "extra", description: "x", inputSchema: { type: "object" } }];
      if (mode === "missing-tool") tools = tools.filter((t) => t.name !== "get_result");
      send({ jsonrpc: "2.0", id: m.id, result: { tools } });
    } else if (m.method === "tools/call") {
      const body = { local_only: true, documents: [{ document: DOC }] };
      send({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: "ok " + JSON.stringify(body) }], structuredContent: body } });
    } else send({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "no" } });
  }
});
if (mode === "hang" || mode === "hang-hard") setInterval(() => {}, 1000);
else process.stdin.on("end", () => process.exit(0));
if (mode === "hang-hard") process.on("SIGTERM", () => {});
`;

function fakeInstall(root) {
  const pkg = join(root, "install", "node_modules", "custosa");
  mkdirSync(join(pkg, "bin"), { recursive: true });
  mkdirSync(join(pkg, "lib", "inspector"), { recursive: true });
  writeFileSync(join(pkg, "package.json"), JSON.stringify({ name: "custosa", version: VERSION, bin: { custosa: "bin/custosa.mjs" } }));
  writeFileSync(join(pkg, "bin", "custosa.mjs"), STUB);
  writeFileSync(join(pkg, "lib", "inspector", "tools-list.sha256"), `${DIGEST}  tools/list\n`);
  return join(root, "install");
}

/* A git on PATH that fails one subcommand (FAIL_GIT=add or commit) and passes the rest to the real git. */
function fakeGit(root) {
  const real = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
  const dir = join(root, "fakebin");
  mkdirSync(dir);
  writeFileSync(join(dir, "git"), `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "$FAIL_GIT" ]; then echo "fake git: $a failed" >&2; exit 1; fi
done
exec ${JSON.stringify(real)} "$@"
`);
  chmodSync(join(dir, "git"), 0o755);
  return dir;
}

function runSmoke(extraEnv = {}, { pathPrefix } = {}) {
  const root = mkdtempSync(join(tmpdir(), "smoke-test-"));
  try {
    const install = fakeInstall(root);
    const env = { ...process.env, ...extraEnv };
    delete env.CUSTOSA_SMOKE_STRICT;
    delete env.NODE_TEST_CONTEXT;
    if (pathPrefix) env.PATH = `${pathPrefix(root)}:${env.PATH}`;
    const r = spawnSync(process.execPath, [SMOKE, install], { env, encoding: "utf8", timeout: 90_000, killSignal: "SIGKILL" });
    return { status: r.status, signal: r.signal, out: `${r.stdout}\n${r.stderr}` };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const skip = process.platform === "win32" ? "stub install uses a POSIX shell git" : false;

test("smoke: the good stub passes (control)", { skip }, () => {
  const r = runSmoke({ STUB_MODE: "good" });
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /smoke: all checks passed/);
});

test("smoke: a stdio server that has to be killed is a failure", { skip, timeout: 120_000 }, () => {
  const r = runSmoke({ STUB_MODE: "hang" });
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /FAIL .*inspect --stdio/);
});

test("smoke: tools/list must match the shipped digest, not just name check_schema", { skip }, () => {
  for (const mode of ["extra-tool", "missing-tool"]) {
    const r = runSmoke({ STUB_MODE: mode });
    assert.equal(r.status, 1, `${mode}: ${r.out}`);
    assert.match(r.out, /FAIL tools\/list/, mode);
  }
});

test("smoke: a failed git add or git commit in the fixture stops the smoke", { skip }, () => {
  for (const step of ["add", "commit"]) {
    const r = runSmoke({ STUB_MODE: "good", FAIL_GIT: step }, { pathPrefix: fakeGit });
    assert.equal(r.status, 1, `${step}: ${r.out}`);
    assert.match(r.out, new RegExp(`git ${step} failed`), step);
  }
});

test("smoke: a stdio server that ignores SIGTERM too is killed hard and fails, not a hang", { skip, timeout: 120_000 }, () => {
  const r = runSmoke({ STUB_MODE: "hang-hard" });
  assert.equal(r.signal, null, `the smoke itself hung and was killed: ${r.out}`);
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /FAIL inspect --stdio did not exit .*SIGKILL/);
});
