#!/usr/bin/env node
/* Smoke test for an installed custosa package (audit SC5): run from CI against the packed tarball installed into an
 * empty folder, never against the source tree.
 *
 *   node .github/scripts/smoke.mjs <install dir>      (the folder `npm install <tarball>` ran in)
 *
 * Checks, in order:
 *   1. `custosa --version` prints the installed package.json version;
 *   2. `custosa inspect --stdio` answers initialize and tools/list over stdio, and the list's sha256 is the one the
 *      package ships in lib/inspector/tools-list.sha256 (scripts/tools-list-hash.mjs);
 *   3. a check_schema call on a tiny fixture project, in local-only mode, builds its fact document;
 *   4. `custosa inspect --document <fixture>` builds the same project's document from the command line.
 * Both documents must show the fixture's migrations replayed in the bundled engine: catalog.source "migrations", and
 * every file applied (T29-P1-C564), so each OS leg shows the replay works there.
 * With CUSTOSA_SMOKE_STRICT=1 (set in CI) the rules collector must also finish and analyse the fixture's code.
 *
 * Nothing reaches the network evaluator: every child gets CUSTOSA_INSPECT_LOCAL_ONLY=1, an empty config folder (no
 * sign-in token), and CUSTOSA_EVALUATOR_URL pointing at a closed loopback port, so even a regression that ignored
 * local-only mode would fail locally instead of sending anything.
 *
 * Fails closed (T29 A1 CH-C26-9): a stdio server that does not exit on the end of its stdin, and has to be killed, is
 * a failure; so is any failed git step building the fixture. */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const installDir = process.argv[2] && resolve(process.argv[2]);
if (!installDir || process.argv.length !== 3) {
  console.error("usage: node smoke.mjs <install dir>");
  process.exit(2);
}
const pkgDir = join(installDir, "node_modules", "custosa");
const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
const bin = join(pkgDir, pkg.bin.custosa);

const work = realpathSync(mkdtempSync(join(tmpdir(), "custosa-smoke-")));
const configDir = join(work, "config");
mkdirSync(configDir);
const env = {
  ...process.env,
  CUSTOSA_INSPECT_LOCAL_ONLY: "1",
  CUSTOSA_CONFIG_DIR: configDir,
  CUSTOSA_EVALUATOR_URL: "http://127.0.0.1:9",
};

const STRICT = process.env.CUSTOSA_SMOKE_STRICT === "1";
let failures = 0;
const ok = (msg) => console.log(`ok   ${msg}`);
const fail = (msg) => { failures += 1; console.error(`FAIL ${msg}`); };

/* The fixture: a small Express app with a Postgres migration, as its own git repository. */
function makeFixture() {
  const dir = join(work, "fixture-app");
  mkdirSync(join(dir, "src"), { recursive: true });
  mkdirSync(join(dir, "migrations"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fixture-app", version: "1.0.0", private: true,
    dependencies: { express: "5.2.1", pg: "8.23.1" } }, null, 2));
  writeFileSync(join(dir, "migrations", "001_patients.sql"), [
    "create table patients (",
    "  id uuid primary key,",
    "  full_name text not null,",
    "  date_of_birth date,",
    "  ssn text",
    ");",
    "",
  ].join("\n"));
  writeFileSync(join(dir, "src", "server.js"), [
    "const express = require('express');",
    "const { Pool } = require('pg');",
    "const app = express();",
    "const pool = new Pool();",
    "app.get('/patients/:id', async (req, res) => {",
    "  const { rows } = await pool.query('select * from patients where id = $1', [req.params.id]);",
    "  console.log('patient', rows[0]);",
    "  res.json(rows[0]);",
    "});",
    "app.listen(3000);",
    "",
  ].join("\n"));
  // every step must succeed: a fixture without its commit is not the project the checks below expect
  const git = (step, ...args) => {
    const r = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${step} failed (${r.error?.code ?? r.status ?? r.signal}): ${r.stderr}`);
  };
  git("init", "init", "-q");
  git("add", "add", "-A");
  git("commit", "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture");
  return dir;
}

function versionCheck() {
  const r = spawnSync(process.execPath, [bin, "--version"], { env, encoding: "utf8", timeout: 60_000 });
  const out = (r.stdout ?? "").trim();
  if (r.status === 0 && out === pkg.version) ok(`custosa --version prints ${out}`);
  else fail(`custosa --version: exit ${r.status}, printed ${JSON.stringify(out)}, expected ${pkg.version}; stderr: ${r.stderr}`);
}

/* A newline-delimited JSON-RPC session with `custosa inspect --stdio`, started in the fixture (its git root). */
function stdioSession(cwd) {
  const child = spawn(process.execPath, [bin, "inspect", "--stdio"], { cwd, env, stdio: ["pipe", "pipe", "pipe"] });
  let buf = "", stderr = "";
  const pending = new Map();
  child.stderr.on("data", (d) => { stderr += d; });
  child.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { fail(`non-JSON line on the server's stdout: ${line.slice(0, 200)}`); continue; }
      if (msg.id !== undefined && pending.has(msg.id) && (msg.result !== undefined || msg.error !== undefined)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      } else if (msg.method && msg.id !== undefined) {
        // A request from the server (roots/list, for one): this client declared no capabilities, so refuse it.
        child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "not supported" } })}\n`);
      }
    }
  });
  let next = 1;
  const request = (method, params, timeoutMs = 120_000) => new Promise((res, rej) => {
    const id = next++;
    const timer = setTimeout(() => { pending.delete(id); rej(new Error(`${method}: no answer in ${timeoutMs} ms; stderr: ${stderr.slice(-2000)}`)); }, timeoutMs);
    pending.set(id, (msg) => { clearTimeout(timer); res(msg); });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });
  const notify = (method, params) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  // A server must exit on its own when stdin ends. One that has to be killed (SIGTERM after 10 s, SIGKILL 5 s
  // later) is reported as killed, and stdioCheck counts that as a failure.
  let killed = false;
  const close = () => new Promise((res) => {
    if (child.exitCode !== null || child.signalCode !== null) { res({ code: child.exitCode, signal: child.signalCode, killed }); return; }
    const timers = [];
    child.once("exit", (code, signal) => { timers.forEach(clearTimeout); res({ code, signal, killed }); });
    child.stdin.end();
    timers.push(setTimeout(() => { killed = true; child.kill(); }, 10_000));
    timers.push(setTimeout(() => { killed = true; child.kill("SIGKILL"); }, 15_000));
  });
  return { request, notify, close, stderr: () => stderr };
}

async function stdioCheck(fixture) {
  const s = stdioSession(fixture);
  try {
    const init = await s.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "custosa-smoke", version: "1" } });
    if (init.error) { fail(`initialize: ${JSON.stringify(init.error)}`); return; }
    ok(`initialize: server ${init.result?.serverInfo?.name} ${init.result?.serverInfo?.version}`);
    if (init.result?.serverInfo?.version !== pkg.version) fail(`serverInfo.version ${init.result?.serverInfo?.version} is not ${pkg.version}`);
    s.notify("notifications/initialized", {});

    const list = await s.request("tools/list", {});
    const names = (list.result?.tools ?? []).map((t) => t.name);
    const digest = list.result ? createHash("sha256").update(JSON.stringify(list.result)).digest("hex") : null;
    const shipped = shippedToolsDigest();
    if (list.error || !names.includes("check_schema")) fail(`tools/list: ${JSON.stringify(list.error ?? names)}`);
    else if (!shipped) fail("tools/list: the package has no readable lib/inspector/tools-list.sha256");
    else if (digest !== shipped) fail(`tools/list: sha256 ${digest} is not the shipped ${shipped}; tools ${names.join(", ")}`);
    else ok(`tools/list: ${names.join(", ")} (sha256 ${digest} as shipped)`);

    const call = await s.request("tools/call", { name: "check_schema", arguments: { goal: "check" } }, 300_000);
    const text = (call.result?.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
    // structuredContent is the result; the text is a short summary followed by the same JSON (TU2)
    let body = call.result?.structuredContent ?? null;
    if (!body) {
      const at = text.indexOf("{");
      try { body = JSON.parse(at >= 0 ? text.slice(at) : text); } catch { /* not JSON: reported below */ }
    }
    const doc = body?.documents?.[0]?.document;
    if (call.error || call.result?.isError || body?.local_only !== true || !doc) {
      fail(`check_schema (local only): ${JSON.stringify(call.error ?? call.result).slice(0, 2000)}`);
    } else {
      documentOk("check_schema (local only)", doc);
    }
  } catch (err) {
    fail(err.message);
  } finally {
    const { code, signal, killed } = await s.close();
    if (killed) fail(`inspect --stdio did not exit when its stdin ended and was killed (${code ?? signal}); stderr: ${s.stderr().slice(-2000)}`);
    else if (code !== 0) fail(`inspect --stdio exited with ${code ?? signal}; stderr: ${s.stderr().slice(-2000)}`);
  }
}

/* The tools/list digest the package ships: the 64-hex first field of lib/inspector/tools-list.sha256, or null. */
function shippedToolsDigest() {
  try {
    const m = readFileSync(join(pkgDir, "lib", "inspector", "tools-list.sha256"), "utf8").match(/^([0-9a-f]{64})  tools\/list\r?\n?$/);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

function documentCheck(fixture) {
  const r = spawnSync(process.execPath, [bin, "inspect", "--document", fixture], { env, encoding: "utf8", timeout: 300_000, maxBuffer: 64 * 1024 * 1024 });
  let out = null;
  try { out = JSON.parse(r.stdout); } catch { /* reported below */ }
  if (r.status === 0 && out?.document) documentOk("inspect --document", out.document);
  else fail(`inspect --document: exit ${r.status}; stderr: ${(r.stderr ?? "").slice(-2000)}`);
}

/* A fact document for the fixture: the files collector walked it and, in strict mode (CI), the rules collector ran to
 * completion and analysed src/server.js. Strict mode is off by default because a heavily loaded machine can hit the
 * rules time limit even on this tiny project. */
function documentOk(what, doc) {
  const status = (name) => doc.collection?.find((c) => c.collector === name)?.status ?? "missing";
  const problems = [];
  if (doc.inspector_version !== pkg.version) problems.push(`inspector_version ${doc.inspector_version}`);
  if (status("files") !== "ok") problems.push(`files collector ${status("files")}`);
  if (status("rules") === "failed" || status("rules") === "missing") problems.push(`rules collector ${status("rules")}`);
  // T29-P1-C564: on every leg, the fixture's migrations/ replays in the bundled engine, so a platform where it can't
  // start or apply shows here (the fixture's root migrations/ is a plain set; no config is needed for a root folder)
  const replay = doc.catalog?.replay;
  if (doc.catalog?.source !== "migrations") problems.push(`catalog.source ${doc.catalog?.source}`);
  if (!(replay?.files >= 1) || replay?.applied !== replay?.files || replay?.outcome !== "applied") {
    problems.push(`catalog.replay ${JSON.stringify(replay ?? null)}`);
  }
  if (STRICT) {
    if (status("rules") !== "ok") problems.push(`rules collector ${status("rules")} (strict)`);
    if (!(doc.files?.analyzed >= 1)) problems.push(`files.analyzed ${doc.files?.analyzed} (strict)`);
  }
  if (problems.length) fail(`${what}: ${problems.join("; ")}`);
  else ok(`${what}: built the fixture's fact document locally (files ${status("files")}, rules ${status("rules")}, analyzed ${doc.files?.analyzed}, replay ${replay.applied} of ${replay.files} applied)`);
}

try {
  const fixture = makeFixture();
  versionCheck();
  await stdioCheck(fixture);
  documentCheck(fixture);
} catch (err) {
  fail(err.stack || err.message);
} finally {
  try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }
}
if (failures) { console.error(`${failures} smoke check(s) failed`); process.exit(1); }
console.log("smoke: all checks passed");
