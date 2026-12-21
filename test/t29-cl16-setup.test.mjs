/* The CLI's own settings and what setup and login do with them: the README documents the evaluator address and the
   config folder; `custosa login` works against an evaluator on this computer, whose sign-in page is plain http on the
   evaluator's own address, and nowhere else over http; the token saved there never leaves that address; and
   `custosa setup --dry-run` shows the SQL and the sign-in step, changing nothing and contacting nothing. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { main } from "../lib/setup.mjs";
import { deviceLogin, readToken, verificationAddressOk, writeToken } from "../lib/inspector/auth.mjs";
import { DEFAULT_EVALUATOR_URL } from "../lib/inspector/client.mjs";
import { SHARED } from "../lib/shared.mjs";
import { VERSION } from "../lib/version.mjs";
import { stub } from "./stub-evaluator.mjs";

const BIN = fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url));
const TOKEN = `phisc_${"Q".repeat(43)}`;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const plain = (t) => t;

/* ---------- the README ---------- */

test("the README documents the evaluator address and the config folder", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const section = readme.split("\n## Settings\n")[1]?.split("\n## ")[0]?.replace(/\s+/g, " ");
  assert.ok(section, "README has a Settings section");
  for (const text of ["`CUSTOSA_EVALUATOR_URL`", `\`${DEFAULT_EVALUATOR_URL}\``, "`evaluator.json`", "`CUSTOSA_CONFIG_DIR`", "`~/.config/custosa`",
    "`localhost`", "`127.0.0.1`", "`::1`"]) {
    assert.ok(section.includes(text), `Settings names ${text}`);
  }
});

/* ---------- login against an evaluator on this computer ---------- */

const start = (origin, extra = {}) => ({ device_code: "devcode_ABCDEFGHIJKLMNOP", user_code: "WDJB-MJHT", verification_uri: `${origin}/device`,
  verification_uri_complete: `${origin}/device?user_code=WDJB-MJHT`, expires_in: 600, interval: 1, ...extra });
/* an evaluator on 127.0.0.1 whose sign-in page is its own /device, as evaluator_api.md section 3 has it */
async function local() {
  const s = await stub((call) => (call.url === "/v1/device/start" ? { status: 200, json: start(s.url) }
    : call.url === "/v1/device/poll" ? { status: 200, json: { access_token: TOKEN, token_type: "Bearer" } } : { status: 200, json: {} }));
  return s;
}
const custosa = (args, env) => new Promise((ok) => {
  execFile(process.execPath, [BIN, ...args], { env: { ...process.env, ...env }, timeout: 30_000 },
    (error, stdout, stderr) => ok({ code: error ? error.code : 0, stdout, stderr }));
});

test("custosa login signs in to an evaluator on this computer, and logout sends the token back to it only", async () => {
  const s = await local(), other = await local();
  const configDir = temp("cl16-login-");
  try {
    const env = { CUSTOSA_CONFIG_DIR: configDir };
    const r = await custosa(["login"], { ...env, CUSTOSA_EVALUATOR_URL: s.url });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.ok(r.stdout.includes(`Open ${s.url}/device in a browser`), r.stdout);
    assert.ok(!(r.stdout + r.stderr).includes(TOKEN));
    assert.deepEqual(readToken({ configDir }), { token: TOKEN, host: s.url });
    // another evaluator configured since, on this computer too: the token still goes only where it came from
    const out = await custosa(["logout"], { ...env, CUSTOSA_EVALUATOR_URL: other.url });
    assert.equal(out.code, 0, out.stderr);
    assert.deepEqual(other.calls, []);
    assert.deepEqual([s.calls.at(-1).url, s.calls.at(-1).headers.authorization], ["/v1/token/revoke", `Bearer ${TOKEN}`]);
  } finally { await s.close(); await other.close(); }
});

test("login takes each name for this computer, and saves the token for that address", async () => {
  for (const origin of ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"]) {
    const configDir = join(temp("cl16-names-"), "c");
    const lines = [];
    const code = await deviceLogin({ baseUrl: origin, configDir, out: (l) => lines.push(l), sleep: async () => {},
      post: async (base, path) => ({ status: 200, body: path === "/v1/device/start" ? start(origin) : { access_token: TOKEN, token_type: "Bearer" } }) });
    assert.equal(code, 0, `${origin}: ${lines.at(-1)}`);
    assert.deepEqual(readToken({ configDir }), { token: TOKEN, host: origin });
  }
});

test("a plain http sign-in page is refused anywhere but the local evaluator's own address", () => {
  const LOCAL = "http://127.0.0.1:8080";
  for (const [page, evaluator] of [
    ["http://127.0.0.1:9090/device", LOCAL], // another program on this computer
    ["http://localhost:8080/device", LOCAL],
    ["http://auth.custosa.com/device", LOCAL],
    ["http://127.0.0.1.evil.example/device", LOCAL],
    ["http://u:p@127.0.0.1:8080/device", LOCAL],
    ["ftp://127.0.0.1:8080/device", LOCAL],
    ["http://127.0.0.1:8080/dev\u202eice", LOCAL],
    ["http://127.0.0.1:8080/device", DEFAULT_EVALUATOR_URL],
    ["http://evaluator.custosa.com/device", DEFAULT_EVALUATOR_URL],
    ["http://127.0.0.1:8443/device", "https://127.0.0.1:8443"],
    ["http://evaluator.example.test/device", "http://evaluator.example.test"], // never an evaluator address either
  ]) assert.equal(verificationAddressOk(page, evaluator), false, `${page} for ${evaluator}`);
});

test("custosa login still refuses plain http to another computer, and saves nothing", async () => {
  for (const url of ["http://evaluator.example.test", "http://10.0.0.5:8080", "http://localhost.example.test"]) {
    const configDir = temp("cl16-http-");
    const r = await custosa(["login"], { CUSTOSA_CONFIG_DIR: configDir, CUSTOSA_EVALUATOR_URL: url });
    assert.equal(r.code, 1);
    assert.match(r.stderr, /isn't one the inspector accepts/);
    assert.deepEqual(readdirSync(configDir), []);
  }
});

/* ---------- setup --dry-run ---------- */

/* A pretend computer with Cursor on it and a project that names no database entry yet. */
function computer({ interactive = true, service = null } = {}) {
  const home = temp("cl16-dry-");
  const cwd = join(home, "work", "app");
  mkdirSync(join(cwd, ".git"), { recursive: true });
  mkdirSync(join(home, ".cursor"));
  if (service) writeFileSync(join(home, ".pg_service.conf"), service);
  const lines = [], calls = [], asked = [];
  const ask = (answer) => async (q) => { asked.push(q); return answer; };
  const ctx = {
    home, cwd, platform: "darwin", env: {}, self: ["custosa"], interactive, dryRun: true,
    style: { bold: plain, dim: plain, green: plain, red: plain, yellow: plain },
    which: (c) => (c === "custosa" ? "/usr/local/bin/custosa" : null),
    run: (cmd, args) => { calls.push([cmd, ...args].join(" ")); return { status: 0, stdout: `${VERSION}\n` }; },
    out: (l = "") => lines.push(l), ask: ask(true), input: ask(""), choose: ask(null),
  };
  const files = () => readdirSync(home, { recursive: true }).sort();
  return { home, ctx, calls, asked, files, output: () => lines.join("\n") };
}
async function dryRun(pc, options = {}) {
  const before = pc.files();
  assert.equal(await main("setup", options, pc.ctx), 0, pc.output());
  assert.deepEqual(pc.files(), before, "a dry run writes nothing");
  assert.deepEqual(pc.calls, ["custosa --version"], "a dry run starts no sign-in");
  assert.deepEqual(pc.asked, [], "a dry run asks nothing");
  return pc.output();
}

test("setup --dry-run prints the SQL a real run prints, for this project's entry", async () => {
  const out = await dryRun(computer());
  assert.match(out, /Cursor\s+would be added/);
  const DB = SHARED.database;
  for (const key of ["role", "supabaseBuckets", "pg14Steps", "readCheck", "largeObjectCheck", "writeCheck", "pgpass"]) {
    assert.ok(out.includes(DB[key].split("\n").map((l) => `    ${l}`).join("\n")), `prints ${key}`);
  }
  assert.match(out, /^ {4}\[phisc_app\]$/m);
  assert.match(out, /Setup runs no SQL\./);
});

test("setup --dry-run prints one line for a database entry that is already there", async () => {
  const out = await dryRun(computer({ service: "[phisc_app]\nhost=localhost\nuser=phisc_ro\n" }));
  assert.match(out, /Your database {2}The \[phisc_app\] entry is in ~\/\.pg_service\.conf\./);
  assert.doesNotMatch(out, /CREATE ROLE/);
});

test("setup --dry-run says what the sign-in step would do, after the SQL", async () => {
  const asks = await dryRun(computer());
  assert.match(asks, /Sign-in would ask you, then run custosa login \(a code to enter in your browser\)/);
  assert.ok(asks.indexOf("Sign-in would") > asks.indexOf("CREATE ROLE"));
  assert.match(await dryRun(computer(), { yes: true }), /Sign-in would run custosa login \(a code to enter in your browser\)/);
  // without a terminal a real run only says how
  assert.match(await dryRun(computer({ interactive: false })), /Sign in {2}Run custosa login in a terminal/);

  const signedIn = computer();
  writeToken(TOKEN, { configDir: join(signedIn.home, ".config", "custosa"), host: new URL(DEFAULT_EVALUATOR_URL).origin });
  const out = await dryRun(signedIn);
  assert.match(out, /Signed in on this computer already\./);
  assert.ok(!out.includes(TOKEN));
});

test("setup --dry-run with no assistant found says what the sign-in step would do too", async () => {
  const pc = computer();
  rmSync(join(pc.home, ".cursor"), { recursive: true });
  const out = await dryRun(pc);
  assert.match(out, /Sign-in would ask you, then run custosa login/);
  assert.equal(existsSync(join(pc.home, ".config")), false);
});
