/* `custosa database`, everything that needs no database: which targets it takes, who may run it, what a dry run prints,
   the files it checks before it asks, and what it says when the last answer from the server never comes. The runs
   against a real server are in t29-fr4-local-role-pg.test.mjs. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { appendTo, makeRole, parseDatabase, passLine, roleSql, scramVerifier, serverProblem, start, targetFor } from "../lib/database.mjs";
import { markKey, targetFingerprint, writeEnvironment } from "../lib/inspector/environment.mjs";
import { matchPassword } from "../lib/inspector/pgservice.mjs";
import { SHARED } from "../lib/shared.mjs";
import { main } from "../lib/setup.mjs";

const BIN = fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url));
const plain = (t) => t;

/* A pretend computer with a project, ~/app. Any lookup or question fails the test unless it is expected. */
function computer({ env = {}, interactive = true, files = {} } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "fr4-")));
  const cwd = join(home, "app");
  mkdirSync(join(cwd, ".git"), { recursive: true });
  for (const [f, text] of Object.entries(files)) writeFileSync(join(home, f), text, { mode: 0o600 });
  const lines = [], touched = [];
  const ctx = {
    home, cwd, env, platform: process.platform, interactive,
    style: { bold: plain, dim: plain, green: plain, red: plain, yellow: plain },
    out: (l = "") => lines.push(l),
    answered: async (q) => { touched.push(`asked: ${q}`); return null; },
    lookup: async (host) => { touched.push(`lookup: ${host}`); return []; },
  };
  return { ctx, home, cwd, touched, output: () => lines.join("\n") };
}
const unchanged = (pc) => {
  assert.deepEqual(["app/.custosa", ".custosa-x"].filter((f) => existsSync(join(pc.home, f))), []);
  assert.deepEqual(pc.touched, [], "nothing was looked up or asked");
};

test("arguments: a value for each option, one connection string, and never --yes", () => {
  assert.deepEqual(parseDatabase(["--dbname=a", "--host", "::1", "--port", "1", "--user=u", "--dry-run"]),
    { dryRun: true, help: false, dbname: "a", host: "::1", port: "1", user: "u" });
  assert.throws(() => parseDatabase(["--dbname", "a", "--yes"]), /a person says yes in the terminal/);
  assert.throws(() => parseDatabase(["-y"]), /a person says yes in the terminal/);
  assert.throws(() => parseDatabase(["--dbname"]), /--dbname needs a value/);
  assert.throws(() => parseDatabase(["--host="]), /--host needs a value/);
  assert.throws(() => parseDatabase(["postgres://localhost/a", "--host", "x"]), /not both/);
  assert.throws(() => parseDatabase(["--password=hunter2"]), (e) => /Unknown option "--password"/.test(e.message) && !e.message.includes("hunter2"));
});

/* Every way to name another computer, or something that only looks local. */
const REMOTE_HOSTS = ["db.example.com", "10.0.0.5", "localhost.example.com", "127.0.0.1.example.com", "app.localhost", "localhost.",
  "0.0.0.0", "::", "0", "127.1", "2130706433", "0x7f000001", "::ffff:10.0.0.5", "localhost,db.example.com", "127.0.0.1,10.0.0.5", "@abstract", "tmp", "."];
const remote = {
  "--host": (h) => ({ args: ["--dbname", "a", "--host", h] }),
  PGHOST: (h) => ({ args: ["--dbname", "a"], env: { PGHOST: h } }),
  "a service entry": (h) => ({ args: ["--dbname", "a"], env: { PGSERVICE: "s" }, files: { ".pg_service.conf": `[s]\nhost=${h}\n` } }),
  "a service entry under --host localhost": (h) => ({ args: ["--dbname", "a", "--host", "localhost"], env: { PGSERVICE: "s" }, files: { ".pg_service.conf": `[s]\nhost=${h}\n` } }),
  "a connection string": (h) => ({ args: [`postgres://u@${h.includes(":") ? `[${h}]` : h}:5432/a`] }),
};
for (const [how, make] of Object.entries(remote)) {
  test(`another computer named by ${how} is refused, with a dry run too, before anything is looked up`, async () => {
    for (const host of REMOTE_HOSTS) for (const dry of [[], ["--dry-run"]]) {
      const { args, env, files } = make(host);
      const pc = computer({ env, files });
      assert.equal(await start([...args, ...dry], pc.ctx), 1, `${host}: ${pc.output()}`);
      assert.match(pc.output(), /Nothing was changed\./);
      assert.doesNotMatch(pc.output(), /CREATE ROLE/);
      unchanged(pc);
    }
  });
}

test("hostaddr, extra connection string parts and bad ports are refused", async () => {
  for (const [args, env = {}, files = {}] of [
    [["--dbname", "a"], { PGHOSTADDR: "10.0.0.5" }],
    [["--dbname", "a", "--host", "localhost"], { PGHOSTADDR: "127.0.0.1" }],
    [["--dbname", "a"], { PGSERVICE: "s" }, { ".pg_service.conf": "[s]\nhost=localhost\nhostaddr=10.0.0.5\n" }],
    [["--dbname", "a"], { PGSERVICE: "gone" }],
    [["postgres://u@localhost/a?host=db.example.com"]],
    [["postgres://u@localhost/a?hostaddr=10.0.0.5"]],
    [["postgres://u@localhost/a?options=-c%20x"]],
    [["postgres://u@localhost:5432,db.example.com:5432/a"]],
    [["https://localhost/a"]],
    [["host=localhost dbname=a"]],
    [["--dbname", "a", "--port", "5432,5433"]],
    [["--dbname", "a", "--port", "0"]],
    [["--dbname", "a"], { PGPORT: "70000" }],
    [["--dbname", "a\nb"]],
    [["--dbname", "a "]],
    // the certificate path is written into the entry, so a line break in it would add a line of its own
    [["--dbname", "a"], { PGSSLMODE: "require", PGSSLROOTCERT: "/ca\nhostaddr=10.0.0.5" }],
    [["--dbname", "a"], { PGSSLMODE: "require", PGSSLROOTCERT: "/ca.pem " }],
    [[]],
  ]) {
    const pc = computer({ env, files });
    assert.equal(await start([...args, "--dry-run"], pc.ctx), 1, `${args}: ${pc.output()}`);
    unchanged(pc);
  }
});

test("a password in the connection string is refused and never printed", async () => {
  const pc = computer();
  assert.equal(await start(["postgres://u:hunter2@localhost/a"], pc.ctx), 1);
  assert.match(pc.output(), /holds a password\. Leave it out/);
  assert.doesNotMatch(pc.output(), /hunter2/);
});

test("the local targets it takes, by option, connection string, service entry and PG variables", () => {
  const { ctx } = computer({ files: { ".pgpass": "localhost:5433:a b:me:from-file\n" } });
  const t = (args, env = {}) => { const c = targetFor(parseDatabase(args), { ...ctx, env }); return [c.host, c.port, c.dbname, c.user]; };
  assert.deepEqual(t(["--dbname", "a", "--user", "me"]), ["localhost", 5432, "a", "me"]);
  assert.deepEqual(t(["postgres://me@[::1]:5433/a%20b"]), ["::1", 5433, "a b", "me"]);
  assert.deepEqual(t(["postgres://me@%2Ftmp/a"]), ["/tmp", 5432, "a", "me"]);
  assert.deepEqual(t([], { PGHOST: "127.0.0.1", PGPORT: "6000", PGDATABASE: "d", PGUSER: "p" }), ["127.0.0.1", 6000, "d", "p"]);
  assert.deepEqual(t(["--host", "localhost", "--dbname", "a", "--user", "me"], { PGHOST: "db.example.com" }), ["localhost", 5432, "a", "me"]);
  const conn = targetFor(parseDatabase(["--dbname", "a b", "--port", "5433", "--user", "me"]), ctx);
  assert.equal(conn.password, "from-file");
  assert.doesNotMatch(JSON.stringify(conn) + JSON.stringify({ ...conn }), /from-file/);
});

test("without a person at a terminal it refuses, changes nothing and exits 1", async () => {
  for (const pc of [computer({ interactive: false }), computer({ env: { CLAUDECODE: "1" } }), computer({ env: { GEMINI_CLI: "1" } }), computer({ env: { AI_AGENT: "x" } })]) {
    assert.equal(await start(["--dbname", "a"], pc.ctx), 1);
    assert.match(pc.output(), /needs a person's yes/);
    unchanged(pc);
  }
  const pc = computer();
  assert.equal(await start(["--dbname", "a", "--yes"], pc.ctx), 2);
  unchanged(pc);
  // the real command, its output in a pipe
  const { CLAUDECODE, AI_AGENT, ...env } = process.env;
  const r = spawnSync(process.execPath, [BIN, "database", "--dbname", "a"], { cwd: pc.cwd, env: { ...env, HOME: pc.home }, encoding: "utf8" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /isn't a terminal with a person at it/);
});

test("a dry run prints the SQL and the file changes, and touches nothing", async () => {
  const pc = computer();
  assert.equal(await start(["--dbname", 'my "odd" app', "--user", "me", "--dry-run"], { ...pc.ctx, interactive: false }), 0, pc.output());
  const out = pc.output();
  assert.match(out, /^ {4}BEGIN;$/m);
  assert.match(out, /^ {4}CREATE ROLE phisc_ro LOGIN PASSWORD '/m);
  assert.ok(out.includes("NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n    COMMIT;"));
  assert.ok(out.includes('GRANT CONNECT ON DATABASE "my ""odd"" app" TO phisc_ro;'));
  assert.ok(out.includes("[phisc_app]\n    host=localhost\n    port=5432\n    dbname=my \"odd\" app\n    user=phisc_ro"), out);
  assert.ok(out.includes('localhost:5432:my "odd" app:phisc_ro:<a random password, never shown>'));
  assert.ok(out.includes('{"pg_service":"phisc_app"}'));
  assert.ok(!out.includes("\u2014"), "no em dash");
  assert.deepEqual([".pgpass", ".pg_service.conf"].filter((f) => existsSync(join(pc.home, f))), []);
  unchanged(pc);
});

test("the files are checked before anything is asked or connected to", async () => {
  const cases = [
    [/~\/\.pgpass can be read by other users.*chmod 600/, (h) => { writeFileSync(join(h, ".pgpass"), "x\n"); chmodSync(join(h, ".pgpass"), 0o644); }],
    [/~\/\.pgpass is a symbolic link/, (h) => { writeFileSync(join(h, "real"), "", { mode: 0o600 }); symlinkSync(join(h, "real"), join(h, ".pgpass")); }],
    [/~\/\.pgpass isn't a regular file/, (h) => mkdirSync(join(h, ".pgpass"))],
    [/~\/\.pg_service\.conf is a symbolic link/, (h) => { writeFileSync(join(h, "real"), ""); symlinkSync(join(h, "real"), join(h, ".pg_service.conf")); }],
    [/~\/\.pg_service\.conf can't be written/, (h) => writeFileSync(join(h, ".pg_service.conf"), "", { mode: 0o400 })],
    [/The \[phisc_app\] entry is already in ~\/\.pg_service\.conf/, (h) => writeFileSync(join(h, ".pg_service.conf"), "[phisc_app]\nhost=localhost\n")],
    [/The \[phisc_app\] entry is already in/, (h) => writeFileSync(join(h, ".pg_service.conf"), "[phisc_app]\nbroken line\n")],
  ];
  for (const [why, prepare] of cases) {
    const pc = computer();
    prepare(pc.home);
    assert.equal(await start(["--dbname", "a"], pc.ctx), 1, String(why));
    assert.match(pc.output(), why);
    unchanged(pc);
  }
  const away = computer({ env: { PGPASSFILE: "relative" } });
  assert.equal(await start(["--dbname", "a"], away.ctx), 1);
  assert.match(away.output(), /PGPASSFILE must be an absolute path/);
});

test("outside a project it refuses, since the entry belongs to one", async () => {
  const pc = computer();
  assert.equal(await start(["--dbname", "a"], { ...pc.ctx, cwd: pc.home }), 1);
  assert.match(pc.output(), /Run this in your project's folder/);
});

test("a database marked production or staging is refused, however its address is written", async () => {
  for (const [mark, host, exit] of [["production", "localhost", 1], ["staging", "127.0.0.1", 1], ["development", "localhost", 0], ["unknown", "localhost", 0]]) {
    const pc = computer({ env: {} });
    const configDir = join(pc.home, "cfg");
    mkdirSync(configDir, { mode: 0o700 });
    pc.ctx.env.CUSTOSA_CONFIG_DIR = configDir;
    writeEnvironment(mark, { configDir, key: markKey(targetFingerprint({ host, port: 5432, dbname: "a" }), pc.cwd) });
    assert.equal(await start(["--dbname", "a", "--host", "::1", "--dry-run"], pc.ctx), exit, `${mark}: ${pc.output()}`);
    if (exit) assert.match(pc.output(), new RegExp(`is marked ${mark}`));
  }
  // marks that can't be read are never taken for no mark
  const pc = computer({ env: {} });
  mkdirSync(join(pc.home, "cfg"), { mode: 0o700 });
  pc.ctx.env.CUSTOSA_CONFIG_DIR = join(pc.home, "cfg");
  writeFileSync(join(pc.home, "cfg", "environment.json"), "{}", { mode: 0o600 });
  assert.equal(await start(["--dbname", "a", "--dry-run"], pc.ctx), 1);
  assert.match(pc.output(), /marks can't be read/);
});

test("localhost that leads elsewhere is refused before connecting", async () => {
  const pc = computer();
  pc.ctx.lookup = async () => [{ address: "127.0.0.1", family: 4 }, { address: "10.0.0.5", family: 4 }];
  assert.equal(await start(["--dbname", "a"], pc.ctx), 1);
  assert.match(pc.output(), /localhost doesn't lead to this computer/);
});

test("the server's end: only this computer, at this port, seeing this very connection", () => {
  const tcp = { host: "localhost", port: 5432 }, unix = { host: "/tmp", port: 5432 };
  const socket = { remoteAddress: "127.0.0.1", localPort: 50000 };
  const row = { server_addr: "127.0.0.1", server_port: 5432, client_port: 50000 };
  assert.equal(serverProblem(row, tcp, socket), null);
  assert.equal(serverProblem({ ...row, server_addr: "::1" }, tcp, { ...socket, remoteAddress: "::1" }), null);
  assert.equal(serverProblem({ server_addr: null, server_port: null, client_port: null }, unix, {}), null);
  assert.match(serverProblem({ ...row, server_addr: "172.17.0.2" }, tcp, socket), /its own address as 172\.17\.0\.2.*container.*tunnel/);
  assert.match(serverProblem({ ...row, server_port: 5433 }, tcp, socket), /forwards this connection/);
  assert.match(serverProblem({ ...row, client_port: 50001 }, tcp, socket), /forwards this connection/);
  assert.match(serverProblem({ ...row, server_addr: null }, tcp, socket), /a socket/);
  assert.match(serverProblem(row, tcp, { remoteAddress: "10.0.0.5", localPort: 50000 }), /doesn't end on this computer/);
  assert.match(serverProblem(row, tcp, {}), /doesn't end on this computer/);
  assert.match(serverProblem(row, unix, {}), /something forwards it/);
});

test("the SQL is shared.json's role with a SCRAM verifier, in one transaction", () => {
  // RFC 7677's example: password pencil, this salt, 4096 rounds; its proofs follow from these two keys
  const verifier = scramVerifier("pencil", Buffer.from("W22ZaJ0SNY7soEsUEjb6gQ==", "base64"));
  assert.equal(verifier, "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=");
  const sql = roleSql({ verifier, dbname: "a", grant: false });
  assert.equal(sql[0], "BEGIN;");
  assert.equal(sql.at(-1), "COMMIT;");
  assert.ok(sql.includes(SHARED.database.role.replace("YOUR_PASSWORD", verifier)));
  assert.doesNotMatch(sql.join("\n"), /PUBLIC|REVOKE|ALTER|DROP/);
  assert.notEqual(scramVerifier("pencil"), scramVerifier("pencil"), "a fresh salt each time");
});

test("password file lines escape : and \\, and read back for that database only", () => {
  for (const [host, dbname] of [["localhost", "a:b\\c"], ["::1", "a"], ["localhost", "*"], ["/tmp", 'q "x" y']]) {
    const conn = { host, port: 5432, dbname };
    const line = passLine(conn, "pw-_1");
    assert.equal(matchPassword(line, { ...conn, user: "phisc_ro" }), "pw-_1", line);
    assert.equal(matchPassword(line, { ...conn, dbname: "other", user: "phisc_ro" }), undefined, line);
  }
});

test("appendTo adds at the end, keeps every byte, makes the file 0600 and follows no link", () => {
  const { home } = computer();
  const file = join(home, "f");
  writeFileSync(file, Buffer.from([0x23, 0xff, 0x0d, 0x0a, 0x61]), { mode: 0o640 });
  appendTo(file, "new");
  assert.deepEqual(readFileSync(file), Buffer.concat([Buffer.from([0x23, 0xff, 0x0d, 0x0a, 0x61]), Buffer.from("\nnew\n")]));
  assert.equal(statSync(file).mode & 0o777, 0o640);
  assert.throws(() => appendTo(file, "x", { secret: true }), /read by other users/);
  assert.throws(() => appendTo(file, "x", { taken: (t) => t.includes("new") }), /such an entry/);
  appendTo(join(home, "g"), "one", { secret: true });
  assert.equal(statSync(join(home, "g")).mode & 0o777, 0o600);
  symlinkSync(file, join(home, "l"));
  assert.throws(() => appendTo(join(home, "l"), "x"));
  assert.doesNotMatch(readFileSync(file, "latin1"), /x/);
});

test("when the answer to COMMIT never comes it says so, with how to look and how to undo", async () => {
  const plan = { conn: { dbname: "a" }, grant: false };
  const at = (statement, error) => ({ on() {}, query: async (q) => { if (q === statement) throw error; return { command: q.replace(";", "") }; } });
  const run = async (client) => { const pc = computer(); return [await makeRole(client, roleSql({ verifier: "v", dbname: "a", grant: false }), plan, pc.ctx), pc.output()]; };
  for (const error of [new Error("Connection terminated unexpectedly"), Object.assign(new Error("x"), { code: "ECONNRESET" }), Object.assign(new Error("x"), { code: "57P02" }), new Error("Query read timeout")]) {
    const [made, out] = await run(at("COMMIT;", error));
    assert.equal(made, null);
    assert.match(out, /can't tell whether phisc_ro was made/);
    assert.match(out, /DROP ROLE phisc_ro;/);
  }
  const [made, out] = await run(at("BEGIN;", new Error("Connection terminated unexpectedly")));
  assert.equal(made, false);
  assert.match(out, /nothing was changed/);
  assert.equal((await run({ on() {}, query: async (q) => ({ command: q === "COMMIT;" ? "ROLLBACK" : "x" }) }))[0], false);
});

test("setup still runs no SQL, and names the command", async () => {
  const pc = computer();
  await main("setup", { yes: true }, { ...pc.ctx, interactive: false, dryRun: true, which: () => "/x/custosa", self: ["custosa"], platform: "darwin",
    run: () => ({ status: 0, stdout: `${JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version}\n` }) });
  assert.match(pc.output(), /custosa database --dbname <name>/);
  assert.match(pc.output(), /Setup runs no SQL\./);
});
