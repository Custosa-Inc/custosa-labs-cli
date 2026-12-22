/* `custosa database` against a real server: a throwaway Postgres cluster on 127.0.0.1 and a socket of its own, which
   logs every statement. The role, the files, the checks, and every way it stops. The last tests run the real command in
   a real terminal. When initdb or pg_ctl is missing one test fails with the reason (test/postgres-required.mjs). */
import { test, after } from "node:test";
import { requirePostgres } from "./postgres-required.mjs";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { connect as dial, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { start } from "../lib/database.mjs";
import { preflightOnly } from "../lib/inspector/catalog.mjs";
import { readService } from "../lib/inspector/pgservice.mjs";
import { SHARED } from "../lib/shared.mjs";
import { DRIVER, HAS_PTY } from "./pty-driver.mjs";

const BIN = fileURLToPath(new URL("../bin/custosa.mjs", import.meta.url));
const ADMIN_PW = "admin:pw\\1";
const plain = (t) => t;
const cleanups = [];
after(async () => { for (const fn of cleanups.reverse()) { try { await fn(); } catch { /* best effort */ } } });

const freePort = () => new Promise((ok, no) => {
  const srv = createServer(); srv.on("error", no);
  srv.listen(0, "127.0.0.1", () => { const { port } = srv.address(); srv.close(() => ok(port)); });
});

const PG_ENV = { ...process.env, LC_ALL: "C", LANG: "C" };
async function startCluster() {
  const probe = spawnSync("initdb", ["--version"], { encoding: "utf8", env: PG_ENV });
  if (probe.error || probe.status !== 0) return { skip: "initdb is not on PATH, so no throwaway Postgres cluster can be made" };
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "fr4-pg-")));
  const socket = mkdtempSync("/tmp/fr4-"); // a socket's path must stay under about 100 characters
  cleanups.push(() => { rmSync(dir, { recursive: true, force: true }); rmSync(socket, { recursive: true, force: true }); });
  const data = join(dir, "data"), log = join(dir, "log");
  writeFileSync(join(dir, "pw"), `${ADMIN_PW}\n`, { mode: 0o600 });
  const init = spawnSync("initdb", ["-D", data, "-U", "postgres", "-A", "scram-sha-256", `--pwfile=${join(dir, "pw")}`, "-E", "UTF8", "--no-locale", "--no-sync"], { encoding: "utf8", env: PG_ENV });
  if (init.status !== 0) return { skip: `initdb failed: ${init.stderr.trim().slice(-300)}` };
  const port = await freePort();
  const control = (...args) => spawnSync("pg_ctl", ["-D", data, "-w", "-t", "30", ...args], { stdio: "ignore", env: PG_ENV }).status;
  const up = () => control("-l", log, "-o", `-p ${port} -c listen_addresses=127.0.0.1 -c unix_socket_directories='${socket}' -c fsync=off -c log_statement=all -c log_min_error_statement=error`, "start");
  const down = () => control("-m", "immediate", "stop");
  if (up() !== 0) return { skip: "pg_ctl could not start a temporary cluster" };
  cleanups.push(down);
  return { port, socket, log, up, down, hba: join(data, "pg_hba.conf") };
}

const cluster = await startCluster();
requirePostgres(cluster);
const skip = cluster.skip || false;

/* One statement or more as the superuser, on its own connection. */
async function admin(sql, database = "postgres") {
  const client = new pg.Client({ host: "127.0.0.1", port: cluster.port, user: "postgres", database, password: () => ADMIN_PW, ssl: false });
  client.on("error", () => {});
  await client.connect();
  try { return (await client.query(sql)).rows; } finally { await client.end(); }
}
const role = async () => (await admin("SELECT rolpassword, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_authid WHERE rolname = 'phisc_ro'"))[0] ?? null;
let made = 0;
/* A database of its own, with no phisc_ro on the server. */
async function database(name = `app${++made}`) {
  if (await role()) {
    for (const { datname } of await admin("SELECT datname FROM pg_database WHERE datallowconn")) await admin(`REVOKE ALL ON DATABASE "${datname.replace(/"/g, '""')}" FROM phisc_ro`);
    await admin("DROP ROLE phisc_ro");
  }
  await admin(`CREATE DATABASE "${name.replace(/"/g, '""')}"`);
  return name;
}

/* A pretend computer with a project, ~/app, whose person gives these answers. An answer that is a function runs then. */
function computer({ answers = ["yes"], env = {}, files = {} } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "fr4-home-")));
  const cwd = join(home, "app");
  mkdirSync(join(cwd, ".git"), { recursive: true });
  for (const [f, text] of Object.entries(files)) writeFileSync(join(home, f), text, { mode: 0o600 });
  const lines = [], asked = [];
  const ctx = {
    home, cwd, env: { PGPASSWORD: ADMIN_PW, ...env }, platform: process.platform, interactive: true,
    style: { bold: plain, dim: plain, green: plain, red: plain, yellow: plain },
    out: (l = "") => lines.push(l),
    answered: async (q, o = {}) => { asked.push({ q, hidden: o.hidden === true, before: lines.join("\n") }); const a = answers.shift(); return typeof a === "function" ? a() : a ?? null; },
  };
  const has = (f) => existsSync(join(home, f));
  return { ctx, home, cwd, asked, has, read: (f) => readFileSync(join(home, f), "utf8"), output: () => lines.join("\n") };
}
const go = (pc, dbname, extra = []) => start(["--dbname", dbname, "--user", "postgres", "--host", "127.0.0.1", "--port", String(cluster.port), ...extra], pc.ctx);
const noFiles = (pc) => assert.deepEqual([".pgpass", ".pg_service.conf", "app/.custosa"].filter(pc.has), []);

test("one yes makes the role, saves the entry, and the inspector accepts it", { skip }, async () => {
  const name = await database('my "odd": app\\1');
  const files = { ".pgpass": "other:5432:x:y:z", ".pg_service.conf": "# mine\n[other]\nhost=db.example.com" };
  const pc = computer({ files });
  const logged = statSync(cluster.log).size;
  assert.equal(await go(pc, name), 0, pc.output());

  assert.equal(pc.asked.length, 1, "one question");
  const [{ q, before }] = pc.asked;
  assert.match(q, /Make phisc_ro in "my "odd": app\\1" on PostgreSQL \d+.*, at 127\.0\.0\.1, port \d+\? Type yes/);
  assert.match(before, /a tunnel or port forward to a\n {4}remote or production database can look the same/);

  const r = await role();
  assert.deepEqual({ ...r, rolpassword: r.rolpassword.split("$")[0] },
    { rolpassword: "SCRAM-SHA-256", rolcanlogin: true, rolsuper: false, rolcreatedb: false, rolcreaterole: false, rolreplication: false, rolbypassrls: false });

  // the files: what was there is still there, first, and the new lines read back
  assert.ok(pc.read(".pgpass").startsWith("other:5432:x:y:z\n127.0.0.1:"));
  assert.ok(pc.read(".pg_service.conf").startsWith("# mine\n[other]\nhost=db.example.com\n[phisc_app]\n"));
  assert.equal(statSync(join(pc.home, ".pgpass")).mode & 0o777, 0o600);
  assert.deepEqual(JSON.parse(pc.read("app/.custosa/config.json")), { pg_service: "phisc_app" });
  const conn = readService("phisc_app", pc.ctx);
  assert.deepEqual([conn.host, conn.port, conn.dbname, conn.user, conn.password_source], ["127.0.0.1", cluster.port, name, "phisc_ro", "pgpass"]);
  assert.equal((await preflightOnly(conn)).status, "passed");

  // the password is in the password file and nowhere else, and the SQL shown is the SQL sent
  assert.match(conn.password, /^[\w-]{32}$/);
  const log = readFileSync(cluster.log, "utf8").slice(logged);
  for (const [where, text] of Object.entries({ output: pc.output(), log, entry: pc.read(".pg_service.conf") })) assert.ok(!text.includes(conn.password), `the password is in the ${where}`);
  assert.ok(!pc.output().includes(ADMIN_PW));
  const shown = before.split("\n").filter((l) => /^ {4}\S/.test(l) || /^ {6}NOSUPER/.test(l)).join("\n");
  const create = log.match(/statement: (CREATE ROLE[\s\S]*?;)\n/)[1].replace(/\n\t?/g, "\n");
  assert.ok(shown.replace(/\n +/g, "\n").includes(create.replace(/\n +/g, "\n")), "the CREATE ROLE sent was shown");
  assert.equal(create.match(/'(SCRAM[^']+)'/)[1], r.rolpassword);
  assert.match(pc.output(), /Done {2}This project reads/);
  assert.match(pc.output(), /To undo: DROP ROLE phisc_ro;/);

  // again: it stops at the entry, and nothing moves
  const again = { ...pc.ctx, out: () => {} };
  const was = [pc.read(".pgpass"), pc.read(".pg_service.conf")];
  assert.equal(await go({ ctx: again }, name), 1);
  assert.deepEqual([pc.read(".pgpass"), pc.read(".pg_service.conf")], was);
  assert.equal((await role()).rolpassword, r.rolpassword);
});

test("any answer but yes changes nothing", { skip }, async () => {
  const name = await database();
  for (const answer of [null, "", "y", "no", "yes please"]) {
    const pc = computer({ answers: [answer] });
    assert.equal(await go(pc, name), 1);
    assert.match(pc.output(), /You didn't say yes\.\n\nNothing was changed/);
    assert.equal(await role(), null);
    noFiles(pc);
  }
});

test("a role that exists is never changed", { skip }, async () => {
  const name = await database();
  await admin("CREATE ROLE phisc_ro LOGIN PASSWORD 'theirs' CREATEDB");
  const was = await role();
  for (const files of [{}, { ".pgpass": `127.0.0.1:${cluster.port}:elsewhere:phisc_ro:wrong\n` }]) {
    const pc = computer({ files });
    assert.equal(await go(pc, name), 1);
    assert.match(pc.output(), /never changes a role that exists/);
    assert.match(pc.output(), /No saved password for it works/);
    assert.equal(pc.asked.length, 0);
    assert.ok(!pc.has(".pg_service.conf"));
    assert.deepEqual(await role(), was);
  }
});

test("a second database on the server: the role's saved password is used and only the entry is added", { skip }, async () => {
  const first = await database(), second = `${first}_b`;
  await admin(`CREATE DATABASE ${second}`);
  const pc = computer({ answers: ["yes", "yes"] });
  assert.equal(await go(pc, first), 0, pc.output());
  const was = await role();
  const other = join(pc.home, "other");
  mkdirSync(join(other, ".git"), { recursive: true });
  pc.ctx.cwd = other;
  assert.equal(await go(pc, second), 0, pc.output());
  assert.match(pc.asked[1].q, /Add the entry for/);
  assert.deepEqual(await role(), was);
  const conn = readService("phisc_other", pc.ctx);
  assert.equal(conn.dbname, second);
  assert.equal(conn.password, readService("phisc_app", pc.ctx).password);
  assert.ok(!pc.output().includes(conn.password));
});

test("a password line that would be read first stops it before the question", { skip }, async () => {
  const name = await database();
  const pc = computer({ files: { ".pgpass": "*:*:*:*:everywhere\n" } });
  assert.equal(await go(pc, name), 1);
  assert.match(pc.output(), /already has a password that matches phisc_ro/);
  assert.ok(!pc.output().includes("everywhere"));
  assert.equal(await role(), null);
});

test("where every role can create in public, it says the role can write and leaves PUBLIC alone", { skip }, async () => {
  const name = await database();
  await admin("GRANT CREATE ON SCHEMA public TO PUBLIC; CREATE TABLE t (x int); GRANT INSERT ON t TO PUBLIC", name);
  const pc = computer();
  assert.equal(await go(pc, name), 1);
  assert.match(pc.asked[0].before, /every role can create in the public schema/);
  const out = pc.output();
  assert.match(out, /phisc_ro can still write, so it isn't read-only yet:/);
  assert.match(out, /schema public/);
  assert.match(out, /relation public\.t/);
  assert.match(out, /Not ready/);
  assert.doesNotMatch(out, /Done {2}/);
  assert.ok(out.includes(SHARED.database.pg14Steps.split("\n").map((l) => `    ${l}`).join("\n")));
  assert.equal((await admin("SELECT has_schema_privilege('public', 'public', 'CREATE') AS c", name))[0].c, true, "PUBLIC keeps its grant");
  // once the person runs the step, the saved entry passes
  await admin("REVOKE CREATE ON SCHEMA public FROM PUBLIC; REVOKE INSERT ON t FROM PUBLIC", name);
  assert.equal((await preflightOnly(readService("phisc_app", pc.ctx))).status, "passed");
});

test("a table every role can read is named", { skip }, async () => {
  const name = await database();
  await admin("CREATE TABLE notes (x int); GRANT SELECT ON notes TO PUBLIC", name);
  const pc = computer();
  await go(pc, name);
  assert.match(pc.output(), /can read rows here, through a grant every role has:\n {6}public\.notes/);
});

test("where not every role may connect, the grant is shown, run and undone by name", { skip }, async () => {
  const name = await database('closed "db"');
  await admin('REVOKE CONNECT ON DATABASE "closed ""db""" FROM PUBLIC');
  const pc = computer();
  assert.equal(await go(pc, name), 0, pc.output());
  assert.match(pc.asked[0].before, /GRANT CONNECT ON DATABASE "closed ""db""" TO phisc_ro;/);
  assert.match(pc.output(), /To undo: REVOKE CONNECT ON DATABASE "closed ""db""" FROM phisc_ro; DROP ROLE phisc_ro;/);
});

test("when the password can't be saved after all, it says where things stand and how to undo", { skip }, async () => {
  const name = await database();
  const pc = computer({ files: { ".pgpass": "" } });
  pc.ctx.answered = async () => { chmodSync(join(pc.home, ".pgpass"), 0o644); return "yes"; };
  assert.equal(await go(pc, name), 1);
  assert.match(pc.output(), /phisc_ro is in the database now, but its password is saved nowhere/);
  assert.match(pc.output(), /DROP ROLE phisc_ro;/);
  assert.equal(pc.read(".pgpass"), "");
  assert.ok(!pc.has(".pg_service.conf"));
  assert.ok(await role());
});

test("when only the entry can't be saved, it is printed to add by hand", { skip }, async () => {
  const name = await database();
  const pc = computer({ files: { ".pg_service.conf": "" } });
  pc.ctx.answered = async () => { writeFileSync(join(pc.home, ".pg_service.conf"), "[phisc_app]\nhost=localhost\n"); return "yes"; };
  assert.equal(await go(pc, name), 1);
  assert.match(pc.output(), /The password is saved\. Add this entry there yourself/);
  assert.match(pc.output(), /To undo the role: DROP ROLE phisc_ro;/);
  assert.equal(pc.read(".pg_service.conf"), "[phisc_app]\nhost=localhost\n");
});

test("a statement that fails rolls everything back", { skip }, async () => {
  const name = await database();
  await admin(`REVOKE CONNECT ON DATABASE ${name} FROM PUBLIC; DROP ROLE IF EXISTS maker; CREATE ROLE maker LOGIN CREATEROLE PASSWORD 'm'; GRANT CONNECT ON DATABASE ${name} TO maker WITH GRANT OPTION`);
  // the role statement works, then the grant fails: maker lost its own right while the question waited
  const pc = computer({ env: { PGPASSWORD: "m" }, answers: [async () => { await admin(`REVOKE CONNECT ON DATABASE ${name} FROM maker`); return "yes"; }] });
  assert.equal(await go(pc, name, ["--user", "maker"]), 1);
  assert.match(pc.output(), /The SQL failed, so nothing was changed: no privileges were granted/);
  assert.equal(await role(), null);
  noFiles(pc);
  // someone else makes the role while the question waits: theirs stays as it is
  const late = computer({ answers: [async () => { await admin("CREATE ROLE phisc_ro PASSWORD 'theirs'"); return "yes"; }] });
  assert.equal(await go(late, name), 1);
  assert.match(late.output(), /nothing was changed: role "phisc_ro" already exists/);
  assert.equal((await role()).rolcanlogin, false);
  noFiles(late);
});

test("a user who can't let the role connect is told before the question", { skip }, async () => {
  const name = await database();
  await admin(`REVOKE CONNECT ON DATABASE ${name} FROM PUBLIC; DROP ROLE IF EXISTS maker2; CREATE ROLE maker2 LOGIN CREATEROLE PASSWORD 'm'; GRANT CONNECT ON DATABASE ${name} TO maker2`);
  const pc = computer({ env: { PGPASSWORD: "m" } });
  assert.equal(await go(pc, name, ["--user", "maker2"]), 1);
  assert.match(pc.output(), /maker2 may not let phisc_ro in/);
  assert.equal(pc.asked.length, 0);
});

test("a user who can't create roles is told before the question", { skip }, async () => {
  const name = await database();
  await admin("DROP ROLE IF EXISTS plain_user; CREATE ROLE plain_user LOGIN PASSWORD 'p'");
  const pc = computer({ env: { PGPASSWORD: "p" } });
  assert.equal(await go(pc, name, ["--user", "plain_user"]), 1);
  assert.match(pc.output(), /plain_user may not create roles/);
  assert.equal(pc.asked.length, 0);
});

test("the admin password is asked for, hidden, when none is saved or the saved one is wrong", { skip }, async () => {
  const name = await database();
  const pc = computer({ env: { PGPASSWORD: "" }, answers: [ADMIN_PW, "yes"] });
  assert.equal(await go(pc, name), 0, pc.output());
  assert.deepEqual(pc.asked.map((a) => a.hidden), [true, false]);
  const wrong = computer({ env: { PGPASSWORD: "no" }, answers: ["also wrong"] });
  wrong.ctx.cwd = join(wrong.home, "app");
  assert.equal(await go(wrong, name), 1);
  assert.match(wrong.asked[0].q, /the saved one was refused/);
  assert.match(wrong.output(), /the server refused the sign-in/);
  assert.doesNotMatch(wrong.output(), /also wrong/);
});

test("a forwarded port is refused, though it answers on 127.0.0.1", { skip }, async () => {
  const name = await database();
  const relay = createServer((near) => { const far = dial(cluster.port, "127.0.0.1"); near.pipe(far).pipe(near); near.on("error", () => far.destroy()); far.on("error", () => near.destroy()); });
  await new Promise((ok) => relay.listen(0, "127.0.0.1", ok));
  try {
    const pc = computer();
    assert.equal(await start(["--dbname", name, "--user", "postgres", "--host", "127.0.0.1", "--port", String(relay.address().port)], pc.ctx), 1);
    assert.match(pc.output(), /something forwards this connection/);
    assert.equal(pc.asked.length, 0);
    assert.equal(await role(), null);
  } finally { relay.close(); }
});

test("through the server's own socket folder it works the same", { skip }, async () => {
  const name = await database();
  const pc = computer();
  assert.equal(await go(pc, name, ["--host", cluster.socket]), 0, pc.output());
  assert.equal(readService("phisc_app", pc.ctx).host, cluster.socket);
});

test("a server that lets the role in without its password: it says so", { skip }, async () => {
  const name = await database();
  const was = readFileSync(cluster.hba, "utf8");
  writeFileSync(cluster.hba, `host all phisc_ro 127.0.0.1/32 trust\n${was}`);
  await admin("SELECT pg_reload_conf()");
  try {
    const pc = computer();
    assert.equal(await go(pc, name), 0, pc.output());
    assert.match(pc.output(), /let phisc_ro in without asking for its password/);
  } finally { writeFileSync(cluster.hba, was); await admin("SELECT pg_reload_conf()"); }
});

test("a server that stops while the question waits: nothing changed, and no crash", { skip }, async () => {
  const name = await database();
  const pc = computer();
  pc.ctx.answered = async () => { cluster.down(); return "yes"; };
  try { assert.equal(await go(pc, name), 1); } finally { cluster.up(); }
  assert.match(pc.output(), /The SQL failed, so nothing was changed/);
  assert.equal(await role(), null);
  noFiles(pc);
});

/* ---------- the real command in a real terminal ---------- */

async function terminal(pc, name, steps) {
  const driver = join(pc.home, "driver.py");
  writeFileSync(driver, DRIVER);
  const argv = [process.execPath, BIN, "database", "--dbname", name, "--user", "postgres", "--host", "127.0.0.1", "--port", String(cluster.port)];
  const child = spawn("python3", [driver, JSON.stringify(steps), JSON.stringify(argv)], { cwd: pc.cwd, env: { PATH: process.env.PATH, HOME: pc.home, NO_COLOR: "1", CI: "true" } });
  let text = "";
  child.stdout.on("data", (d) => { text += d; });
  await new Promise((ok) => child.on("close", ok));
  assert.doesNotMatch(text, /MISSING/, text);
  return text;
}
const pty = { skip: skip || (!HAS_PTY && "needs python3 with pty") };

test("in a terminal: a hidden password, one yes, done", pty, async () => {
  const name = await database();
  const pc = computer();
  const text = await terminal(pc, name, [["Password for postgres", `${ADMIN_PW}\r`], ["Type yes to go ahead", "yes\r"]]);
  assert.match(text, /EXIT 0/, text);
  assert.match(text, /Done {2}This project reads/);
  assert.ok(!text.includes(ADMIN_PW), "the typed password isn't shown");
  assert.ok(!text.includes(readService("phisc_app", { env: {}, home: pc.home }).password));
});

test("in a terminal: Ctrl-C at either question changes nothing and exits 1", pty, async () => {
  const name = await database();
  for (const steps of [[["Password for postgres", "\x03"]], [["Password for postgres", `${ADMIN_PW}\r`], ["Type yes to go ahead", "\x03"]]]) {
    const pc = computer();
    const text = await terminal(pc, name, steps);
    assert.match(text, /EXIT 1/, text);
    assert.match(text, /Nothing was changed/);
    assert.equal(await role(), null);
    noFiles(pc);
  }
});
