/* `custosa database`: makes the read-only role (phisc_ro) on a database on this computer and saves its connection entry,
   after one yes typed by a person at a terminal. Setup prints the same SQL and runs none.

   Local only. The host must be a loopback address, localhost or a socket folder, whichever way it was given: an option,
   a connection string, a service entry (PGSERVICE) or PGHOST. The connection is then checked from both ends: the server
   must give its own address as this computer's, at the port that was asked for, and must see this very connection (the
   same client port), which one forwarded by an ssh tunnel or a proxy is not. A forward into a socket at the far end
   still looks local, so the consent text names the server and says so.

   The password is made here and never leaves in the clear: the server gets a SCRAM verifier, so its log and its errors
   can't hold the password, and only the password file does. Nothing prints it.

   An existing role is never changed. When another project's password for phisc_ro is saved for the same server and
   works here, only the entry is offered. */
import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { accessSync, closeSync, constants, fstatSync, fsyncSync, ftruncateSync, lstatSync, openSync, readFileSync, writeSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { BINDING_ENV, BINDING_PATH, bindingFor, projectServiceName, writeBinding } from "./inspector/binding.mjs";
import { clientFor, isLoopbackHost, preflightOnly, reasonFor, tlsOptions } from "./inspector/catalog.mjs";
import { markKey, projectEntry, readEnvironment, targetFingerprint } from "./inspector/environment.mjs";
import { PgServiceError, REQUIRED_USER, SSL_MODES, TLS_MODES, matchPassword, parseServiceEntry, passHost, readPassFile, readService, readServiceFile, splitPassFields } from "./inspector/pgservice.mjs";
import { configDir, hasEntry, projectDir, serviceFile } from "./setup.mjs";
import { SHARED } from "./shared.mjs";
import { tilde } from "./version.mjs";

const DB = SHARED.database;
const DROP = `DROP ROLE ${REQUIRED_USER};`;
const BY_HAND = "custosa setup prints the SQL to run yourself";

const usage = `Usage: custosa database --dbname <name> [options]
       custosa database postgres://<user>@localhost:5432/<name> [--dry-run]

Makes phisc_ro, the read-only role the inspector reads your database catalog with, on a database on this computer. It
shows the SQL and the files it will change, asks you once in this terminal, then saves the connection entry for the
project in this folder.

  --dbname <name>    The database
  --host <host>      localhost (the default), a loopback address or a socket folder. No other host is accepted
  --port <port>      5432 by default
  --user <user>      A user who can create roles; your own user name by default
  --dry-run          Print the SQL and the file changes. Connects to nothing, changes nothing
  --help, -h         Show this help

Without an option, PGSERVICE, PGHOST, PGPORT, PGDATABASE and PGUSER are used, as psql does. The user's password comes from
PGPASSWORD or your password file, or is asked for here. Never put it in the command.`;

/* Why the command stopped before it changed anything. */
class Refusal extends Error {}
const refuse = (why) => { throw new Refusal(why); };

const VALUES = ["--dbname", "--host", "--port", "--user"];
export function parseDatabase(argv) {
  const options = { dryRun: false, help: false };
  const args = [...argv];
  while (args.length) {
    const arg = args.shift();
    const name = VALUES.find((v) => arg === v || arg.startsWith(`${v}=`));
    if (name) {
      const value = arg === name ? args.shift() : arg.slice(name.length + 1);
      if (!value) throw new Error(`${name} needs a value.`);
      options[name.slice(2)] = value;
    } else if (arg === "--dry-run") options.dryRun = true;
    else if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--yes" || arg === "-y") throw new Error("--yes isn't taken here: a person says yes in the terminal, after reading the SQL.");
    // never echoed: a connection string can hold a password
    else if (!arg.startsWith("-") && options.url === undefined) options.url = arg;
    else throw new Error(arg.startsWith("-") ? `Unknown option "${arg.split("=")[0]}".` : "Give one connection string.");
  }
  if (options.url !== undefined && VALUES.some((v) => options[v.slice(2)] !== undefined)) {
    throw new Error("Give a connection string or the options, not both.");
  }
  return options;
}

/* ---------- where to connect ---------- */

function fromUrl(text) {
  let url, parts;
  try {
    url = new URL(text);
    parts = [url.hostname, url.port, url.pathname.slice(1), url.username].map(decodeURIComponent);
  } catch { refuse("The connection string can't be read. Write it as postgres://<user>@localhost:5432/<database>."); }
  if (!["postgres:", "postgresql:"].includes(url.protocol)) refuse("The connection string must start with postgres://.");
  if (url.password) refuse("The connection string holds a password. Leave it out: it is asked for here, or read from PGPASSWORD or your password file.");
  for (const key of url.searchParams.keys()) if (key !== "sslmode") refuse("The connection string may only have sslmode after the ?.");
  const [host, port, dbname, user] = parts;
  return { host, port, dbname, user, sslmode: url.searchParams.get("sslmode") };
}

function fromService(ctx) {
  const name = ctx.env.PGSERVICE;
  if (!name) return {};
  let entry = null;
  try { entry = parseServiceEntry(readServiceFile(ctx) ?? "", name); }
  catch (error) { if (!(error instanceof PgServiceError)) throw error; refuse(`PGSERVICE names a service entry that can't be read (${error.message}).`); }
  if (!entry) refuse("PGSERVICE names a service entry that isn't in your service file.");
  if (entry.hostaddr) refuse("The service entry PGSERVICE names sets hostaddr, which isn't supported here.");
  if (entry.host && !isLoopbackHost(entry.host)) refuse("The service entry PGSERVICE names is for another computer. This command works only on a database on this computer. Unset PGSERVICE to use another entry.");
  return entry;
}

const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
/** Text from a server or an environment, safe to print on one line. */
const clean = (text) => String(text ?? "").replace(new RegExp(CONTROL, "g"), " ").slice(0, 300);

/** {host, port, dbname, user, sslmode} and the hidden admin password, or a Refusal. Reads files, connects to nothing. */
export function targetFor(options, ctx) {
  const { env } = ctx;
  const given = options.url === undefined ? options : fromUrl(options.url);
  if (env.PGHOSTADDR) refuse("PGHOSTADDR is set, which can point a local name at another computer. Unset it, then run this again.");
  const entry = fromService(ctx);
  const host = (given.host || entry.host || env.PGHOST || "localhost").replace(/^\[(.*)\]$/, "$1");
  if (CONTROL.test(host) || /[\s,]/.test(host) || !isLoopbackHost(host)) {
    refuse(`This command works only on a database on this computer: localhost, 127.0.0.1, ::1 or a socket folder, and "${clean(host)}" is none of these. For another computer's database, ${BY_HAND}.`);
  }
  const port = String(given.port || entry.port || env.PGPORT || "5432");
  if (!/^[0-9]{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) refuse("The port must be one number from 1 to 65535.");
  const dbname = given.dbname || entry.dbname || env.PGDATABASE;
  if (!dbname) refuse("Name the database: custosa database --dbname <name>.");
  // a service file line ends at the newline and loses its trailing spaces, so such a name can't be saved
  if (CONTROL.test(dbname) || /\s$/.test(dbname)) refuse("The database's name has a character a service file can't hold (a line break, a control character or a space at the end).");
  let user = given.user || entry.user || env.PGUSER;
  if (!user) { try { user = userInfo().username; } catch { refuse("Name the user: --user <user>."); } }
  const sslmode = given.sslmode || entry.sslmode || env.PGSSLMODE || "prefer";
  if (!SSL_MODES.includes(sslmode)) refuse("The sslmode isn't one Postgres knows.");
  const sslrootcert = entry.sslrootcert || env.PGSSLROOTCERT || null;
  if (sslrootcert && (CONTROL.test(sslrootcert) || /\s$/.test(sslrootcert))) refuse("The sslrootcert path has a character a service file can't hold (a line break, a control character or a space at the end).");
  const conn = { host, port: Number(port), dbname, user, sslmode, sslrootcert };
  const saved = readPassFile(entry.passfile || passFilePath(ctx), { ...conn });
  return withPassword(conn, entry.password || env.PGPASSWORD || saved.password);
}

/* The password as pg's callers here expect it: not enumerable, so no print, spread or JSON holds it. */
const withPassword = (conn, password) => Object.defineProperty({ ...conn }, "password", { value: password, enumerable: false });
const passFilePath = ({ env, home }) => env.PGPASSFILE || join(home, ".pgpass");

/* ---------- the project, its entry and its mark ---------- */

function projectFor(ctx, conn) {
  const project = projectDir(ctx);
  if (!project) refuse("Run this in your project's folder (a git repository), since the entry it saves belongs to a project.");
  const binding = bindingFor(project, { env: ctx.env });
  if (binding.problem) refuse(`${binding.problem}. Fix it, then run this again.`);
  // the mark is kept by project and target: every way to write this target, and the entry the project has now
  const saved = readEnvironment({ configDir: configDir(ctx) });
  if (saved.refused) refuse(`The saved environment marks can't be read (${saved.refused}), so this can't tell whether the database is marked production.`);
  const keys = [conn.host, "localhost", "127.0.0.1", "::1"].map((host) => markKey(targetFingerprint({ ...conn, host }), project));
  const now = projectEntry(project, { env: ctx.env, home: ctx.home }).key;
  for (const key of now ? [now, ...keys] : keys) {
    const mark = saved.marks?.[key];
    if (mark === "production" || mark === "staging") refuse(`This project's database is marked ${mark}. This command is only for a local development database.`);
  }
  const name = binding.service ?? projectServiceName(project);
  const has = hasEntry(ctx, name);
  const file = tilde(serviceFile(ctx), ctx.home);
  if (has === "unreadable") refuse(`${file} can't be read. Fix it, then run this again.`);
  if (has) refuse(`The [${name}] entry is already in ${file}, and this command never changes an entry. custosa doctor checks it.${binding.service ? "" : ` This project doesn't name it yet: custosa setup does that.`}`);
  return { project, name, bind: !binding.service };
}

/* ---------- the files ---------- */

const uid = () => process.getuid?.();
/* Why this file can't be added to, or null. st: its lstat or fstat. */
function fileProblem(st, secret) {
  if (st.isSymbolicLink()) return "is a symbolic link, which this command doesn't follow";
  if (!st.isFile()) return "isn't a regular file";
  if (uid() !== undefined && st.uid !== uid()) return "belongs to another user";
  if (secret && process.platform !== "win32" && (st.mode & 0o077)) return "can be read by other users, so Postgres ignores it. Run chmod 600 on it, then run this again";
  return null;
}
/* Checked before the question, so a file that can't take its lines stops the command while nothing has changed. */
function checkFile(path, secret, ctx) {
  const shown = tilde(path, ctx.home);
  if (!isAbsolute(path)) refuse(`${secret ? "PGPASSFILE" : "PGSERVICEFILE"} must be an absolute path.`);
  let st = null;
  try { st = lstatSync(path); } catch (error) { if (error.code !== "ENOENT") refuse(`${shown} can't be read (${error.code}).`); }
  const problem = st && fileProblem(st, secret);
  if (problem) refuse(`${shown} ${problem}.`);
  try { accessSync(st ? path : dirname(path), constants.R_OK | constants.W_OK); } catch { refuse(`${st ? shown : tilde(dirname(path), ctx.home)} can't be written.`); }
  return st ? readFileSync(path, "utf8") : "";
}

/* Adds text at the end of a file and nothing else: the file's own bytes stay, and a write that fails is taken back.
   taken(text): whether what is there now already holds what would be added. */
export function appendTo(path, added, { secret = false, taken = () => false } = {}) {
  const fd = openSync(path, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0), 0o600);
  try {
    const st = fstatSync(fd);
    const problem = fileProblem(st, secret);
    if (problem) throw new Error(`it ${problem}`);
    const text = readFileSync(fd, "utf8");
    if (taken(text)) throw new Error("it has such an entry now");
    const bytes = Buffer.from(`${text && !text.endsWith("\n") ? "\n" : ""}${added}\n`);
    try {
      for (let at = 0; at < bytes.length;) at += writeSync(fd, bytes, at);
      fsyncSync(fd);
    } catch (error) { try { ftruncateSync(fd, st.size); } catch { /* reported below */ } throw error; }
  } finally { closeSync(fd); }
}

const escapePass = (field) => String(field).replace(/[\\:]/g, "\\$&");
/* One password file line. A database named * is written \*, which matches only that name. */
export const passLine = (conn, password) => [passHost(conn.host), conn.port, conn.dbname, REQUIRED_USER]
  .map((f) => (f === "*" ? "\\*" : escapePass(f))).concat(password).join(":");

/* shared.json's entry, with this project's name and target. */
function serviceEntry(name, conn) {
  const values = { host: conn.host, port: conn.port, dbname: conn.dbname };
  const lines = DB.service.split("\n").map((line) => {
    const key = line.split("=")[0];
    return line === "[phisc]" ? `[${name}]` : key in values ? `${key}=${values[key]}` : line;
  });
  if (TLS_MODES.includes(conn.sslmode)) lines.push(`sslmode=${conn.sslmode}`);
  if (TLS_MODES.includes(conn.sslmode) && conn.sslrootcert) lines.push(`sslrootcert=${conn.sslrootcert}`);
  return lines.join("\n");
}

/* ---------- the SQL ---------- */

/* What Postgres stores for a password under scram-sha-256 (RFC 5803). The password is plain ASCII, so it needs no
   SASLprep. From the verifier nobody can work out a random password this long. */
export function scramVerifier(password, salt = randomBytes(16), rounds = 4096) {
  const salted = pbkdf2Sync(password, salt, rounds, 32, "sha256");
  const hmac = (text) => createHmac("sha256", salted).update(text).digest();
  const stored = createHash("sha256").update(hmac("Client Key")).digest("base64");
  return `SCRAM-SHA-256$${rounds}:${salt.toString("base64")}$${stored}:${hmac("Server Key").toString("base64")}`;
}

const quoteName = (name) => `"${name.replace(/"/g, '""')}"`;
const connectOn = (dbname) => `CONNECT ON DATABASE ${quoteName(dbname)}`;

/* The statements, exactly as shown and sent. grant: PUBLIC may not connect to this database, so the role must be let in. */
export function roleSql({ verifier, dbname, grant }) {
  return [
    "BEGIN;",
    "SET LOCAL lock_timeout = '5s';",
    "SET LOCAL statement_timeout = '10s';",
    DB.role.replace("YOUR_PASSWORD", () => verifier.replace(/'/g, "''")),
    ...(grant ? ["SET LOCAL client_min_messages = 'warning';", `GRANT ${connectOn(dbname)} TO ${REQUIRED_USER};`] : []),
    "COMMIT;",
  ];
}

/* ---------- the connection ---------- */

const REASONS = {
  unreachable: "nothing answers there", auth_failed: "the server refused the sign-in", database_missing: "there is no such database",
  permission_denied: "this user may not connect to it", tls_required: "it needs an encrypted connection", tls_failed: "the encrypted connection failed",
  tls_rootcert_unreadable: "the root certificate can't be read", timeout: "it took too long", lock_timeout: "it took too long",
};
const reason = (error) => REASONS[reasonFor(error)] ?? clean(error?.message || error?.code || "the connection failed");

/* {client, asked()}: asked says whether the server wanted a password (a trust or peer line in pg_hba.conf doesn't). */
async function connect(conn, ctx) {
  const tls = tlsOptions(conn, { home: ctx.home });
  if (tls.error) refuse(`Can't connect: ${REASONS[tls.error] ?? tls.error}.`);
  const client = clientFor(conn, tls.ssl);
  let asked = false;
  const password = client.password;
  client.password = () => { asked = true; return password(); };
  client.connectionParameters.query_timeout = 20_000; // a server that stops answering never holds the terminal
  client.on("error", () => {}); // a dropped connection shows up in the next query
  try { await client.connect(); } catch (error) {
    await client.end().catch(() => {});
    throw Object.assign(error, { asked });
  }
  return { client, asked: () => asked };
}

async function connectAdmin(conn, ctx) {
  if (!conn.host.startsWith("/")) {
    let found;
    try { found = await (ctx.lookup ?? lookup)(conn.host, { all: true }); } catch { refuse(`${conn.host} has no address on this computer.`); }
    if (!found.length || !found.every((a) => isLoopbackHost(a.address))) refuse(`${conn.host} doesn't lead to this computer here (see your hosts file), so this command won't connect to it.`);
  }
  const to = `${conn.host} port ${conn.port}, database "${conn.dbname}", as ${clean(conn.user)}`;
  try { return (await connect(conn, ctx)).client; } catch (error) {
    if (error instanceof Refusal) throw error;
    if (!error.asked || reasonFor(error) !== "auth_failed") refuse(`Can't connect to ${to}: ${reason(error)}.`);
    const typed = await ctx.answered(`Password for ${clean(conn.user)} on ${conn.host}${conn.password ? " (the saved one was refused)" : ""}: `, { hidden: true });
    if (!typed) refuse("No password was given.");
    try { return (await connect(withPassword(conn, typed), ctx)).client; } catch (again) {
      if (again instanceof Refusal) throw again;
      refuse(`Can't connect to ${to}: ${reason(again)}.`);
    }
  }
}

const LOOK = `SELECT pg_catalog.current_database()::text AS database, current_user::text AS admin,
  pg_catalog.host(pg_catalog.inet_server_addr()) AS server_addr, pg_catalog.inet_server_port() AS server_port,
  pg_catalog.inet_client_port() AS client_port,
  pg_catalog.current_setting('server_version') AS version, pg_catalog.current_setting('server_version_num')::int AS version_num,
  pg_catalog.pg_is_in_recovery() AS standby,
  (SELECT r.rolsuper OR r.rolcreaterole FROM pg_catalog.pg_roles r WHERE r.rolname = current_user) AS can_create,
  EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = '${REQUIRED_USER}') AS has_role,
  EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public'
    AND pg_catalog.has_schema_privilege('public', n.oid, 'CREATE')) AS public_create,
  pg_catalog.has_database_privilege('public', pg_catalog.current_database(), 'CONNECT') AS public_connect,
  pg_catalog.has_database_privilege(pg_catalog.current_database(), 'CONNECT WITH GRANT OPTION') AS can_grant,
  pg_catalog.to_regclass('storage.buckets') IS NOT NULL AS buckets`;

/* Why the server at the other end isn't one this command may change, or null. socket: the client's own end. */
export function serverProblem(row, conn, socket) {
  if (conn.host.startsWith("/")) {
    return row.server_addr === null ? null : "the server didn't get this connection through the socket, so something forwards it, maybe to another computer";
  }
  if (!isLoopbackHost(socket.remoteAddress || "?")) return "the connection doesn't end on this computer";
  if (row.server_addr === null || !isLoopbackHost(row.server_addr)) {
    return `the server gives its own address as ${row.server_addr === null ? "a socket" : clean(row.server_addr)}, not this computer's. A database in a container looks like this, and so does a remote one behind a tunnel, and this command can't tell them apart`;
  }
  if (row.server_port !== conn.port || row.client_port !== socket.localPort) return "something forwards this connection (a tunnel, a proxy or a pooler), so the database may be on another computer. Use the server's own port if it runs here";
  return null;
}

/* Runs work inside a read-only transaction that is rolled back, with only the catalog on the search path. */
async function readOnly(client, work) {
  await client.query("BEGIN READ ONLY");
  await client.query("SET LOCAL search_path = pg_catalog, pg_temp");
  await client.query("SET LOCAL statement_timeout = '10s'");
  const result = await work();
  await client.query("ROLLBACK");
  return result;
}

async function look(client, conn) {
  let row;
  try { row = await readOnly(client, async () => (await client.query(LOOK)).rows[0]); }
  catch (error) { refuse(`The server couldn't be read: ${reason(error)}.`); }
  const problem = serverProblem(row, conn, client.connection.stream);
  if (problem) refuse(`This command won't change this database: ${problem}. If you know it is yours to change, ${BY_HAND}.`);
  if (row.version_num < 100000) refuse("This server is older than PostgreSQL 10, which can't store a password this way.");
  if (row.standby) refuse("This server is a read-only standby, so no role can be made on it.");
  return row;
}

/* ---------- the checks, as phisc_ro ---------- */

const lines = (rows, text) => [...rows.slice(0, 10).map(text), ...(rows.length > 10 ? [`and ${rows.length - 10} more`] : [])];

/* Connects as the saved entry says, the way the inspector does, runs shared.json's read and write checks and the
   inspector's own preflight, and says what they found. True only when the inspector accepts the role. */
async function check(name, ctx, { pg14 }) {
  const { out, style: s } = ctx;
  const bad = (text) => out(`  ${s.red("✗")} ${text}`);
  let read, write, asked, preflight;
  try {
    const conn = readService(name, ctx);
    const session = await connect(conn, ctx);
    asked = session.asked();
    try {
      await readOnly(session.client, async () => {
        read = (await session.client.query(DB.readCheck)).rows;
        write = (await session.client.query(DB.writeCheck)).rows;
      });
    } finally { await session.client.end().catch(() => {}); }
    preflight = await preflightOnly(conn, { home: ctx.home });
    if (preflight.status === "error") throw new Error(REASONS[preflight.reason] ?? preflight.reason);
  } catch (error) {
    bad(`${REQUIRED_USER} couldn't be checked: ${error instanceof PgServiceError || error instanceof Refusal ? clean(error.message) : reason(error)}.`);
    out("    The server's pg_hba.conf must let it sign in with its password. custosa doctor tries again.\n");
    return false;
  }
  const passed = preflight.status === "passed" && !write.length;
  if (write.length) {
    bad(`${REQUIRED_USER} can still write, so it isn't read-only yet:`);
    for (const line of lines(write, (r) => `${clean(r.kind)} ${clean(r.object)}`)) out(`      ${line}`);
  }
  if (read.length) {
    const text = `${REQUIRED_USER} can read rows here, through a grant every role has:`;
    if (preflight.preflight?.readable_tables === 0) out(`  ${s.yellow("!")} ${text}`); else bad(`${REQUIRED_USER} can read rows here:`);
    for (const line of lines(read, (r) => `${clean(r.nspname)}.${clean(r.relname)}`)) out(`      ${line}`);
  }
  if (preflight.status !== "passed") {
    bad(`The inspector won't read this database until this is fixed (${clean(preflight.message)}).`);
  }
  if (passed) out(`  ${s.green("✓")} ${REQUIRED_USER} signs in, and the inspector's checks find nothing it can write${read.length ? "" : " and no table it can read"}.`);
  if (!asked) out(`  ${s.yellow("!")} The server let ${REQUIRED_USER} in without asking for its password (a trust or peer line in pg_hba.conf), so anyone who can reach it can sign in that way.`);
  const definer = preflight.preflight?.definer_functions_executable;
  if (definer > 0) out(`  ${s.yellow("!")} ${REQUIRED_USER} can call ${definer} function${definer === 1 ? "" : "s"} that run${definer === 1 ? "s" : ""} with the owner's rights: ${SHARED.guide}#database`);
  out("");
  if (pg14 && write.length) {
    out("  In this database every role can create in the public schema. This command doesn't change that, since your app may");
    out("  rely on it. Run this yourself, as the owner of the public schema or a superuser, with your migration role's name:");
    for (const line of DB.pg14Steps.split("\n")) out(`    ${line}`);
    out("  Then run custosa doctor.\n");
  }
  return passed;
}

/* ---------- the command ---------- */

/* Variables assistants set in the commands they run. Not every one does, and none has to. */
const ASSISTANTS = ["CLAUDECODE", "GEMINI_CLI", "CURSOR_AGENT", "CODEX_SANDBOX", "AI_AGENT"];

const PASSWORD_SHOWN = "<a random password, never shown>";
const VERIFIER_SHOWN = "SCRAM-SHA-256$<made from the random password when you run this>";

function showFiles(plan, ctx) {
  const { out } = ctx;
  const { conn, name, bind, passNeeded } = plan;
  if (passNeeded) {
    out(`  ${tilde(passFilePath(ctx), ctx.home)}, one line added:`);
    out(`    ${passLine(conn, PASSWORD_SHOWN)}`);
  }
  out(`  ${tilde(serviceFile(ctx), ctx.home)}, one entry added:`);
  for (const line of serviceEntry(name, conn).split("\n")) out(`    ${line}`);
  if (bind) {
    out(`  ${BINDING_PATH} in this project, a new file (commit it, so teammates use the same name):`);
    out(`    {"pg_service":"${name}"}`);
  }
  out("");
}

const showSql = (sql, out) => { for (const line of sql.join("\n").split("\n")) out(`    ${line}`); out(""); };

/* The saved passwords for phisc_ro on this server under any database name. */
function savedPasswords(text, conn) {
  const want = [passHost(conn.host), String(conn.port), null, REQUIRED_USER];
  const found = text.split(/\r?\n/).filter((l) => l && !l.startsWith("#")).map(splitPassFields)
    .filter((r) => r && r.fields.slice(0, 4).every((f, i) => want[i] === null || r.wild[i] || f === want[i])).map((r) => r.fields[4]);
  return [...new Set(found)].slice(0, 5);
}

/* Writes the files in an order that leaves something usable at each step: with the password saved, the entry can be
   added by hand. Returns true, or false after saying what is missing. */
function save(plan, password, ctx) {
  const { out, style: s } = ctx;
  const { conn, project, name, bind, passNeeded } = plan;
  const failed = (path, error) => out(`  ${s.red("✗")} Couldn't add to ${tilde(path, ctx.home)}: ${clean(error.code ?? error.message)}.`);
  const passFile = passFilePath(ctx), service = serviceFile(ctx);
  if (passNeeded) {
    try { appendTo(passFile, passLine(conn, password), { secret: true, taken: (text) => matchPassword(text, { ...conn, user: REQUIRED_USER }) !== undefined }); }
    catch (error) { failed(passFile, error); return "password"; }
    out(`  ${s.green("✓")} Password saved in ${tilde(passFile, ctx.home)}`);
  }
  const entry = serviceEntry(name, conn);
  try {
    appendTo(service, entry, { taken: (text) => { try { return parseServiceEntry(text, name) !== null; } catch { return true; } } });
  } catch (error) {
    failed(service, error);
    out("  The password is saved. Add this entry there yourself, then run custosa doctor:");
    for (const line of entry.split("\n")) out(`    ${line}`);
    return "entry";
  }
  out(`  ${s.green("✓")} [${name}] added to ${tilde(service, ctx.home)}`);
  if (bind) {
    try { writeBinding(project, name); out(`  ${s.green("✓")} ${BINDING_PATH} names it for this project`); }
    catch (error) { out(`  ${s.red("✗")} Couldn't write ${BINDING_PATH}: ${clean(error.code ?? error.message)}. Put {"pg_service": "${name}"} in it yourself.`); return "binding"; }
  }
  return null;
}

const undo = (plan) => (plan.grant ? `REVOKE ${connectOn(plan.conn.dbname)} FROM ${REQUIRED_USER}; ${DROP}` : DROP);

/* Ctrl-C between the commit and the last file would leave a role whose password nobody has. Each step here has its own
   time limit, so it is held off until they are done. */
async function uninterrupted(ctx, work) {
  const hold = () => ctx.out("  Finishing first, so nothing is left half done.");
  process.on("SIGINT", hold);
  try { return await work(); } finally { process.off("SIGINT", hold); }
}

/* Runs the statements. A warning stops them before the commit too: Postgres only warns when a grant does nothing. Returns true once committed, false when nothing was changed, null when the answer to COMMIT
   never came. */
export async function makeRole(client, sql, plan, ctx) {
  const { out, style: s } = ctx;
  let warning = null;
  client.on("notice", (notice) => { if (notice.severity === "WARNING") warning ??= notice.message; });
  for (const statement of sql) {
    const commit = statement === "COMMIT;";
    try {
      if (commit && warning) throw Object.assign(new Error(warning), { code: "01000" });
      const done = await client.query(statement);
      if (commit && done.command !== "COMMIT") throw Object.assign(new Error("the server rolled it back"), { code: "40000" });
    } catch (error) {
      const said = typeof error.code === "string" && /^(?!08|57P)[0-9A-Z]{5}$/.test(error.code); // the server answered, and isn't going down
      if (commit && !said) {
        out(`  ${s.red("✗")} The connection was lost at the last step, so this can't tell whether ${REQUIRED_USER} was made. No file was changed.`);
        out(`    To see: SELECT rolname FROM pg_roles WHERE rolname = '${REQUIRED_USER}';`);
        out(`    If it is there, remove it, then run this again: ${undo(plan)}\n`);
        return null;
      }
      await client.query("ROLLBACK").catch(() => {}); // a lost connection rolls back by itself
      out(`  ${s.red("✗")} The SQL failed, so nothing was changed: ${clean(error.message)}.\n`);
      return false;
    }
  }
  return true;
}

const consent = async (question, ctx) => {
  const answer = await ctx.answered(`${question} Type yes to go ahead: `);
  return answer !== null && answer.trim().toLowerCase() === "yes";
};

async function run(options, ctx) {
  const { out, style: s } = ctx;
  const { dryRun } = options;
  out(`\n${s.bold("PHI Schema Check")}${s.dim(", a Custosa Labs project")}\n`);
  if (!dryRun) {
    const agent = ASSISTANTS.find((name) => ctx.env[name]);
    if (!ctx.interactive || agent) {
      refuse(`${agent ? `An AI assistant is running this (${agent} is set).` : "This isn't a terminal with a person at it."} Making a database role needs a person's yes: run custosa database yourself, in a terminal in your project's folder. --dry-run shows what it would do.`);
    }
  }
  const conn = targetFor(options, ctx);
  const plan = { conn, ...projectFor(ctx, conn), passNeeded: true, grant: false };
  const passText = checkFile(passFilePath(ctx), true, ctx);
  checkFile(serviceFile(ctx), false, ctx);
  const passFile = tilde(passFilePath(ctx), ctx.home);
  const saved = matchPassword(passText, { ...conn, user: REQUIRED_USER });

  if (dryRun) {
    out(s.dim("Dry run: nothing is connected to and nothing changes.\n"));
    out(`${s.bold("The SQL")}  on ${conn.host} port ${conn.port}, database "${conn.dbname}", as ${clean(conn.user)}`);
    showSql(roleSql({ verifier: VERIFIER_SHOWN, dbname: conn.dbname, grant: false }), out);
    out(`  If this database doesn't let every role connect, two more lines come before COMMIT:`);
    out("    SET LOCAL client_min_messages = 'warning';");
    out(`    GRANT ${connectOn(conn.dbname)} TO ${REQUIRED_USER};\n`);
    out(s.bold("The files"));
    showFiles(plan, ctx);
    if (saved !== undefined) out(`  ${passFile} already has a password that matches ${REQUIRED_USER} here, so a new role would be refused until that line is gone.\n`);
    return 0;
  }

  const client = await connectAdmin(conn, ctx);
  try {
    const row = await look(client, conn);
    const server = `PostgreSQL ${clean(row.version)}`;
    const where = `${conn.host.startsWith("/") ? `the socket in ${conn.host}` : conn.host}, port ${conn.port}`;
    const warn = () => {
      out(`  ${s.yellow("!")} This server looks like it runs on this computer, but that can't be proved: a tunnel or port forward to a`);
      out("    remote or production database can look the same. Say yes only if you know this is your local development database.\n");
    };
    out(`  Server     ${server}, at ${where}`);
    out(`  Database   ${conn.dbname}`);
    out(`  Signed in  ${clean(row.admin)}\n`);

    if (row.has_role) return await adopt({ plan, row, passText, saved, warn, server, where }, ctx);
    if (!row.can_create) refuse(`${clean(row.admin)} may not create roles. Run this with --user naming one who can.`);
    // without the grant option Postgres only warns, and the role is left unable to connect
    if (!row.public_connect && !row.can_grant) refuse(`Not every role may connect to this database, and ${clean(row.admin)} may not let ${REQUIRED_USER} in. Run this with --user naming the database's owner or a superuser.`);
    if (saved !== undefined) refuse(`${passFile} already has a password that matches ${REQUIRED_USER} for this database, and Postgres would read it before a new one. Remove that line, then run this again.`);

    const password = randomBytes(24).toString("base64url");
    plan.grant = !row.public_connect;
    const sql = roleSql({ verifier: scramVerifier(password), dbname: conn.dbname, grant: plan.grant });
    out(`${s.bold("The SQL")}  all of it or none (the long text is a check value made from a random password, not the password)`);
    showSql(sql, out);
    out(s.bold("The files"));
    showFiles(plan, ctx);
    if (row.public_create) out(`  ${s.yellow("!")} In this database every role can create in the public schema, so ${REQUIRED_USER} can too until you change that. The step is shown at the end.\n`);
    warn();
    if (!(await consent(`Make ${REQUIRED_USER} in "${conn.dbname}" on ${server}, at ${where}?`, ctx))) refuse("You didn't say yes.");
    out("");

    const result = await uninterrupted(ctx, async () => {
      const made = await makeRole(client, sql, plan, ctx);
      if (!made) return 1;
      out(`  ${s.green("✓")} ${REQUIRED_USER} made in ${conn.dbname}`);
      const missing = save(plan, password, ctx);
      if (missing === "password") {
        out(`\n  ${REQUIRED_USER} is in the database now, but its password is saved nowhere, so nobody can use it.`);
        out(`  Remove it as ${clean(row.admin)}, then run this again: ${undo(plan)}\n`);
      } else if (missing) out(`\n  To undo the role: ${undo(plan)}\n`);
      return missing ? 1 : 0;
    });
    if (result) return result;
    out("");
    const passed = await check(plan.name, ctx, { pg14: row.public_create });
    if (row.buckets) {
      out("  This database has Supabase Storage. To let the bucket checks read the bucket list's settings, run this yourself:");
      for (const line of DB.supabaseBuckets.split("\n")) out(`    ${line}`);
      out("");
    }
    return finish(plan, passed, ctx, `To undo: ${undo(plan)} After that, take the entry and the password line out of the two files.`);
  } finally { await client.end().catch(() => {}); }
}

/* phisc_ro is there already, made for another database on this server perhaps: it is never changed. With a saved
   password that works here, the entry alone is offered. */
async function adopt({ plan, row, passText, saved, warn, server, where }, ctx) {
  const { out, style: s } = ctx;
  const { conn } = plan;
  out(`  ${REQUIRED_USER} is already on this server. This command never changes a role that exists.`);
  let password;
  for (const candidate of saved !== undefined ? [saved] : savedPasswords(passText, conn)) {
    try {
      const session = await connect(withPassword({ ...conn, user: REQUIRED_USER }, candidate), ctx);
      await session.client.end().catch(() => {});
      password = candidate;
      break;
    } catch (error) { if (error instanceof Refusal) throw error; }
  }
  if (password === undefined) refuse(`No saved password for it works for this database. If you have its password, add the entry yourself: ${BY_HAND}, and the entry. If nothing uses it, remove it (${DROP}), then run this again.`);
  out(`  A password saved for it in ${tilde(passFilePath(ctx), ctx.home)} works here, so only the entry is missing. No SQL will change anything.\n`);
  plan.passNeeded = saved === undefined;
  out(s.bold("The files"));
  showFiles(plan, ctx);
  warn();
  if (!(await consent(`Add the entry for "${conn.dbname}" on ${server}, at ${where}?`, ctx))) refuse("You didn't say yes.");
  out("");
  if (await uninterrupted(ctx, async () => save(plan, password, ctx))) return 1;
  out("");
  const passed = await check(plan.name, ctx, { pg14: row.public_create });
  return finish(plan, passed, ctx, `To undo: take the entry${plan.passNeeded ? " and the password line out of the two files" : " out of the service file"}. The role itself is as it was.`);
}

function finish(plan, passed, ctx, how) {
  const { out, style: s } = ctx;
  const moved = ["PGSERVICEFILE", "PGPASSFILE"].filter((v) => ctx.env[v]);
  if (moved.length) out(`  ${s.yellow("!")} ${moved.join(" and ")} ${moved.length > 1 ? "are" : "is"} set in this terminal. Your assistant must have the same value${moved.length > 1 ? "s" : ""}, or the inspector looks in the usual files.`);
  if (passed) {
    out(`${s.bold("Done")}  This project reads ${plan.conn.dbname} as ${REQUIRED_USER}, through the [${plan.name}] entry${ctx.env[BINDING_ENV] ? ` (${BINDING_ENV})` : ""}.`);
    out("  Next, run custosa setup --environment development here to mark it as your development database.");
  } else out(`${s.bold("Not ready")}  The entry is saved, but ${REQUIRED_USER} didn't pass the checks above.`);
  out(s.dim(`  ${how}\n`));
  return passed ? 0 : 1;
}

export async function start(argv, ctx) {
  let options;
  try { options = parseDatabase(argv); } catch (error) { ctx.out(`${error.message}\n\n${usage}`); return 2; }
  if (options.help) { ctx.out(usage); return 0; }
  try { return await run(options, ctx); } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    ctx.out(`${error.message}\n\nNothing was changed.\n`);
    return 1;
  }
}
