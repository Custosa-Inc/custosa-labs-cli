/* The migration replay's engine (T29 gap 2, T29-P1-C562): an in-process Postgres (PGlite, Postgres compiled to
 * WebAssembly) inside the worker thread replay-worker.mjs, which replay.mjs starts, times and ends. No
 * child process, no server, no socket and no host path: the database lives in the worker's memory only and is gone
 * when the worker ends.
 *
 * runReplay(data, send, hooks). The shipped worker passes workerData and no hooks. hooks.setupSql (tests only) runs as
 * the engine's superuser after the setup; only a test's own worker passes it (T29-P3-C664 low 3), so nothing in
 * workerData, a repo, a config file or a tool argument can reach it.
 * In:  data = {set: {kind, hold, files: [{rel, abs}]}, stubExtensions, extensions: [module names], queries, provider,
 *        deadline, diskMaxBytes}
 *      The files are read here, not in the parent (T29 RS33): a file of any size is read under the parent's clock and
 *      memory limit, with no count of its own (replay.mjs prepareSet).
 * Out: messages to the parent, in order:
 *        {type: "ready"}                      the engine started and its bootstrap applied
 *        {type: "reading", at}                before each file is read and looked at (at: its index), so a cut then
 *                                             names that file (T29-P3-C1467 low 1)
 *        {type: "read", conditional_ddl, hashes}  every file read (hashes: each file's sha256, for the parent's cache)
 *        {type: "applied", n}                 after each file that applied cleanly (n files so far)
 *        {type: "done", result}               the catalog, read by collectCatalogOn as phisc_ro
 *        {type: "failed", stage, at?}         stage "setup" (no usable engine here, or the stubs failed), "file" (the
 *                                             next file failed; at: the file that couldn't be read) or "empty" (files
 *                                             that make tables left none)
 *        {type: "limit", what: "disk"}        the data folder passed diskMaxBytes; the parent ends the worker
 *      The data folder's cap (T29 RS33): PGlite's file system is Emscripten's MEMFS, in this worker's memory. Every
 *      write and size change of a MEMFS file goes through two shared operations (stream write, node setattr), wrapped
 *      here: past each DISK_STEP of growth the bytes are summed, and past diskMaxBytes the worker says so once and every
 *      later growth fails with ENOSPC, so the folder stops growing before the parent ends the worker. The sum is every
 *      file in the engine's file system, not only the data folder, less what lay outside the data folder at the start
 *      (T29-P3-C1447 low 1): a migration that became the superuser (a session authorization built at run time) could
 *      otherwise COPY ... TO '/tmp/x' past the cap.
 *      The parent ends the worker on its own clock: statement_timeout is not enforced in this engine (measured), and a
 *      statement can loop for ever, so a time cap from inside the worker would never fire.
 *
 * One engine has one session, so the files share it. That session's user is the engine's bootstrap superuser,
 * postgres, always: PGlite runs one backend in single-user mode, its username option only sets the role, and the
 * bootstrap superuser can't be demoted or renamed; in single-user mode Postgres treats it as superuser whatever its
 * flags say (measured on 0.5.17, T29-P3-C664 low 1). So a file could switch to it (SET SESSION AUTHORIZATION, an
 * EXECUTE of one, set_config), act as the superuser, and switch back before the canary. A file whose text names
 * the session authorization (any case; spacing, quotes, an underscore or comments between the words, in a string
 * or not; E'' and U& escapes decoded: replay.mjs namesSessionAuth, T29-P1-C569, T29-P3-C667) comes marked
 * setsSessionUser and fails here, unrun (T29-P1-C565). Text built at run time (concatenation, chr(), format()) is not
 * caught. What that buys a repo is only its own catalog read wrong (an RLS flag set in pg_class, say): a replayed pass is held, so the cost is a fail turned
 * into a held line, which an undeployed migration can already do. The host boundary does not rest on the migrator:
 * the engine has no host files, no network and no program to run, as the superuser too.
 * Around each file:
 *   before  SET SESSION AUTHORIZATION custosa_migrator (role reset with it) and the migrator's search_path;
 *   after   the statement count (exec returns one result per statement; a session that died silently returns one
 *           empty result), then a canary that must return exactly one row, with the protocol's ReadyForQuery status
 *           idle (no transaction open or aborted), and the session still the migrator's, then SET SESSION AUTHORIZATION postgres, RESET ROLE, RESET ALL,
 *           checked. RESET SESSION AUTHORIZATION is not used: in this engine it does not restore the superuser.
 *   Any miss is a failed file. COPY ... PROGRAM, a file_fdw program table and unbounded recursion end the session
 *   with no error (measured); the count and the canary catch all three, and a session that hangs is the parent's
 *   timer's. Nothing is logged: console is silenced first, since the parent's stdout may be an MCP stream. */
import { prepareSet } from "./replay.mjs";

const MIGRATOR = "custosa_migrator";
const READER = "phisc_ro";
const SUPER = "postgres";

/* The pg driver's own text parsers, so a row reads exactly as it would from a live database through pg. */
async function pgParsers() {
  const { default: pg } = await import("pg");
  return new Proxy({}, { get: (_, oid) => {
    const id = Number(oid);
    if (!Number.isInteger(id)) return undefined;
    const parse = pg.types.getTypeParser(id, "text");
    return (v) => parse(v);
  } });
}

/* A pg-like client on the engine's one session, for collectCatalogOn. */
function sessionOf(db, parsers) {
  return {
    async query(q) {
      const text = typeof q === "string" ? q : q.text;
      const r = await db.query(text, [], { parsers });
      return { rows: r.rows, fields: r.fields.map((f) => ({ name: f.name })) };
    },
  };
}

const CANARY = "SELECT 1 AS canary, SESSION_USER::text AS su, CURRENT_USER::text AS cu";

/* A simple-protocol Query message ('Q', length, the text, NUL), sent with execProtocol so the reply's ReadyForQuery
 * status is read: I idle, T inside a transaction, E inside a failed one. */
function queryMessage(sql) {
  const body = new TextEncoder().encode(sql);
  const m = new Uint8Array(1 + 4 + body.length + 1);
  m[0] = 0x51;
  new DataView(m.buffer).setInt32(1, 4 + body.length + 1);
  m.set(body, 5);
  return m;
}

/* The canary after a file -> its one row's fields, or null: one data row and a ReadyForQuery saying idle, no
 * transaction open or aborted. A session that died silently returns no row; an aborted one throws. */
async function canary(db) {
  const r = await db.execProtocol(queryMessage(CANARY));
  const ready = r.messages.filter((m) => m.name === "readyForQuery");
  const rows = r.messages.filter((m) => m.name === "dataRow");
  return ready.length === 1 && ready[0].status === "I" && rows.length === 1 ? rows[0].fields : null;
}
const WHO = "SELECT SESSION_USER::text AS su, CURRENT_USER::text AS cu";
const BEFORE = `SET SESSION AUTHORIZATION ${MIGRATOR}; SET search_path TO "$user", public, extensions`;
const AFTER = `SET SESSION AUTHORIZATION ${SUPER}; RESET ROLE; RESET ALL`;

/* Files that make tables and a replay that ends with no table of the app's own: failed, never an empty catalog. */
const OWN_TABLES = `SELECT count(*)::int AS n FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'auth', 'storage', 'extensions')
  AND n.nspname NOT LIKE 'pg\\_%'`;

function bootstrapSql() {
  return `
CREATE ROLE ${MIGRATOR} LOGIN NOSUPERUSER NOBYPASSRLS NOREPLICATION CREATEROLE NOCREATEDB;
ALTER DATABASE ${SUPER} OWNER TO ${MIGRATOR};
ALTER SCHEMA public OWNER TO ${MIGRATOR};
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
`;
}

async function applyFile(db, f) {
  if (f.setsSessionUser) return false;
  await db.exec(BEFORE);
  if (f.statements > 0) {
    let results;
    try { results = await db.exec(f.up); } catch { return false; }
    if (!Array.isArray(results) || results.length !== f.statements) return false;
  }
  // The transaction state comes from the protocol, not from comparing now() with statement_timestamp(): this engine's
  // clock is coarse, and an open transaction read as idle that way (measured).
  let fields;
  try { fields = await canary(db); } catch { return false; }
  if (!fields || fields[0] !== "1" || fields[1] !== MIGRATOR) return false;
  try { await db.exec(AFTER); } catch { return false; }
  const who = await db.query(WHO);
  return who.rows.length === 1 && who.rows[0].su === SUPER && who.rows[0].cu === SUPER;
}

/* The data folder's cap (above). Throws when the engine's file system is not the MEMFS this was measured on. */
const DISK_STEP = 4 * 1048576;
const ENOSPC = 51; // Emscripten's (WASI) errno for no space left on device
function capDataFolder(db, maxBytes, send) {
  const mod = db.Module, FS = mod.FS, dir = mod.ENV?.PGDATA;
  const folder = FS.lookupPath(dir).node;
  const probe = FS.lookupPath(`${dir}/PG_VERSION`).node;
  const stream = probe.stream_ops, nodeOps = probe.node_ops;
  if (typeof stream?.write !== "function" || typeof nodeOps?.setattr !== "function" || typeof FS.ErrnoError !== "function")
    throw new Error("setup");
  // Every file node under the root and the data folder, each once; a mounted folder is read through its mount's root.
  const sum = () => {
    let all = 0, data = 0;
    const seen = new Set();
    const visit = (node, inData) => {
      if (!node || seen.has(node)) return;
      seen.add(node);
      if (node.mounted?.root) { visit(node.mounted.root, inData || node === folder); return; }
      const here = inData || node === folder;
      if (FS.isFile(node.mode)) { all += node.usedBytes ?? 0; if (here) data += node.usedBytes ?? 0; }
      else if (FS.isDir(node.mode) && node.contents && typeof node.contents === "object" && !ArrayBuffer.isView(node.contents))
        for (const child of Object.values(node.contents)) visit(child, here);
    };
    visit(FS.root, false);
    visit(folder, true);
    return { all, data };
  };
  const start = sum();
  const outside0 = start.all - start.data;
  const bytes = () => sum().all - outside0;
  let grown = 0, over = false;
  const grow = (delta) => {
    if (delta <= 0) return;
    if (over) throw new FS.ErrnoError(ENOSPC);
    grown += delta;
    if (grown < DISK_STEP) return;
    grown = 0;
    if (bytes() + delta <= maxBytes) return;
    over = true;
    send({ type: "limit", what: "disk" });
    throw new FS.ErrnoError(ENOSPC);
  };
  const write = stream.write, setattr = nodeOps.setattr;
  stream.write = function (s, buffer, offset, length, position, canOwn) {
    grow((position ?? 0) + length - (s.node.usedBytes ?? 0));
    return write.call(this, s, buffer, offset, length, position, canOwn);
  };
  nodeOps.setattr = function (node, attr) {
    if (attr && attr.size !== undefined) grow(attr.size - (node.usedBytes ?? 0));
    return setattr.call(this, node, attr);
  };
  if (bytes() > maxBytes) { over = true; send({ type: "limit", what: "disk" }); }
}

async function main(data, send, setupSql) {
  const { set, stubExtensions, extensions, queries, provider, deadline, diskMaxBytes } = data;
  let db, parsers;
  try {
    const { PGlite } = await import("@electric-sql/pglite");
    const ext = {};
    for (const name of extensions) {
      const mod = await import(`@electric-sql/pglite/contrib/${name}`);
      ext[name] = mod[name];
    }
    db = new PGlite({ extensions: ext });
    await db.waitReady;
    if (Number.isFinite(diskMaxBytes)) capDataFolder(db, diskMaxBytes, send);
    parsers = await pgParsers();
    await db.exec(bootstrapSql());
  } catch {
    send({ type: "failed", stage: "setup" });
    return;
  }
  send({ type: "ready" });
  let prepared;
  try { prepared = prepareSet(set, stubExtensions, (at) => send({ type: "reading", at })); } catch (e) {
    send({ type: "failed", stage: "file", ...(Number.isInteger(e?.at) ? { at: e.at } : {}) });
    return;
  }
  const { files, stubs } = prepared;
  send({ type: "read", conditional_ddl: prepared.conditional_ddl, hashes: prepared.hashes });
  try {
    if (stubs) await db.exec(stubs);
    if (setupSql) await db.exec(setupSql); // tests only, from a test's own worker
    const who = await db.query(WHO);
    if (who.rows.length !== 1 || who.rows[0].su !== SUPER || who.rows[0].cu !== SUPER) throw new Error("setup");
  } catch {
    send({ type: "failed", stage: "setup" });
    return;
  }
  let n = 0;
  for (const f of files) {
    let ok;
    try { ok = await applyFile(db, f); } catch { ok = false; }
    if (!ok) { send({ type: "failed", stage: "file" }); return; }
    send({ type: "applied", n: ++n });
  }
  if (files.some((f) => f.makesTables)) {
    const t = await db.query(OWN_TABLES);
    if (t.rows.length !== 1 || t.rows[0].n === 0) { send({ type: "failed", stage: "empty" }); return; }
  }
  await db.exec(`CREATE ROLE ${READER} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
SET SESSION AUTHORIZATION ${READER}`);
  const { collectCatalogOn } = await import("./catalog.mjs");
  const result = await collectCatalogOn(sessionOf(db, parsers), queries, { deadline, ...(provider ? { provider } : {}) });
  send({ type: "done", result });
}

export function runReplay(data, send, hooks = {}) {
  for (const k of ["log", "info", "warn", "error", "debug", "trace"]) console[k] = () => {};
  const setupSql = typeof hooks.setupSql === "string" ? hooks.setupSql : null;
  return main(data, send, setupSql).catch(() => send({ type: "failed", stage: "file" }));
}
