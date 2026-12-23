/* Migration replay (T29 gap 2, T29-P1-C529, rebuilt in process by T29-P1-C562; design lab/T29/gap-rls-sql): with no
 * database to read, build a throwaway Postgres from the repo's own migrations and read its catalog with the same
 * collector (as phisc_ro, preflight first) that reads a live database. What it proves: the repo's migrations, applied in
 * order to an empty database, build these tables, policies and grants. It never proves what is deployed, so core holds
 * every pass on it (read_from_migrations) and a fail stands.
 *
 * findMigrationSet(root) -> {status: "found", kind, files: [{rel, abs, up}]} | {status: "none" | "refused", reason}
 *   Only one migration set, read from the project root, in its tool's own order:
 *     supabase  supabase/migrations/<digits>_<name>.sql (Supabase CLI; other names there are skipped, as the CLI does)
 *     prisma    prisma/migrations/<digits>_<name>/migration.sql
 *     plain     migrations/, db/migrations/, database/migrations/, sql/migrations/: Flyway V<version>__<name>.sql
 *               (U<version>__ undo files skipped), golang-migrate <n>_<name>.up.sql (.down.sql skipped), dbmate and
 *               plain <n>_<name>.sql (a dbmate file's `-- migrate:down` section is never applied)
 *   Refused (reason, nothing replayed): two sets in one repo (migration_sets_ambiguous), an order that can't be told
 *   (order_unknown: a .sql file with no version, versions of mixed width or schemes, a duplicate version, Flyway
 *   repeatable R__ files), a symlinked file or folder (symlink), more than FILES_MAX files (too_large: the fact
 *   contract's own maximum for catalog.replay.files), a walk past 50,000 entries (too_large) or past the replay's
 *   deadline (timeout). No size or depth count (T29 RS33, C845): the worker reads the files, under the clock and the
 *   memory limit, and the parent never reads a migration's text in replayCatalog.
 *   Anchored anywhere in the repo by the tool's own config (T29-P1-C534): a postgresql schema.prisma (or package.json
 *   prisma.schema) with migrations/ beside it; supabase/migrations beside a supabase/config.toml; a postgresql
 *   drizzle.config's out folder (journal order, or Drizzle v1 <timestamp>_<name>/migration.sql folders); a compose
 *   Postgres service's /docker-entrypoint-initdb.d mount (.sql in name order; any other file there holds every pass);
 *   Flyway locations, a sqitch plan, dbmate and node-pg-migrate folders. A folder no config anchors is no set.
 *   ORM code migrations (Rails, Django, Laravel, Knex, TypeORM) are not read: a named limit.
 *
 * conditionalDdl(text) -> true when the text holds SQL whose effect can differ between this replay and production:
 *   a DO block, dynamic EXECUTE in PL/pgSQL (not GRANT EXECUTE ON, nor EXECUTE FUNCTION / PROCEDURE in a trigger), a
 *   psql meta-command, or DDL inside a dollar-quoted body (a function that changes policies, RLS, grants or roles when
 *   it is called). Core holds every replayed pass when any file in the chain has one; fails still stand.
 *
 * replayCatalog(root, queries, opts) -> the collector's result shape plus {source: "migrations", replay}, where
 *   replay = {kind, files, applied, conditional_ddl, failed_file}; conditional_ddl is null (unknown, read as true) when
 *   the worker did not read every file. status not_run with reason no_migrations,
 *   postgres_unusable (the engine can't start or be set up here) or the findMigrationSet reason; failed with
 *   replay_failed (a migration errored, its statement count or canary missed, it left a transaction open or the
 *   session changed, the engine died, or files that make tables left none), or with the limit that ended it (T29
 *   RS33): timeout (the clock), memory_limit (CL6 slice 2) or disk_limit (the data folder's cap). Never a partial
 *   catalog: on any failure every query is not_run, so nothing from a half-built database is judged, and a limit is
 *   never a pass (C-C).
 *
 * The engine (T29-P1-C562). The SQL is the repo's own, so it runs as if hostile:
 *   - PGlite (Postgres 18 compiled to WebAssembly), pinned exactly, inside a worker thread (replay-worker.mjs, replay-engine.mjs). No
 *     child process, no server, no socket, no TCP and no Postgres on the machine. Its file system is in memory only
 *     (Emscripten's MEMFS: each file's bytes are a typed array in the worker): nothing it writes reaches the host, and
 *     it is gone when the worker ends. Its data folder is capped (DISK_MAX_MB, T29 RS33). The worker gets an empty environment,
 *     and its console is silenced.
 *   - only the extensions in ALLOWED_EXTENSIONS are registered, so CREATE EXTENSION of anything else (file_fdw, dblink,
 *     pg_net, vector, ...) fails and the replay fails.
 *   - migrations run as custosa_migrator (NOSUPERUSER NOBYPASSRLS CREATEROLE), one session, reset after every file.
 *     That is a role, not a wall: the session's user is the engine's superuser, so a file could switch to it and
 *     back. A file whose text names the session authorization (namesSessionAuth: comments between the words count as
 *     space, escapes are decoded) fails the replay, unrun. Text built at run time (concatenation, chr(), format()) is
 *     not caught; replay-engine.mjs says what that costs (T29-P3-C664 low 1).
 *     The host boundary above holds as the superuser too.
 *   - the clock is the parent's: statement_timeout is not enforced in this engine, so a replay past REPLAY_TIME_MS is
 *     ended by terminating the worker, and reads failed timeout. A worker that dies is a failed replay.
 * Nothing here logs. No row value leaves: the catalog queries read the catalog only. */
import { Worker } from "node:worker_threads";
import { constants as FS_CONSTANTS, lstatSync, readdirSync, readFileSync } from "node:fs";
import { open as openAsync } from "node:fs/promises";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { parse as parseYamlDefault } from "yaml";
import { REPLAY_QUERY_IDS } from "./contracts.mjs";

export const SOURCE = "migrations";
export const ENGINE = "pglite";
/* The fact contract's maximum for catalog.replay.files and applied: a larger set can't be described, so it is refused.
 * Raising it is a core contract change. */
export const FILES_MAX = 2000;
export const REPLAY_TIME_MS = 90_000;
/* The PGlite data folder's cap (T29 RS33). The folder is in the worker's memory (MEMFS), so the memory limit bounds it
 * too, but only through process RSS, which differs by OS; this counts the folder's own bytes. It starts near 40 MB. */
export const DISK_MAX_MB = 512;
/* Tool config files (schema.prisma, compose, package.json, a Drizzle journal, a sqitch plan) are read in the parent,
 * outside the worker's clock and memory limit, so they keep a size bound. Migration files have none. */
export const CONFIG_MAX_BYTES = 1_000_000;
export const MIGRATOR = "custosa_migrator";
/* Trusted extensions that only add types, operators or functions, as PGlite's bundled module names. Nothing else is
 * registered, so anything else (file_fdw, pg_net, pg_graphql, vector, ...) fails to create and the practice stays
 * unknown. plpgsql is built in. */
export const ALLOWED_EXTENSIONS = Object.freeze(["pgcrypto", "uuid-ossp", "citext", "pg_trgm", "btree_gin", "btree_gist",
  "hstore", "ltree", "unaccent", "fuzzystrmatch", "intarray", "cube", "isn", "plpgsql"]);
const BUILT_IN = new Set(["plpgsql"]);
export const ENGINE_MODULES = Object.freeze(ALLOWED_EXTENSIONS.filter((e) => !BUILT_IN.has(e)).map((e) => e.replace(/-/g, "_")));
export const PLAIN_DIRS = Object.freeze(["migrations", "db/migrations", "database/migrations", "sql/migrations"]);
/* A file whose text names the session authorization, anywhere (a statement, a string an EXECUTE or set_config runs, a
 * comment), fails the replay with the file named (T29-P1-C565, T29-P3-C664 low 1). The engine's session user is its
 * superuser, so such a file could act as it and switch back. Any case; between the two words any spacing, an
 * underscore, quotes, and comments (a -- line comment, a nested block comment), which Postgres reads as space, inside a
 * string or not (T29-P1-C569); escapes decoded (below). SESSION_AUTH is the plain-text part; namesSessionAuth adds
 * the rest. */
export const SESSION_AUTH = /session[\s"_]*authorization/i;
/* From each "session", skip spacing, quotes, underscores and comments, then look for "authorization". The skip is
 * local to the two words, so a comment opener earlier in the file (say inside a string, '--' or '/*') can't hide a
 * later match, as stripping every comment first would. An unclosed comment runs to the end. Over-matching fails
 * closed: the file fails and the practice reads unknown. */
/* Escapes are static text too (T29-P3-C667): E'' strings (\xHH, octal, \uXXXX, \UXXXXXXXX, a backslash before any
 * other character) and U& strings or identifiers (\XXXX, \+XXXXXX). Each decoding runs on the whole text, inside a
 * string or not, nested up to three deep, and the check runs on each result. A file that sets its own U& escape
 * character (UESCAPE) is marked outright. */
const C_ESC = { b: " ", f: " ", n: "\n", r: "\r", t: "\t" };
const cp = (h) => { const n = parseInt(h, 16); return n <= 0x10ffff ? String.fromCodePoint(n) : ""; };
const decodeE = (t) => t.replace(/\\(?:[xX]([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([\s\S]))/g,
  (_, x, o, u, U, c) => x ? cp(x) : o ? String.fromCodePoint(parseInt(o, 8) & 0xff) : u ? cp(u) : U ? cp(U) : (C_ESC[c] ?? c));
const decodeU = (t) => t.replace(/\\(?:\+([0-9a-fA-F]{6})|([0-9a-fA-F]{4})|(\\))/g, (_, six, four, bs) => bs ? "\\" : cp(six ?? four));
export function namesSessionAuth(text) {
  text = String(text);
  if (namesPlain(text) || /\buescape\b/i.test(text)) return true;
  if (!text.includes("\\")) return false;
  let level = [text];
  const seen = new Set(level);
  for (let depth = 0; depth < 3 && level.length; depth++) {
    const next = [];
    for (const t of level) for (const d of [decodeE(t), decodeU(t)]) {
      if (seen.has(d)) continue;
      if (namesPlain(d)) return true;
      seen.add(d); if (d.includes("\\")) next.push(d);
    }
    level = next;
  }
  return false;
}
/* The skips share one budget of about two passes over the text, so the check is linear whatever the file holds (a
 * file of "session/*" repeated would otherwise scan to the end from each one; T29-P3-C668). Past the budget the file
 * counts as naming it: fail closed. A real migration spends a few characters per "session". */
export const SKIP_BUDGET = (length) => 2 * length + 10_000;
function namesPlain(text) {
  if (SESSION_AUTH.test(text)) return true;
  const low = text.toLowerCase();
  let budget = SKIP_BUDGET(low.length);
  for (let i = low.indexOf("session"); i !== -1; i = low.indexOf("session", i + 1)) {
    let j = i + 7;
    for (;;) {
      if (--budget < 0) return true;
      if (j < low.length && /[\s"_]/.test(low[j])) { j++; continue; }
      if (low.startsWith("--", j)) {
        while (j < low.length && low[j] !== "\n" && low[j] !== "\r") { if (--budget < 0) return true; j++; }
        continue;
      }
      if (low.startsWith("/*", j)) {
        let depth = 0;
        do {
          if (--budget < 0) return true;
          if (low.startsWith("/*", j)) { depth++; j += 2; } else if (low.startsWith("*/", j)) { depth--; j += 2; } else j++;
        } while (depth > 0 && j < low.length);
        continue;
      }
      break;
    }
    if (low.startsWith("authorization", j)) return true;
  }
  return false;
}

const notRunAll = (queries, reason) => queries.map((q) => ({ query_id: q.query_id, status: "not_run", reason, rows: [] }));

/* ---------------------------------------------------------------- finding and ordering the set */

function isDir(p) { try { return lstatSync(p).isDirectory(); } catch { return false; } }
function isLink(p) { try { return lstatSync(p).isSymbolicLink(); } catch { return false; } }
const exists = (p) => { try { lstatSync(p); return true; } catch { return false; } };

/* Compares two version tuples of digit strings, numerically. */
function compareVersions(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = BigInt(a[i] ?? "0"), y = BigInt(b[i] ?? "0");
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

const DOWN = /(^|[._-])(down|rollback|undo|revert)\.sql$/i;

/* One plain folder's files -> {files: [{name, version, up}]} or {refused: reason}. */
function orderPlain(names) {
  const out = [];
  const schemes = new Set();
  for (const name of names) {
    if (!name.toLowerCase().endsWith(".sql")) continue;
    let m;
    if ((m = /^U\d+(?:[._]\d+)*__.+\.sql$/.exec(name))) continue; // Flyway undo
    if (/^R__.+\.sql$/.test(name)) return { refused: "order_unknown" }; // Flyway repeatable: applied by checksum
    if ((m = /^V(\d+(?:[._]\d+)*)__.+\.sql$/.exec(name))) { schemes.add("flyway"); out.push({ name, version: m[1].split(/[._]/) }); continue; }
    if (DOWN.test(name)) continue;
    if ((m = /^(\d+)[_-].+\.sql$/.exec(name))) {
      schemes.add(/\.up\.sql$/i.test(name) ? "updown" : "numbered");
      out.push({ name, version: [m[1]], });
      continue;
    }
    return { refused: "order_unknown" }; // a .sql file with no version: its place in the order can't be told
  }
  if (schemes.size > 1) return { refused: "order_unknown" };
  // 1_x.sql beside 0002_y.sql: numeric and lexical order may differ. Numeric is the runners' rule (golang-migrate and
  // dbmate parse the number), so it is taken; two equal numbers can't be ordered and refuse below.
  out.sort((a, b) => compareVersions(a.version, b.version));
  for (let i = 1; i < out.length; i++) if (compareVersions(out[i - 1].version, out[i].version) === 0) return { refused: "order_unknown" };
  return { files: out };
}

/* C534 part 1: a set the repo's own tool config anchors, anywhere in the repo (a monorepo's packages/db), as well as
 * the root folders above. The walk never follows a symlink (so no loop: lstat, and a symlinked folder is skipped), is
 * bounded by WALK_MAX_ENTRIES and by the replay's deadline (T29 RS33: no depth count; the path length limit bounds the
 * recursion), and skips dependency, build, docs, example and test folders (R7: SQL there never ran). A folder no config
 * anchors (a bare src/db/migrations) is no set. */
const WALK_SKIP = new Set(["node_modules", ".git", "vendor", "dist", "build", "out", ".next", ".nuxt", ".turbo", ".cache",
  "coverage", "target", "__pycache__", ".venv", "venv", "docs", "doc", "examples", "example", "test", "tests", "__tests__",
  "fixtures", "__fixtures__", "e2e", "spec", "samples", "sample", "tmp"]);
export const WALK_MAX_ENTRIES = 50_000;
const COMPOSE = /^(docker-)?compose(\.[\w-]+)?\.ya?ml$/i;
const DRIZZLE = /^drizzle\.config\.(ts|mts|cts|js|mjs|cjs|json)$/;
const readText = (p) => { try { const st = lstatSync(p); return st.isFile() && st.size <= CONFIG_MAX_BYTES ? readFileSync(p, "utf8") : null; } catch { return null; } };

class WalkStop extends Error { constructor(reason) { super(reason); this.reason = reason; } }
function walkAnchors(root, deadline) {
  const found = { prismaSchemas: [], supabaseConfigs: [], drizzle: [], compose: [], flyway: [], sqitch: [], packageJson: [], dotenv: [] };
  let entries = 0;
  const visit = (rel) => {
    let names;
    try { names = readdirSync(rel ? join(root, ...rel.split("/")) : root).sort(); } catch { return; }
    for (const name of names) {
      if (++entries > WALK_MAX_ENTRIES) throw new WalkStop("too_large");
      if (Date.now() > deadline) throw new WalkStop("timeout");
      const r = rel ? `${rel}/${name}` : name;
      const abs = join(root, ...r.split("/"));
      let st;
      try { st = lstatSync(abs); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) { if (!WALK_SKIP.has(name.toLowerCase())) visit(r); continue; }
      if (!st.isFile()) continue;
      if (name === "schema.prisma") found.prismaSchemas.push(r);
      else if (name === "config.toml" && rel.split("/").pop() === "supabase") found.supabaseConfigs.push(r);
      else if (DRIZZLE.test(name)) found.drizzle.push(r);
      else if (COMPOSE.test(name)) found.compose.push(r);
      else if (name === "flyway.conf" || name === "flyway.toml") found.flyway.push(r);
      else if (name === "sqitch.plan") found.sqitch.push(r);
      else if (name === "package.json") found.packageJson.push(r);
      else if (name === ".env") found.dotenv.push(r);
    }
  };
  visit("");
  return found;
}

const dirOf = (rel) => rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
/* A path a config names, relative to the config's folder, kept inside the repo; null when it leaves the repo or is absolute. */
function inside(baseRel, p) {
  if (typeof p !== "string" || !p || /^([A-Za-z]:)?[\\/]/.test(p) || p.includes("\0")) return null;
  const parts = [];
  for (const seg of [...(baseRel ? baseRel.split("/") : []), ...p.replace(/\\/g, "/").split("/")]) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") { if (!parts.length) return null; parts.pop(); continue; }
    parts.push(seg);
  }
  return parts.join("/");
}
const linkOnPath = (root, rel) => rel.split("/").some((_, i, parts) => isLink(join(root, ...parts.slice(0, i + 1))));

function supabaseSet(root, dirRel) {
  const abs = join(root, ...dirRel.split("/"));
  if (!isDir(abs)) return null;
  const files = [];
  for (const name of readdirSync(abs).sort()) {
    const m = /^(\d+)_.*\.sql$/.exec(name);
    if (m) files.push({ rel: `${dirRel}/${name}`, version: [m[1]] });
  }
  if (!files.length) return null;
  files.sort((a, b) => compareVersions(a.version, b.version));
  const dup = files.some((f, i) => i > 0 && compareVersions(files[i - 1].version, f.version) === 0);
  return dup ? { refused: "order_unknown" } : { kind: "supabase", files };
}

const PG_PROVIDERS = ["postgresql", "postgres"];
function prismaSet(root, dirRel, schemaProvider = null) {
  const abs = join(root, ...dirRel.split("/"));
  if (!isDir(abs)) return null;
  const files = [];
  for (const name of readdirSync(abs).sort()) {
    if (!/^\d+_/.test(name) || !isDir(join(abs, name))) continue;
    if (exists(join(abs, name, "migration.sql"))) files.push({ rel: `${dirRel}/${name}/migration.sql` });
  }
  if (!files.length) return null;
  // C637 f3: a set Prisma wrote for another database (MySQL backticks, SQLite) is not Postgres SQL: no set, with its
  // own reason. The lock file, else the schema's datasource, names the provider; neither: taken as before.
  let provider = null;
  const lock = readText(join(abs, "migration_lock.toml"));
  const m = lock && /^\s*provider\s*=\s*["']([^"']*)["']/m.exec(lock);
  provider = m ? m[1].toLowerCase() : schemaProvider;
  if (provider && !PG_PROVIDERS.includes(provider)) return { none: "provider_not_postgres" };
  return { kind: "prisma", files }; // Prisma applies its folders in name order
}
function prismaProvider(text) {
  const ds = text && /datasource\s+\w+\s*\{([^}]*)\}/.exec(text);
  const m = ds && /^\s*provider\s*=\s*"([^"]+)"/m.exec(ds[1]);
  return m ? m[1].toLowerCase() : null;
}

function plainSet(root, dirRel) {
  const abs = join(root, ...dirRel.split("/"));
  if (!isDir(abs)) return null;
  const names = readdirSync(abs).filter((n) => n.toLowerCase().endsWith(".sql"));
  if (!names.length) return null;
  const o = orderPlain(names);
  return o.refused ? o : { kind: "plain", files: o.files.map((f) => ({ rel: `${dirRel}/${f.name}` })) };
}

/* Drizzle Kit: a journal (meta/_journal.json, entries in idx order, <tag>.sql) when there is one (R4); Drizzle v1 has
 * none, and each migration is a <timestamp>_<name> folder with migration.sql, in folder-name order (R4's twin). Loose
 * .sql files with no journal can't be ordered. */
function drizzleSet(root, dirRel) {
  const abs = join(root, ...dirRel.split("/"));
  if (!isDir(abs)) return null;
  const journal = readText(join(abs, "meta", "_journal.json"));
  if (journal !== null) {
    let entries;
    try { entries = JSON.parse(journal).entries; } catch { return { refused: "order_unknown" }; }
    if (!Array.isArray(entries) || !entries.length) return null;
    const idx = entries.map((e) => e?.idx);
    if (entries.some((e) => !Number.isInteger(e?.idx) || typeof e?.tag !== "string" || !/^[\w.-]+$/.test(e.tag))
      || new Set(idx).size !== idx.length) return { refused: "order_unknown" };
    const files = [...entries].sort((a, b) => a.idx - b.idx).map((e) => ({ rel: `${dirRel}/${e.tag}.sql` }));
    if (files.some((f) => !exists(join(root, ...f.rel.split("/"))))) return { refused: "order_unknown" };
    return { kind: "plain", files };
  }
  const names = readdirSync(abs).sort();
  const folders = names.filter((n) => /^\d{8,}/.test(n) && isDir(join(abs, n)) && exists(join(abs, n, "migration.sql")));
  if (folders.length) {
    if (names.some((n) => n.toLowerCase().endsWith(".sql"))) return { refused: "order_unknown" };
    return { kind: "plain", files: folders.map((n) => ({ rel: `${dirRel}/${n}/migration.sql` })) };
  }
  return names.some((n) => n.toLowerCase().endsWith(".sql")) ? { refused: "order_unknown" } : null;
}
function drizzleConfig(text) {
  if (!text) return null;
  const dialect = /\bdialect\s*:\s*["'`]([\w-]+)["'`]/.exec(text)?.[1] ?? /\bdriver\s*:\s*["'`]([\w-]+)["'`]/.exec(text)?.[1];
  if (!dialect || !["postgresql", "pg", "postgres"].includes(dialect.toLowerCase())) return null;
  const outs = [...text.matchAll(/\bout\s*:\s*["'`]([^"'`$]+)["'`]/g)].map((m) => m[1]);
  if (outs.length > 1) return { refused: "order_unknown" };
  return { out: outs[0] ?? "drizzle" };
}

/* A compose service on a Postgres image that mounts a folder (or one file) on /docker-entrypoint-initdb.d: its .sql
 * files in name order, as the image's entrypoint runs them. Any .sh, .sql.gz or other file there holds every replayed
 * pass (the hold rides on conditional_ddl), since it runs too and isn't replayed. */
const PG_IMAGE = /(^|\/)(postgres|postgis|timescaledb|pgvector)(:|@|$)|supabase\/postgres/i;
function composeSets(root, rel, parseYaml) {
  const text = readText(join(root, ...rel.split("/")));
  if (!text) return [];
  let doc;
  try { doc = parseYaml(text); } catch { return []; }
  const out = [];
  for (const svc of Object.values(doc?.services ?? {})) {
    if (!svc || typeof svc !== "object" || !PG_IMAGE.test(String(svc.image ?? ""))) continue;
    for (const v of Array.isArray(svc.volumes) ? svc.volumes : []) {
      let source, target;
      if (typeof v === "string") [source, target] = v.split(":");
      else if (v && typeof v === "object" && v.type === "bind") ({ source, target } = v);
      if (typeof target !== "string" || !/^\/docker-entrypoint-initdb\.d(\/[^/]+)?\/?$/.test(target)) continue;
      if (typeof source !== "string" || !/^\.{1,2}(\/|$)/.test(source)) continue; // a named volume or absolute path
      const srcRel = inside(dirOf(rel), source);
      if (srcRel === null || srcRel === "") continue; // out of the repo, or the repo root itself: not a set
      if (linkOnPath(root, srcRel)) { out.push({ refused: "symlink" }); continue; }
      const abs = join(root, ...srcRel.split("/"));
      if (isDir(abs)) {
        const names = readdirSync(abs).sort().filter((n) => !n.startsWith("."));
        const sql = names.filter((n) => /\.sql$/i.test(n));
        if (!sql.length) continue;
        out.push({ kind: "plain", dir: srcRel, hold: names.length !== sql.length, files: sql.map((n) => ({ rel: `${srcRel}/${n}` })) });
      } else if (exists(abs)) {
        if (/\.sql$/i.test(srcRel)) out.push({ kind: "plain", dir: srcRel, files: [{ rel: srcRel }] });
        // one script mounted alone: nothing to replay, so no set from it
      }
    }
  }
  return out;
}

/* Flyway: flyway.locations (conf) or locations (toml), one filesystem: location. */
function flywayDir(rel, text) {
  if (!text) return null;
  const m = /^\s*flyway\.locations\s*=\s*(.+)$/m.exec(text) ?? /^\s*locations\s*=\s*\[([^\]]*)\]/m.exec(text);
  if (!m) return null;
  const locs = m[1].split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  if (locs.length !== 1 || !locs[0].startsWith("filesystem:")) return locs.length > 1 ? { refused: "order_unknown" } : null;
  return { dir: inside(dirOf(rel), locs[0].slice("filesystem:".length)) };
}

/* sqitch: deploy/<change>.sql in the plan's order. */
function sqitchSet(root, rel) {
  const text = readText(join(root, ...rel.split("/")));
  if (!text) return null;
  const base = dirOf(rel);
  const files = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("%") || t.startsWith("#") || t.startsWith("@")) continue;
    const name = /^([A-Za-z0-9_][\w./-]*)/.exec(t)?.[1];
    if (!name || name.includes("..")) return { refused: "order_unknown" };
    files.push({ rel: base ? `${base}/deploy/${name}.sql` : `deploy/${name}.sql` });
  }
  if (!files.length) return null;
  if (new Set(files.map((f) => f.rel)).size !== files.length) return { refused: "order_unknown" }; // a reworked change
  if (files.some((f) => !exists(join(root, ...f.rel.split("/"))))) return { refused: "order_unknown" };
  return { kind: "plain", files };
}

/* dbmate (--migrations-dir, -d, DBMATE_MIGRATIONS_DIR) and node-pg-migrate (--migrations-dir, -m, or the
 * "migrations-dir" key): a folder they name. node-pg-migrate's code migrations (.js, .ts) are not read: no set. */
function runnerDirs(root, found) {
  const out = [];
  for (const rel of found.packageJson) {
    let pkg;
    try { pkg = JSON.parse(readText(join(root, ...rel.split("/"))) ?? "null"); } catch { continue; }
    for (const script of Object.values(pkg?.scripts ?? {})) {
      if (typeof script !== "string") continue;
      for (const m of script.matchAll(/\b(dbmate|node-pg-migrate)\b[^&|;]*?(?:--migrations-dir[ =]|-[dm] )\s*["']?([^\s"'&|;]+)/g))
        out.push({ dir: inside(dirOf(rel), m[2]), tool: m[1] });
    }
    if (typeof pkg?.prisma?.schema === "string") out.push({ prismaSchema: inside(dirOf(rel), pkg.prisma.schema) });
  }
  for (const rel of found.dotenv) {
    const m = /^\s*DBMATE_MIGRATIONS_DIR\s*=\s*["']?([^\s"'#]+)/m.exec(readText(join(root, ...rel.split("/"))) ?? "");
    if (m) out.push({ dir: inside(dirOf(rel), m[1]), tool: "dbmate" });
  }
  return out;
}

/* opts.deadline: the walk stops past it (refused timeout). opts.read (default true): each file's text read here, as
 * {up}. replayCatalog passes read false: the parent then only checks each file (a regular file, no symlink), and the
 * worker reads the text under the clock and the memory limit. */
export function findMigrationSet(root, { parseYaml = parseYamlDefault, deadline = Infinity, read = true } = {}) {
  const sets = [];
  let refused = null;
  const taken = new Set();
  const add = (dirRel, s) => {
    if (!s) return;
    if (s.refused) { refused ??= s.refused; return; }
    if (s.none) { taken.add(dirRel); sets.push(s); return; }
    if (taken.has(dirRel)) return; // the same folder found twice (the root rule and its config) is one set
    taken.add(dirRel);
    sets.push(s);
  };
  const guarded = (dirRel, fn) => {
    if (dirRel === null) return;
    if (linkOnPath(root, dirRel)) { refused ??= "symlink"; return; }
    add(dirRel, fn(dirRel));
  };
  // the root folders, as before
  guarded("supabase/migrations", (d) => supabaseSet(root, d));
  guarded("prisma/migrations", (d) => prismaSet(root, d, prismaProvider(readText(join(root, "prisma", "schema.prisma")))));
  for (const dir of PLAIN_DIRS) guarded(dir, (d) => plainSet(root, d));
  // the folders a tool's config anchors
  let found;
  try { found = walkAnchors(root, deadline); } catch (e) { return { status: "refused", reason: e instanceof WalkStop ? e.reason : "too_large" }; }
  for (const rel of found.supabaseConfigs) guarded(`${dirOf(rel)}/migrations`, (d) => supabaseSet(root, d));
  const schemas = [...found.prismaSchemas];
  const runners = runnerDirs(root, found);
  for (const r of runners) if (r.prismaSchema) schemas.push(r.prismaSchema);
  for (const rel of schemas) {
    if (rel === null) continue;
    const provider = prismaProvider(readText(join(root, ...rel.split("/"))));
    const mig = dirOf(rel) ? `${dirOf(rel)}/migrations` : "migrations";
    if (!isDir(join(root, ...mig.split("/")))) continue;
    if (provider && !PG_PROVIDERS.includes(provider)) { add(mig, { none: "provider_not_postgres" }); continue; }
    guarded(mig, (d) => prismaSet(root, d, provider));
  }
  for (const rel of found.drizzle) {
    const cfg = drizzleConfig(readText(join(root, ...rel.split("/"))));
    if (!cfg) continue;
    if (cfg.refused) { refused ??= cfg.refused; continue; }
    guarded(inside(dirOf(rel), cfg.out), (d) => drizzleSet(root, d));
  }
  for (const rel of found.compose) for (const s of composeSets(root, rel, parseYaml)) add(s.dir ?? rel, s);
  for (const rel of found.flyway) {
    const f = flywayDir(rel, readText(join(root, ...rel.split("/"))));
    if (!f) continue;
    if (f.refused) { refused ??= f.refused; continue; }
    guarded(f.dir, (d) => plainSet(root, d));
  }
  for (const rel of found.sqitch) add(`${dirOf(rel)}/deploy`, sqitchSet(root, rel));
  for (const r of runners) {
    if (!r.dir && r.dir !== "") continue;
    guarded(r.dir, (d) => {
      const abs = join(root, ...d.split("/"));
      if (isDir(abs) && readdirSync(abs).some((n) => /\.(c|m)?(js|ts)$/i.test(n))) return null; // code migrations
      return plainSet(root, d);
    });
  }
  const real = sets.filter((s) => !s.none);
  if (real.length > 1) return { status: "refused", reason: "migration_sets_ambiguous" };
  if (refused) return { status: "refused", reason: refused };
  if (!real.length) return { status: "none", reason: sets.length ? sets[0].none : "no_migrations" };
  const set = real[0];
  if (set.files.length > FILES_MAX) return { status: "refused", reason: "too_large" };
  const files = [];
  for (const f of set.files) {
    const abs = join(root, ...f.rel.split("/"));
    let st;
    try { st = lstatSync(abs); } catch { return { status: "refused", reason: "unreadable" }; }
    if (st.isSymbolicLink()) return { status: "refused", reason: "symlink" };
    if (!st.isFile()) return { status: "refused", reason: "unreadable" };
    if (!read) { files.push({ rel: f.rel, abs }); continue; }
    let text;
    try { text = readFileSync(abs, "utf8"); } catch { return { status: "refused", reason: "unreadable" }; }
    files.push({ rel: f.rel, abs, up: migrationUp(text) });
  }
  return { status: "found", kind: set.kind, files, ...(set.hold ? { hold: true } : {}) };
}

/* The SQL a migration file's text runs: its up section, pg_dump's restrict lines dropped. */
export const migrationUp = (text) => dumpRestrictStripped(upSection(text));

/* C534: pg_dump (13.22, 14.19, 15.14, 16.10, 17.6 and later) writes a `\restrict <key>` line and an `\unrestrict <key>`
 * line into a plain dump, as psql meta-commands. In a file pg_dump wrote (its header line), exactly those whole lines are
 * dropped; any other backslash line stays, so it still holds passes (conditionalDdl) and fails to apply. */
const DUMP_HEADER = /^--\s*PostgreSQL database dump\s*$/m;
const DUMP_RESTRICT = /^\\(?:un)?restrict[ \t]+[A-Za-z0-9]+[ \t]*\r?$/gm;
export function dumpRestrictStripped(text) {
  return DUMP_HEADER.test(text) ? text.replace(DUMP_RESTRICT, "") : text;
}

/* dbmate: only the `-- migrate:up` section runs; a file without the markers runs whole. */
export function upSection(text) {
  const up = /^--\s*migrate:up\b.*$/m.exec(text);
  const down = /^--\s*migrate:down\b.*$/m.exec(text);
  if (!up && !down) return text;
  if (!up) return "";
  const start = up.index + up[0].length;
  const end = down && down.index > up.index ? down.index : text.length;
  return text.slice(start, end);
}

/* ---------------------------------------------------------------- conditional DDL */

/* Comments and quoted literals blanked, dollar-quoted bodies returned apart. */
function splitSql(text) {
  let code = "";
  const bodies = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i], n = text[i + 1];
    if (c === "-" && n === "-") { const e = text.indexOf("\n", i); i = e < 0 ? text.length : e; code += " "; continue; }
    if (c === "/" && n === "*") {
      let depth = 1, j = i + 2;
      while (j < text.length && depth > 0) {
        if (text[j] === "/" && text[j + 1] === "*") { depth++; j += 2; } else if (text[j] === "*" && text[j + 1] === "/") { depth--; j += 2; } else j++;
      }
      i = j; code += " "; continue;
    }
    if (c === "'") { // standard string; '' inside it is a quote, E'' backslashes are treated the same way here
      let j = i + 1;
      while (j < text.length) { if (text[j] === "'" && text[j + 1] === "'") j += 2; else if (text[j] === "\\" && /E$/i.test(code)) j += 2; else if (text[j] === "'") break; else j++; }
      code += "''"; i = j + 1; continue;
    }
    if (c === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(text.slice(i, i + 64));
      if (m && !/[A-Za-z0-9_]$/.test(code)) {
        const tag = m[0];
        const end = text.indexOf(tag, i + tag.length);
        const stop = end < 0 ? text.length : end;
        bodies.push(text.slice(i + tag.length, stop));
        code += " $body$ "; i = stop + tag.length; continue;
      }
    }
    code += c; i++;
  }
  return { code, bodies };
}

/* DDL in a body, in every form Postgres takes (T29 RS32): OR REPLACE and the object modifiers between CREATE and the
 * object (MATERIALIZED, RECURSIVE, UNLOGGED, CONSTRAINT, EVENT, DEFAULT), triggers, rules, procedures and publications
 * (the realtime publication is read), REASSIGN or DROP OWNED (P2 C1024 low 1), and SET LOCAL or SESSION ROLE. A temporary table is not: it
 * changes nothing a later catalog read sees. */
const DDL_IN_BODY = new RegExp([
  String.raw`\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?((MATERIALIZED|RECURSIVE|UNLOGGED|CONSTRAINT|EVENT|DEFAULT)\s+)?`
    + String.raw`(POLICY|TABLE|ROLE|USER|GROUP|SCHEMA|VIEW|FUNCTION|PROCEDURE|EXTENSION|TRIGGER|RULE|PUBLICATION|PRIVILEGES)\b`,
  String.raw`\bROW\s+LEVEL\s+SECURITY\b`, String.raw`\b(GRANT|REVOKE)\b`, String.raw`\b(REASSIGN|DROP)\s+OWNED\b`,
  String.raw`\bSET\s+((LOCAL|SESSION)\s+)?ROLE\b`, String.raw`\bSESSION\s+AUTHORIZATION\b`,
].join("|"), "i");
const DYNAMIC_EXECUTE = /\bEXECUTE\b(?!\s+(ON|FUNCTION|PROCEDURE)\b)/i;

export function conditionalDdl(text) {
  if (/^\s*\\/m.test(text)) return true; // psql meta-command (\if, \gexec, \i): not SQL the server runs as written
  const { code, bodies } = splitSql(text);
  if (/\bDO\s+(\$body\$|''|LANGUAGE\b)/i.test(code)) return true;
  if (/\bDO\b\s*$/i.test(code)) return true;
  for (const b of bodies) {
    // A body may hold nested literals; look at its own code the same way.
    const inner = splitSql(b);
    const seen = [inner.code, ...inner.bodies].join("\n");
    if (DYNAMIC_EXECUTE.test(seen) || DDL_IN_BODY.test(seen)) return true;
  }
  return false;
}

/* ---------------------------------------------------------------- the engine */

const quoteIdent = (s) => `"${String(s).replace(/"/g, '""')}"`;
const quoteLit = (s) => `'${String(s).replace(/'/g, "''")}'`;

/* What Supabase makes before any migration runs: its roles, the auth and storage schemas with the names policies call,
 * and its default grants on public. Stubs define names only; a judge reads policy text, never a stub's result. */
export const STUB_EXTENSIONS = Object.freeze(["uuid-ossp", "pgcrypto"]);
const ROLE_STUBS = `
CREATE ROLE anon NOLOGIN NOINHERIT;
CREATE ROLE authenticated NOLOGIN NOINHERIT;
CREATE ROLE service_role NOLOGIN NOINHERIT BYPASSRLS;
CREATE ROLE authenticator NOLOGIN NOINHERIT;
CREATE ROLE supabase_auth_admin NOLOGIN;
CREATE ROLE supabase_storage_admin NOLOGIN;
CREATE ROLE dashboard_user NOLOGIN;
GRANT anon, authenticated, service_role TO authenticator;
GRANT anon, authenticated, service_role, authenticator TO ${MIGRATOR} WITH ADMIN OPTION;
CREATE SCHEMA auth AUTHORIZATION ${MIGRATOR};
CREATE SCHEMA storage AUTHORIZATION ${MIGRATOR};
CREATE SCHEMA extensions AUTHORIZATION ${MIGRATOR};
GRANT USAGE ON SCHEMA auth, storage, extensions TO anon, authenticated, service_role;
`;
/* C637 f1: a stub extension the machine's Postgres lacks is skipped, so the replay goes on; a migration that needs it
 * then stops at its own file, which is named. Names come from a fixed list (tests pass their own), quoted as idents. */
function extensionStubs(names) {
  return names.map((n) => `DO $ext$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_available_extensions WHERE name = ${quoteLit(n)}) THEN
  CREATE EXTENSION IF NOT EXISTS "${String(n).replace(/"/g, '""')}" WITH SCHEMA extensions; END IF; END $ext$;`).join("\n");
}
const AUTH_STUBS = `
SET ROLE ${MIGRATOR};
CREATE TABLE auth.users (id uuid PRIMARY KEY, email text, role text, raw_user_meta_data jsonb, raw_app_meta_data jsonb,
  created_at timestamptz, updated_at timestamptz);
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS 'SELECT NULL::uuid';
CREATE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS 'SELECT NULL::text';
CREATE FUNCTION auth.email() RETURNS text LANGUAGE sql STABLE AS 'SELECT NULL::text';
CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS 'SELECT NULL::jsonb';
CREATE TABLE storage.buckets (id text PRIMARY KEY, name text, owner uuid, public boolean DEFAULT false,
  created_at timestamptz, updated_at timestamptz, file_size_limit bigint, allowed_mime_types text[]);
CREATE TABLE storage.objects (id uuid PRIMARY KEY, bucket_id text, name text, owner uuid, metadata jsonb,
  path_tokens text[], created_at timestamptz, updated_at timestamptz, last_accessed_at timestamptz);
CREATE FUNCTION storage.foldername(name text) RETURNS text[] LANGUAGE sql IMMUTABLE AS 'SELECT string_to_array(name, ''/'')';
CREATE FUNCTION storage.filename(name text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT NULL::text';
CREATE FUNCTION storage.extension(name text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT NULL::text';
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage.buckets ENABLE ROW LEVEL SECURITY;
GRANT ALL ON ALL TABLES IN SCHEMA storage TO anon, authenticated, service_role;
RESET ROLE;
`;
/* Supabase's default grants on public. A set that names Supabase's roles runs on Supabase, where tables get these
 * grants; leaving them out would hide a real grant to anon and could read as a least-grants pass. */
const SUPABASE_GRANTS = `
SET ROLE ${MIGRATOR};
GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO anon, authenticated, service_role;
RESET ROLE;
`;
/* C637 f2: a Prisma or plain set hosted on Supabase names its roles or auth.uid(); it gets the same stubs as a Supabase
 * set, default grants included. Stubs define names only; a judge reads policy text, never a stub's result. */
const NAMES_SUPABASE = /\b(?:anon|authenticated|service_role)\b|\bauth\s*\.\s*(?:uid|role|email|jwt|users)\b|\bstorage\s*\.\s*(?:objects|buckets|foldername)\b/i;
/* The SQL a set runs, with comments and quoted values set aside: a word there names nothing (T29 FP16, P2 C1107
 * med 1). Dollar-quoted bodies are read the same way, each split again, so a function that calls auth.uid() still
 * names it. */
function namedSql(text) {
  const { code, bodies } = splitSql(text);
  return [code, ...bodies.map(namedSql)].join("\n");
}
const namesSupabase = (text) => NAMES_SUPABASE.test(namedSql(text));
const stubsText = (extensions) => ROLE_STUBS + extensionStubs(extensions) + AUTH_STUBS + SUPABASE_GRANTS;
export function stubsFor(set, extensions = STUB_EXTENSIONS) {
  if (set.kind !== "supabase" && !set.files.some((f) => namesSupabase(f.up))) return "";
  return stubsText(extensions);
}
export const SUPABASE_STUBS = stubsFor({ kind: "supabase", files: [] });

/* The statements a file holds, as the engine counts them: top-level SQL between semicolons, comments, quoted literals and
 * dollar-quoted bodies set aside. A body the count can't see (a BEGIN ATOMIC function) gives a different number from
 * the engine's, and the file fails: never the other way round. */
export function statementCount(text) {
  return splitSql(text).code.split(";").filter((s) => s.trim() !== "").length;
}

/* ---------------------------------------------------------------- the replay */

/* The last few replays, by a hash of the set's kind and hold, every file's path and a hash of its bytes, and the query texts: a
 * check run again on unchanged migrations reuses the catalog instead of building another engine. Only applied replays
 * are kept, and only when the worker read the same bytes the parent hashed; a failure is tried again next time. */
const CACHE_MAX = 4;
const cache = new Map();
function cacheKey(set, hashes, list) {
  const h = createHash("sha256").update(set.kind).update("\0").update(set.hold ? "hold" : "").update("\0");
  set.files.forEach((f, i) => h.update(f.rel).update("\0").update(hashes[i]).update("\0"));
  for (const q of list) h.update(String(q.query_id)).update("\0").update(String(q.sql)).update("\0").update(String(q.row_limit ?? "")).update("\0");
  return h.digest("hex");
}
export function clearReplayCache() { cache.clear(); }

/* Each file's sha256, read in 1 MB pieces (no symlink followed), so the parent holds no file's text and stops at the
 * deadline (T29 RS33) -> [hex] | {reason: "timeout" | "unreadable"}. The reads are async, so a huge file never holds the
 * event loop for the replay's clock (T29-P3-C1447 med 1): timers and other work run between pieces. */
const HASH_PIECE = 1 << 20;
async function hashFiles(files, deadline) {
  const buf = Buffer.allocUnsafe(HASH_PIECE);
  const out = [];
  for (const f of files) {
    if (Date.now() > deadline) return { reason: "timeout" };
    let fh;
    try { fh = await openAsync(f.abs, FS_CONSTANTS.O_RDONLY | (FS_CONSTANTS.O_NOFOLLOW ?? 0) | (FS_CONSTANTS.O_NONBLOCK ?? 0)); }
    catch { return { reason: "unreadable" }; }
    try {
      const h = createHash("sha256");
      for (;;) {
        if (Date.now() > deadline) return { reason: "timeout" };
        let n;
        try { ({ bytesRead: n } = await fh.read(buf, 0, HASH_PIECE, null)); } catch { return { reason: "unreadable" }; }
        if (n === 0) break;
        h.update(buf.subarray(0, n));
      }
      out.push(h.digest("hex"));
    } finally { await fh.close().catch(() => {}); }
  }
  return out;
}

/* In the worker (T29 RS33): each file read and its SQL looked at, under the replay's clock and memory limit, never in
 * the parent -> {files: [{rel, up, statements, makesTables, setsSessionUser}], hashes, conditional_ddl, stubs}.
 * onFile(at) is called before each file's prep, so a cut while a file is read or looked at names that file
 * (T29-P3-C1467 low 1). All of a file's prep, its SQL looked at included, is that file's: a throw anywhere in it
 * throws {at: index}. */
export function prepareSet(set, stubExtensions = STUB_EXTENSIONS, onFile = () => {}) {
  const files = [], hashes = [];
  let conditional = Boolean(set.hold), named = set.kind === "supabase";
  set.files.forEach((f, at) => {
    onFile(at);
    try { // the whole prep, so a file too big to turn into text is named, not file 0 (T29-P3-C1447 low 2)
      const st = lstatSync(f.abs);
      if (st.isSymbolicLink() || !st.isFile()) throw new Error("unreadable");
      const buf = readFileSync(f.abs);
      const up = migrationUp(buf.toString("utf8"));
      hashes.push(createHash("sha256").update(buf).digest("hex"));
      files.push({ rel: f.rel, up, statements: statementCount(up),
        makesTables: /\bCREATE\s+(?:UNLOGGED\s+)?TABLE\b/i.test(splitSql(up).code), setsSessionUser: namesSessionAuth(up) });
      conditional = conditional || conditionalDdl(up);
      named = named || namesSupabase(up);
    } catch { throw Object.assign(new Error("unreadable"), { at }); }
  });
  return { files, hashes, conditional_ddl: conditional, stubs: named ? stubsText(stubExtensions) : "" };
}

const WORKER = new URL("./replay-worker.mjs", import.meta.url);

/* The replay's memory limit (T29 CL6 slice 2, C1067, C692). PGlite's memory is WebAssembly memory, outside the worker's
 * V8 heap, so a resourceLimits cap can't bound it (a replay uses 35 to 41 MB of heap and 0.6 to 1.2 GB of WebAssembly
 * memory; the table bomb takes the process to about 2.5 GB). So the parent samples process RSS every
 * MEMORY_SAMPLE_MS while the worker runs, and a rise of more than MEMORY_RISE_MB over the RSS read just before it
 * started ends the worker, as the clock does. RSS is process-wide, so the rise is what counts, not the figure. A rise
 * can overshoot by what one sample period allocates; PGlite's own 2 GB WebAssembly maximum bounds that. */
export const MEMORY_RISE_MB = 1536;
const MEMORY_SAMPLE_MS = 100;

/* Runs the worker on the parent's clock -> {outcome: "done", result} | {outcome: "setup" | "file" | "empty" | "capped"
 * | "memory" | "disk" | "died"}, with applied = the files that applied cleanly, at = the file the worker was reading
 * when it stopped or failed (null once every file was read: T29-P3-C1467 low 1), and prepared = what the worker read ({conditional_ddl, hashes}) once it has. The worker is always ended before this
 * returns. memory: the process RSS rose more than riseMb over its value at the start (MEMORY_RISE_MB). disk: the worker
 * said its data folder passed its cap (DISK_MAX_MB). rss and onMessage are for tests: an RSS reader in place of
 * process.memoryUsage.rss, and a callback given each message the worker sends. */
function runWorker(data, deadline, { workerUrl = WORKER, onMessage, riseMb = MEMORY_RISE_MB,
  rss = process.memoryUsage.rss } = {}) {
  return new Promise((resolve) => {
    let applied = 0, settled = false, ready = false, prepared = null, at = null;
    const rss0 = rss();
    const worker = new Worker(workerUrl, { workerData: data, env: {}, stdout: true, stderr: true, argv: [], execArgv: [] });
    worker.stdout.resume();
    worker.stderr.resume();
    const finish = (out) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(watch);
      worker.terminate().catch(() => {}).finally(() => resolve({ ...out, applied, ready, prepared, at }));
    };
    const timer = setTimeout(() => finish({ outcome: "capped" }), Math.max(0, deadline - Date.now()));
    const watch = setInterval(() => {
      if (rss() - rss0 > riseMb * 1048576) finish({ outcome: "memory" });
    }, MEMORY_SAMPLE_MS);
    worker.on("message", (m) => {
      if (!m || typeof m !== "object") return;
      if (m.type === "ready") ready = true;
      else if (m.type === "applied" && Number.isInteger(m.n)) applied = m.n;
      else if (m.type === "reading" && Number.isInteger(m.at) && m.at >= 0) at = m.at;
      else if (m.type === "read" && Array.isArray(m.hashes)) {
        prepared = { conditional_ddl: m.conditional_ddl !== false, hashes: m.hashes };
        at = null;
      }
      else if (m.type === "limit" && m.what === "disk") finish({ outcome: "disk" });
      else if (m.type === "done") finish({ outcome: "done", result: m.result });
      else if (m.type === "failed") {
        if (Number.isInteger(m.at)) at = m.at;
        finish({ outcome: ["setup", "file", "empty"].includes(m.stage) ? m.stage : "file" });
      }
      if (typeof onMessage === "function") onMessage(m);
    });
    worker.on("error", () => finish({ outcome: ready ? "died" : "setup" }));
    worker.on("exit", () => finish({ outcome: ready ? "died" : "setup" }));
  });
}

/* T29 A1 CH-C13-2: a replay runs only core's REPLAY_QUERY_IDS (contracts.mjs). Every other query asked for is sent as
 * not_run, not_replayed (catalogfacts: not_configured, core's NOT_REPLAYED): roles, settings, storage and connections
 * in a throwaway database describe the sandbox, and storage_buckets on the stub storage.buckets failed the whole
 * replayed catalog (query_failed). */
export async function replayCatalog(root, queries, opts = {}) {
  const asked = Array.isArray(queries) ? queries : [];
  const list = asked.filter((q) => REPLAY_QUERY_IDS.includes(q?.query_id));
  // the replay's own results, in the order asked, each other query not_run, not_replayed
  const withAsked = (results) => {
    const got = new Map(results.map((q) => [q.query_id, q]));
    return asked.map((q) => got.get(q.query_id) ?? { query_id: q.query_id, status: "not_run", reason: "not_replayed", rows: [] });
  };
  const deadline = Math.min(opts.deadline ?? Infinity, Date.now() + (opts.timeMs ?? REPLAY_TIME_MS));
  const base = (status, reason, replay) => ({ status, count: 0, reason, preflight: null, queries: notRunAll(asked, reason),
    source: SOURCE, replay });
  if (!list.length) return base("not_run", "no_queries", null); // nothing to read: no engine is started
  const set = findMigrationSet(root, { deadline, read: false });
  if (set.status !== "found") return base("not_run", set.reason, null);
  const hashes = await hashFiles(set.files, deadline);
  if (!Array.isArray(hashes)) return base("not_run", hashes.reason, null);
  // conditional_ddl is the worker's to tell, once it has read every file. Until then it is unknown (null), never false:
  // a set the worker never read (a setup failure, a read failure, an early limit) may hold conditional DDL, and the
  // fact reads unknown as true (T29-P3-C1447 low 3). A held set is conditional whatever its files say.
  const replay = { kind: set.kind, files: set.files.length, applied: 0, conditional_ddl: set.hold ? true : null,
    failed_file: null };
  const key = cacheKey(set, hashes, asked);
  if (cache.has(key)) return structuredClone(cache.get(key));
  const files = set.files;
  const diskMb = opts.diskMb ?? DISK_MAX_MB;
  const data = { set: { kind: set.kind, hold: Boolean(set.hold), files: files.map((f) => ({ rel: f.rel, abs: f.abs })) },
    stubExtensions: opts.stubExtensions ?? STUB_EXTENSIONS, extensions: opts.engineModules ?? ENGINE_MODULES,
    queries: list.map((q) => ({ ...q })), provider: opts.provider ?? null,
    deadline: Number.isFinite(deadline) ? deadline : null, diskMaxBytes: diskMb * 1048576 };
  const out = await runWorker(data, deadline, { workerUrl: opts.workerUrl, riseMb: opts.riseMb ?? MEMORY_RISE_MB,
    rss: opts.rss, onMessage: opts.onMessage });
  replay.applied = out.applied;
  if (out.prepared) replay.conditional_ddl = Boolean(set.hold) || out.prepared.conditional_ddl;
  if (out.outcome === "setup") return base("not_run", "postgres_unusable", replay);
  if (out.outcome === "done") {
    const done = { ...out.result, queries: withAsked(out.result.queries ?? []), source: SOURCE, replay };
    const same = out.prepared?.hashes.length === hashes.length && hashes.every((h, i) => out.prepared.hashes[i] === h);
    if (["ok", "empty"].includes(done.status) && same) {
      cache.set(key, structuredClone(done));
      while (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value);
    }
    return done;
  }
  // A limit (T29 RS33, C-C): the memory limit, the data folder's cap or the clock ended the replay. Failed with that
  // reason, never a pass; a cut while a file was read (at) or applied names that file (T29-P3-C1467 low 1). A memory or disk cut before PGlite
  // was ready applied no file, so it reads as a start that failed (T29-P3-C1141 low). After every file applied, only
  // the catalog read was cut: the replay applied and its queries are not run.
  const limit = { memory: "memory_limit", disk: "disk_limit", capped: "timeout" }[out.outcome];
  if (limit) {
    if (limit !== "timeout" && !out.ready) return base("not_run", "postgres_unusable", replay);
    if (out.applied < files.length) replay.failed_file = files[Math.min(out.at ?? out.applied, files.length - 1)].rel;
    return base("failed", limit, replay);
  }
  if (out.applied >= files.length && out.outcome === "died") return base("failed", "internal_error", replay);
  if (out.outcome === "empty") {
    replay.applied = Math.max(0, files.length - 1);
    replay.failed_file = files[files.length - 1].rel;
  } else {
    replay.failed_file = files[Math.min(out.at ?? out.applied, files.length - 1)].rel;
  }
  return base("failed", "replay_failed", replay);
}
