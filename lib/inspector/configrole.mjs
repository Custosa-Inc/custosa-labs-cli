/* T29 narrow plan build 2, slice 3 (T29-P1-C592 B): the login the app's connection config names.
 *
 * app-role-least-privilege can't tell from the catalog alone which login is the app's. The app's .env files usually
 * say: the user part of its Postgres connection URL (DATABASE_URL and the like), or a DB user key (PGUSER). This reads
 * that user name and nothing else. The password, host, port, database name and query are never kept, logged or sent:
 * the URL is matched by a pattern that captures the user part only, and the line text is dropped at once.
 *
 * configRoleFrom(files, { key, loginNames, sentPath, screen }) -> { role_name, location } | null
 *   files:      [{path, text}] the walked .env files (ENV_FILE_NAMES) and compose files (COMPOSE_FILE), path as the walk
 *               gives it.
 *   loginNames: the role_name values of catalog.roles as sent (screened), so a match is a login the catalog lists.
 *   sentPath:   ids.mjs sentPath (the path as the document sends it); screen: catalogfacts' screenName, the same
 *               screen catalog.roles names went through.
 * A .env under a test or container folder (NOT_APP_WORDS) is skipped, and a test database variable counts as a migration
 * variable (T29-P2-C827 med 1).
 * T29 tracker RS36 (T29-P1-C679): a compose file's services name the role too, from their `environment:` (map or list),
 * read with the same parser. A service on a Postgres image is the database itself and is skipped; a service whose name
 * is a migration or test word counts as a migration variable. A compose file under docker/ or compose/ is read (that is
 * where compose files live); under a test folder it is skipped.
 * T29 tracker CL13: the forms a .env writes a connection in (URL, libpq key=value string, DSN and connection-string
 * names, Spring and TypeORM user keys, a quoted value running onto the next line) give the user and nothing else; an
 * interpolated user (`${DB_USER}`, `$DB_USER`) is never a role.
 * T29 tracker CL13 (T29-P1-C779): connectionUser(name, value) is the one parser of a connection value, exported and
 * pure: it returns the role name as a string, or null, so no other part of the value leaves it, and it never throws or
 * logs. A URL's ?user= wins over its user part (as libpq and node-postgres read it), jdbc: URLs and backtick quotes
 * are read, a lone CR ends a line, a quoted value over several lines is one value at its key's line, and a role name
 * may hold a space (a quoted identifier) but not a control character or `$`, and is at most 63 bytes.
 * Sent only when the app variables name exactly one user and its sent form is in loginNames (a migration variable on
 * the same user no longer sends nothing, T29 A1 CH-C14-8). Anything else (no .env, URLs that disagree, no match) is
 * null, and the reading stays as it is. Core reads it only to fail a privileged login, never to pass. */
import { LineCounter, isMap, isScalar, isSeq, parseDocument } from "yaml";
import { screenName } from "./catalogfacts.mjs";

// Only real env files; examples and templates carry placeholders, not the app's settings.
export const ENV_FILE_NAMES = new Set([".env", ".env.local", ".env.development", ".env.development.local",
  ".env.production", ".env.production.local"]);
// Compose files, as replay.mjs finds them (RS36).
export const COMPOSE_FILE = /^(docker-)?compose(\.[\w-]+)?\.ya?ml$/i;
// A service on a Postgres image is the database container: its settings are its own admin's. The image's own name (the
// last path part, before its tag or digest) is one of these, whatever the registry (P3 C1096 low 1: bitnami/postgresql,
// timescaledb-ha); a name that only contains one (postgres-sync-worker) is an app.
const PG_IMAGE_NAMES = new Set(["postgres", "postgresql", "postgis", "timescaledb", "timescaledb-ha", "pgvector"]);
const isPgImage = (image) => {
  const last = image.trim().toLowerCase().split("/").pop() ?? "";
  return PG_IMAGE_NAMES.has(last.split(/[:@]/)[0]) || /(^|\/)supabase\/postgres([:@]|$)/i.test(image.trim());
};
// Variables a migration or admin tool uses, not the running app (Prisma's directUrl and shadow database, Neon's
// unpooled URL, any *MIGRAT* name). T29 A1 CH-C14-8: the other words are whole words of the name (split at _), so
// DIRECTORY_, ADMINISTRATION and ROOTS_ are app variables. Reading a variable as the app's can only add an app user,
// and two app users send nothing, so a wider app reading never names a login that isn't the app's.
const MIGRATION = /MIGRAT|(?:^|_)(?:DIRECT|SHADOW|UNPOOLED|ADMIN|ROOT|SUPERUSER)(?:_|$)/;
// A compose service's name: a migration one by MIGRAT, or when the whole name is one of the other words ("admin");
// admin-api and db-admin are app services (CH-C14-8).
const SERVICE_MIGRATION = /MIGRAT|^(?:DIRECT|SHADOW|UNPOOLED|ADMIN|ROOT|SUPERUSER)$/;
// A test database's variable (TEST_DATABASE_URL, DATABASE_URL_TEST, E2E_DB_URL...): never the app's, and, like a
// migration variable, one naming the app's user sends nothing (T29-P2-C827 med 1). A whole word only, so CONTEST_ is read.
// CI and TESTDB too (CI_DATABASE_URL, TESTDB_URL; T29-P2-C838 low 1); CIRCLE_ and DECIMAL_ stay app names.
const TEST_NAME = /(^|_)(TEST|TESTS|TESTING|TESTDB|E2E|CI)(_|$)/;
// Folders whose .env is a test's or a container's, not the running app's (T29-P2-C827 med 1). docker/ and compose/
// (call): a PGUSER or URL there usually sets up the database container or psql, as POSTGRES_USER does. A folder name
// is split at "-", "_" and ".", and any word counts (integration-tests, docker-compose, .docker; T29-P2-C838 low 1),
// so testimonials/ and dockerless/ stay app folders. It is split at a case change too (T29-P2-C845, C849): a lower
// letter then a capital (integrationTests), a digit then a capitalized word (v2Tests), and a capital run then a
// capitalized word (E2ETests, APITests), so E2E/ itself stays one word. ci and .devcontainer set up a CI job's or a dev
// container's database, as docker/ does, and so does a .github folder (that segment only: github-webhooks/ is an app).
// integration alone is not a test word, since apps/integration-service/ is often a running service: integration-tests
// and IntegrationTests are skipped by their test word.
const NOT_APP_WORDS = new Set(["test", "tests", "testing", "testdata", "e2e", "spec", "specs", "fixture", "fixtures",
  "cypress", "playwright", "docker", "compose", "ci", "devcontainer"]);
const words = (d) => d.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/([0-9])([A-Z][a-z])/g, "$1 $2")
  .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2").toLowerCase().split(/[-_. ]+/);
const notAppDir = (d) => d.toLowerCase() === ".github" || words(d).some((w) => NOT_APP_WORDS.has(w));
// Compose files live under docker/ and compose/, so those two words don't skip one (RS36); test words still do.
const COMPOSE_HOME = new Set(["docker", "compose"]);
const notComposeDir = (d) => d.toLowerCase() === ".github"
  || words(d).some((w) => NOT_APP_WORDS.has(w) && !COMPOSE_HOME.has(w));
// A Postgres URL (jdbc: too, which names the user in its query, and SQLAlchemy's postgresql+<driver>: T29-P3-C1250 low 3).
// Its user part only; nothing after it is captured.
const PG_URL = /^(?:jdbc:)?postgres(?:ql)?(?:\+[a-z0-9_]+)?:\/\//i;
const URL_USER = /^([^:@/?#\s]+)(?::[^@/?#\s]*)?@/;
// DB user keys. POSTGRES_USER is left out: in compose files and .env it is the container's admin, created at init.
const USER_KEYS = new Set(["PGUSER", "PG_USER", "PG_USERNAME", "DB_USER", "DB_USERNAME", "DATABASE_USER",
  "DATABASE_USERNAME", "SPRING_DATASOURCE_USERNAME", "TYPEORM_USERNAME"]);
// Variables holding a whole connection: *_URL, *_URI, *DSN, *_CONNECTION_STRING, *_CONN_STR (CL13).
const CONNECTION_NAME = /(^|_)(UR[LI]|DSN|CONNECTION_STRING|CONN_STR)(_|$)/;
// A libpq key=value string's user (CL13), only in a string that also has another libpq key, so a lone "user=" word
// isn't read. The string is split as libpq splits it (T29-P3-C1250 med), so a user= inside another key's value is no key.
const LIBPQ_OTHER = new Set(["host", "hostaddr", "port", "dbname", "password", "sslmode"]);
const LINE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;
const MAX_LINES = 5000;
// A quoted value may run over this many more lines before its closing quote; past that it is its first line only.
const MAX_QUOTED_LINES = 50;
// Postgres keeps 63 bytes of a name (NAMEDATALEN - 1): a longer "user" is not a role this reader names.
const MAX_ROLE_BYTES = 63;
const QUOTES = new Set(['"', "'", "`"]);

const decoded = (s) => { try { return decodeURIComponent(s); } catch { return null; } };

/* T29-P3-C1250 med: a libpq key=value string's user, read as libpq's conninfo parser reads it: a key, optional spaces,
 * =, optional spaces, then a single-quoted value (\' and \\ escape) or an unquoted value that ends at whitespace (a
 * backslash escapes the next character). The last user key wins, as in libpq. A string libpq refuses (a key with no =,
 * an = with no key, a quote never closed) names nothing, and so does one with no other libpq key. */
function libpqUser(value) {
  const ws = /[ \t\n\v\f\r]/; // libpq's isspace: ASCII only; a Unicode space (U+00A0, U+3000, ...) is value text (T29-P3-C1268)
  const n = value.length;
  let i = 0;
  let user = null;
  let other = false;
  while (i < n) {
    while (i < n && ws.test(value[i])) i += 1;
    if (i >= n) break;
    const k0 = i;
    while (i < n && value[i] !== "=" && !ws.test(value[i])) i += 1;
    const key = value.slice(k0, i);
    while (i < n && ws.test(value[i])) i += 1;
    if (!key || value[i] !== "=") return null;
    i += 1;
    while (i < n && ws.test(value[i])) i += 1;
    let v = "";
    if (value[i] === "'") {
      i += 1;
      let closed = false;
      while (i < n) {
        const c = value[i];
        if (c === "\\" && i + 1 < n) { v += value[i + 1]; i += 2; continue; }
        if (c === "'") { closed = true; i += 1; break; }
        v += c;
        i += 1;
      }
      if (!closed) return null;
    } else {
      while (i < n && !ws.test(value[i])) {
        if (value[i] === "\\") { if (i + 1 < n) v += value[i + 1]; i += 2; continue; } // a last lone \ is dropped, as in libpq
        v += value[i];
        i += 1;
      }
    }
    if (key === "user") user = v;
    else if (LIBPQ_OTHER.has(key)) other = true;
  }
  return other ? user : null;
}

/* A Postgres URL's user: its query's last user= when it has one (libpq and node-postgres let it win over the user
 * part), else its user part. T29 A1 CH-C14-8: the user part is read in the authority only (before the first / ? or #),
 * so an @ in the query (a password=a@b, an application_name) no longer hides a ?user=, and in a URL with no user part
 * a ?user= may hold an @ (an Azure-style user@server login). A password holding an unencoded / ? or # breaks the URL before its @ and leaves
 * user:piece-of-password where the host should be: a URL whose authority has no @ and is no plain host list, with an @
 * after it, names nothing, and so does one with an @ in its path. So no piece of a password is ever read as a user. */
const HOST_PART = String.raw`(?:\[[0-9A-Za-z:.%]*\]|[^:@\[\],/?#\s]*)(?::[0-9]*)?`;
const HOST_LIST = new RegExp(`^${HOST_PART}(?:,${HOST_PART})*$`);
function urlUser(value) {
  const rest = value.slice(PG_URL.exec(value)[0].length);
  const end = rest.search(/[/?#]/);
  const authority = end < 0 ? rest : rest.slice(0, end);
  const tail = (end < 0 ? "" : rest.slice(end)).split("#")[0]; // a #fragment is no part of the connection
  let user = null;
  if (authority.includes("@")) {
    const u = URL_USER.exec(authority);
    if (!u) return null;
    user = decoded(u[1]);
  } else if (rest.includes("@") && !HOST_LIST.test(authority)) return null;
  const q = tail.indexOf("?");
  if ((q < 0 ? tail : tail.slice(0, q)).includes("@")) return null;
  if (q >= 0) {
    for (const part of tail.slice(q + 1).split("&")) {
      // a ?user= holding / is database text after a broken user part, never a role (C1250 low 2); one holding @ is a
      // role only in a URL with no user part (user@server): after a user part it may be the rest of a password that
      // held an @ and a ? (app:p@ss?user=leak@host)
      // libpq percent-decodes query keys too, so ?%75ser= is user= (T29-P3-C1268 low 2)
      const eq = part.indexOf("=");
      if (eq < 0 || decoded(part.slice(0, eq)) !== "user") continue;
      const val = decoded(part.slice(eq + 1));
      const at = authority.includes("@") && (part.includes("@") || val?.includes("@"));
      user = val === null || at || part.includes("/") || val.includes("/") ? null : val;
    }
  }
  return user;
}

/* T29 tracker CL13: the role a variable names (its name and its unquoted value), or null. The only parser of a
 * connection value: it returns the user and nothing else, so the password, host, port, database and query stay inside
 * it, and it never throws or logs. A user longer than 63 bytes, or with a control or format character (C0, C1, U+2028,
 * U+2029, zero-width and bidi marks; T29-P3-C1250 low 5) or a `$` (an interpolated `${DB_USER}` or
 * `$DB_USER`, the shell's or compose's to fill in) or an `=` (libpq reads `user= password=x` as the role
 * "password=x"; T29-P3-C1268 low 1) is never a role; a space is kept, as a quoted role name can hold one. A space at the
 * name's edge is part of it to Postgres ('admin ' is not admin), so such a user names nothing here (tracker CL13a). */
export function connectionUser(rawName, value) {
  if (typeof rawName !== "string" || typeof value !== "string") return null;
  const name = rawName.toUpperCase();
  const v = value.trim();
  let user = null;
  if (USER_KEYS.has(name)) user = value;
  else if (CONNECTION_NAME.test(name)) {
    if (PG_URL.test(v)) user = urlUser(v);
    else user = libpqUser(value); // untrimmed: trim() drops Unicode spaces that libpq keeps as key text
  }
  if (typeof user !== "string" || user !== user.trim()) return null;
  if (!user || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}$=]/u.test(user) || Buffer.byteLength(user, "utf8") > MAX_ROLE_BYTES) return null;
  return user;
}

/* Whether a variable is a migration, admin or test one (its name only). */
const isMigrationName = (name) => MIGRATION.test(name.toUpperCase()) || TEST_NAME.test(name.toUpperCase());

/* The users a .env file names, each {user, migration, line}. Lines end at LF, CRLF or a lone CR. A quoted value (" ' or
 * `) runs to its closing quote, over several lines if need be, and is one value at its key's line: its inner lines are
 * not keys. An unquoted value ends at a ` #` comment. Each value goes straight to connectionUser and is dropped. */
function envUsers(text) {
  const lines = text.split(/\r\n?|\n/, MAX_LINES);
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = LINE.exec(lines[i]);
    if (!m) continue;
    const at = i;
    const raw = m[2];
    let value;
    if (QUOTES.has(raw[0])) {
      const q = raw[0];
      const close = raw.indexOf(q, 1);
      if (close > 0) value = raw.slice(1, close);
      else {
        let j = i + 1;
        while (j < lines.length && j <= i + MAX_QUOTED_LINES && !lines[j].includes(q)) j += 1;
        if (j < lines.length && j <= i + MAX_QUOTED_LINES) {
          value = [raw.slice(1), ...lines.slice(i + 1, j), lines[j].slice(0, lines[j].indexOf(q))].join("\n");
          i = j;
        } else value = raw.slice(1); // never closed: this line's value only
      }
    } else value = raw.replace(/\s+#.*$/, "").replace(/[ \t\v\f]+$/, "");
    const user = connectionUser(m[1], value);
    if (user) out.push({ user, migration: isMigrationName(m[1]), line: at + 1 });
  }
  return out;
}

/* RS36: the users a compose file's services name, each {user, migration, line}. A service on a Postgres image is
 * skipped; a service whose name is a migration or test word marks its users as migration ones. Broken YAML or an odd
 * shape gives nothing, never a throw. */
function composeUsers(text) {
  const lineCounter = new LineCounter();
  let doc;
  try { doc = parseDocument(text, { lineCounter, uniqueKeys: false }); } catch { return []; }
  if (doc.errors?.length) return [];
  const services = isMap(doc.contents) ? doc.contents.get("services", true) : null;
  if (!isMap(services)) return [];
  const out = [];
  const lineOf = (node) => (Array.isArray(node?.range) ? lineCounter.linePos(node.range[0]).line : null);
  for (const svc of services.items) {
    const svcName = isScalar(svc.key) ? String(svc.key.value) : "";
    if (!isMap(svc.value)) continue;
    const image = svc.value.get("image");
    if (typeof image === "string" && isPgImage(image)) continue;
    const upper = svcName.toUpperCase().replace(/[-.\s]+/g, "_");
    const svcMigration = SERVICE_MIGRATION.test(upper) || TEST_NAME.test(upper) || words(svcName).some((w) => NOT_APP_WORDS.has(w));
    const env = svc.value.get("environment", true);
    const pairs = [];
    if (isMap(env)) {
      for (const p of env.items) {
        if (!isScalar(p.key) || !isScalar(p.value) || p.value.value === null) continue;
        pairs.push([String(p.key.value), String(p.value.value), lineOf(p.key)]);
      }
    } else if (isSeq(env)) {
      for (const item of env.items) {
        if (!isScalar(item) || typeof item.value !== "string") continue;
        const m = LINE.exec(item.value);
        if (m) pairs.push([m[1], m[2], lineOf(item)]);
      }
    }
    for (const [name, value, line] of pairs) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || line === null) continue;
      const user = connectionUser(name, value);
      if (user) out.push({ user, migration: isMigrationName(name) || svcMigration, line });
    }
  }
  return out;
}

export function configRoleFrom(files, { key, loginNames, sentPath, screen = screenName } = {}) {
  const app = new Map(); // user -> first {path, line}
  // A migration or test variable's user is left out of the app's. T29 A1 CH-C14-8: one on the app's own login no
  // longer erases the app's role; it is still the login the app connects as.
  const add = (got, path, line) => {
    if (!got.migration && !app.has(got.user)) app.set(got.user, { path, line });
  };
  const list = Array.isArray(files) ? files : [];
  // .env files first, then compose files: where both name the role, the .env line is the one cited
  for (const f of list) {
    if (typeof f?.path !== "string" || typeof f.text !== "string") continue;
    if (!ENV_FILE_NAMES.has(f.path.slice(f.path.lastIndexOf("/") + 1))) continue;
    if (f.path.split("/").slice(0, -1).some(notAppDir)) continue;
    for (const got of envUsers(f.text)) add(got, f.path, got.line);
  }
  for (const f of list) {
    if (typeof f?.path !== "string" || typeof f.text !== "string") continue;
    if (!COMPOSE_FILE.test(f.path.slice(f.path.lastIndexOf("/") + 1))) continue;
    if (f.path.split("/").slice(0, -1).some(notComposeDir)) continue;
    for (const got of composeUsers(f.text)) add(got, f.path, got.line);
  }
  if (app.size !== 1) return null;
  const [[user, at]] = [...app.entries()];
  const sent = screen(user, key);
  if (!(loginNames instanceof Set) || !loginNames.has(sent)) return null;
  return { role_name: sent, location: `${sentPath(key, at.path)}:${at.line}` };
}
