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
 * Sent only when the app variables name exactly one user, no migration variable names that same user, and its sent
 * form is in loginNames. Anything else (no .env, URLs that disagree, a migration URL on the same user, no match) is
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
// unpooled URL, any *MIGRAT* name).
const MIGRATION = /MIGRAT|DIRECT|SHADOW|UNPOOLED|ADMIN|ROOT|SUPERUSER/;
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
// A Postgres URL's user part only; nothing after it is captured.
const PG_URL_USER = /^postgres(?:ql)?:\/\/([^:@/?#\s]+)(?::[^@/?#\s]*)?@/i;
// DB user keys. POSTGRES_USER is left out: in compose files and .env it is the container's admin, created at init.
const USER_KEYS = new Set(["PGUSER", "DB_USER", "DB_USERNAME", "DATABASE_USER", "DATABASE_USERNAME",
  "SPRING_DATASOURCE_USERNAME", "TYPEORM_USERNAME"]);
// Variables holding a whole connection: *_URL, *_URI, *DSN, *_CONNECTION_STRING, *_CONN_STR (CL13).
const CONNECTION_NAME = /(^|_)(UR[LI]|DSN|CONNECTION_STRING|CONN_STR)(_|$)/;
// A libpq key=value string's user (CL13): `user=name` or `user='name'`, only in a string that also has another libpq
// key, so a lone "user=" word isn't read.
const LIBPQ_USER = /(?:^|\s)user\s*=\s*(?:'([^'\\]*)'|([^\s']+))/;
const LIBPQ_OTHER = /(?:^|\s)(?:host|hostaddr|port|dbname|password|sslmode)\s*=/;
const LINE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;
const MAX_LINES = 5000;

function unquote(raw) {
  const v = raw.trim();
  const q = v[0];
  if (q === '"' || q === "'") return v.indexOf(q, 1) > 0 ? v.slice(1, v.indexOf(q, 1)) : v.slice(1).trim(); // a value running onto the next line
  return v.replace(/\s+#.*$/, "").trim();
}

/* The user a variable names (its name and its unquoted value), with whether it is a migration variable, or null. Never
 * returns any other part of the value. */
function userOfPair(rawName, value) {
  const name = rawName.toUpperCase();
  let user = null;
  if (USER_KEYS.has(name)) user = value.trim();
  else if (CONNECTION_NAME.test(name)) {
    const u = PG_URL_USER.exec(value);
    if (u) {
      try { user = decodeURIComponent(u[1]); } catch { user = null; }
    } else if (LIBPQ_OTHER.test(value)) {
      const k = LIBPQ_USER.exec(value);
      user = k ? (k[1] ?? k[2]) : null;
    }
  }
  // an interpolated user (${DB_USER}, $DB_USER) is the shell's or compose's to fill in, never a role name (CL13)
  if (!user || /[\s\u0000$]/.test(user)) return null;
  return { user, migration: MIGRATION.test(name) || TEST_NAME.test(name) };
}

/* The user a .env line names, or null. */
function userOf(line) {
  const m = LINE.exec(line);
  return m ? userOfPair(m[1], unquote(m[2])) : null;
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
    const svcMigration = MIGRATION.test(upper) || TEST_NAME.test(upper) || words(svcName).some((w) => NOT_APP_WORDS.has(w));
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
        if (m) pairs.push([m[1], m[2].trim(), lineOf(item)]);
      }
    }
    for (const [name, value, line] of pairs) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || line === null) continue;
      const got = userOfPair(name, value);
      if (got) out.push({ user: got.user, migration: got.migration || svcMigration, line });
    }
  }
  return out;
}

export function configRoleFrom(files, { key, loginNames, sentPath, screen = screenName } = {}) {
  const app = new Map(); // user -> first {path, line}
  const migration = new Set();
  const add = (got, path, line) => {
    if (got.migration) migration.add(got.user);
    else if (!app.has(got.user)) app.set(got.user, { path, line });
  };
  const list = Array.isArray(files) ? files : [];
  // .env files first, then compose files: where both name the role, the .env line is the one cited
  for (const f of list) {
    if (typeof f?.path !== "string" || typeof f.text !== "string") continue;
    if (!ENV_FILE_NAMES.has(f.path.slice(f.path.lastIndexOf("/") + 1))) continue;
    if (f.path.split("/").slice(0, -1).some(notAppDir)) continue;
    const lines = f.text.split(/\r?\n/, MAX_LINES);
    for (let i = 0; i < lines.length; i += 1) {
      const got = userOf(lines[i]);
      if (got) add(got, f.path, i + 1);
    }
  }
  for (const f of list) {
    if (typeof f?.path !== "string" || typeof f.text !== "string") continue;
    if (!COMPOSE_FILE.test(f.path.slice(f.path.lastIndexOf("/") + 1))) continue;
    if (f.path.split("/").slice(0, -1).some(notComposeDir)) continue;
    for (const got of composeUsers(f.text)) add(got, f.path, got.line);
  }
  if (app.size !== 1) return null;
  const [[user, at]] = [...app.entries()];
  if (migration.has(user)) return null;
  const sent = screen(user, key);
  if (!(loginNames instanceof Set) || !loginNames.has(sent)) return null;
  return { role_name: sent, location: `${sentPath(key, at.path)}:${at.line}` };
}
