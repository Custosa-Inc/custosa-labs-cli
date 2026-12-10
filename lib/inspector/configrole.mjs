/* T29 narrow plan build 2, slice 3 (T29-P1-C592 B): the login the app's connection config names.
 *
 * app-role-least-privilege can't tell from the catalog alone which login is the app's. The app's .env files usually
 * say: the user part of its Postgres connection URL (DATABASE_URL and the like), or a DB user key (PGUSER). This reads
 * that user name and nothing else. The password, host, port, database name and query are never kept, logged or sent:
 * the URL is matched by a pattern that captures the user part only, and the line text is dropped at once.
 *
 * configRoleFrom(files, { key, loginNames, sentPath, screen }) -> { role_name, location } | null
 *   files:      [{path, text}] the walked .env files (ENV_FILE_NAMES), path as the walk gives it.
 *   loginNames: the role_name values of catalog.roles as sent (screened), so a match is a login the catalog lists.
 *   sentPath:   ids.mjs sentPath (the path as the document sends it); screen: catalogfacts' screenName, the same
 *               screen catalog.roles names went through.
 * A .env under a test or container folder (NOT_APP_WORDS) is skipped, and a test database variable counts as a migration
 * variable (T29-P2-C827 med 1).
 * Sent only when the app variables name exactly one user, no migration variable names that same user, and its sent
 * form is in loginNames. Anything else (no .env, URLs that disagree, a migration URL on the same user, no match) is
 * null, and the reading stays as it is. Core reads it only to fail a privileged login, never to pass. */
import { screenName } from "./catalogfacts.mjs";

// Only real env files; examples and templates carry placeholders, not the app's settings.
export const ENV_FILE_NAMES = new Set([".env", ".env.local", ".env.development", ".env.development.local",
  ".env.production", ".env.production.local"]);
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
// A Postgres URL's user part only; nothing after it is captured.
const PG_URL_USER = /^postgres(?:ql)?:\/\/([^:@/?#\s]+)(?::[^@/?#\s]*)?@/i;
// DB user keys. POSTGRES_USER is left out: in compose files and .env it is the container's admin, created at init.
const USER_KEYS = new Set(["PGUSER", "DB_USER", "DB_USERNAME", "DATABASE_USER", "DATABASE_USERNAME"]);
const LINE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;
const MAX_LINES = 5000;

function unquote(raw) {
  const v = raw.trim();
  const q = v[0];
  if ((q === '"' || q === "'") && v.indexOf(q, 1) > 0) return v.slice(1, v.indexOf(q, 1));
  return v.replace(/\s+#.*$/, "").trim();
}

/* The user a line names, with whether it is a migration variable, or null. Never returns any other part. */
function userOf(line) {
  const m = LINE.exec(line);
  if (!m) return null;
  const name = m[1].toUpperCase();
  let user = null;
  if (USER_KEYS.has(name)) user = unquote(m[2]);
  else if (/(^|_)UR[LI](_|$)/.test(name)) {
    const u = PG_URL_USER.exec(unquote(m[2]));
    if (u) {
      try { user = decodeURIComponent(u[1]); } catch { user = null; }
    }
  }
  if (!user || /[\s\u0000]/.test(user)) return null;
  return { user, migration: MIGRATION.test(name) || TEST_NAME.test(name) };
}

export function configRoleFrom(files, { key, loginNames, sentPath, screen = screenName } = {}) {
  const app = new Map(); // user -> first {path, line}
  const migration = new Set();
  for (const f of Array.isArray(files) ? files : []) {
    if (typeof f?.path !== "string" || typeof f.text !== "string") continue;
    if (!ENV_FILE_NAMES.has(f.path.slice(f.path.lastIndexOf("/") + 1))) continue;
    if (f.path.split("/").slice(0, -1).some(notAppDir)) continue;
    const lines = f.text.split(/\r?\n/, MAX_LINES);
    for (let i = 0; i < lines.length; i += 1) {
      const got = userOf(lines[i]);
      if (!got) continue;
      if (got.migration) migration.add(got.user);
      else if (!app.has(got.user)) app.set(got.user, { path: f.path, line: i + 1 });
    }
  }
  if (app.size !== 1) return null;
  const [[user, at]] = [...app.entries()];
  if (migration.has(user)) return null;
  const sent = screen(user, key);
  if (!(loginNames instanceof Set) || !loginNames.has(sent)) return null;
  return { role_name: sent, location: `${sentPath(key, at.path)}:${at.line}` };
}
