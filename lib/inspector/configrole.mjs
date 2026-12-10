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
  return { user, migration: MIGRATION.test(name) };
}

export function configRoleFrom(files, { key, loginNames, sentPath, screen = screenName } = {}) {
  const app = new Map(); // user -> first {path, line}
  const migration = new Set();
  for (const f of Array.isArray(files) ? files : []) {
    if (typeof f?.path !== "string" || typeof f.text !== "string") continue;
    if (!ENV_FILE_NAMES.has(f.path.slice(f.path.lastIndexOf("/") + 1))) continue;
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
