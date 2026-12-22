/* Which database entry belongs to a project (T29 CL2). Each project names its own entry in the Postgres service file,
 * so one app's catalog, RLS and fix proofs are never judged against another app's code:
 *   1. CUSTOSA_PG_SERVICE in the inspector's environment (the assistant's project-scope server entry sets it), or
 *   2. the project root's .custosa/config.json, exactly {"pg_service": "<entry name>"}.
 * When both are set they must name the same entry. A project that names none reads no database entry at all: there
 * is no shared default, so an unbound project never reads another project's database.
 *
 * bindingFor(root, {env}) -> {service, from: "env" | "project"} | {missing: true} | {problem: <why>}
 *   missing: neither is set (the catalog is then read as with no entry: the repo's migrations, replayed);
 *   problem: a value that can't be used (a bad name, an unreadable or malformed file, or the two disagree). A problem
 *   is never read as "no entry": the catalog collector fails and the environment is unknown.
 * writeBinding(root, name): writes the project's file, never over an existing one; throws why it couldn't.
 * BINDING_PATH: the file's path inside a project, for messages. projectServiceName(dir): the name setup proposes. */
import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { basename, join } from "node:path";

export const BINDING_DIR = ".custosa";
export const BINDING_FILE = "config.json";
export const BINDING_PATH = `${BINDING_DIR}/${BINDING_FILE}`;
export const BINDING_ENV = "CUSTOSA_PG_SERVICE";
/* A libpq service name that can't break a [section] line or a message: letters, digits, _ . - */
export const SERVICE_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$/;
const MAX_BYTES = 4096;

const isLink = (p) => { try { return lstatSync(p).isSymbolicLink(); } catch { return false; } };

function fromFile(root) {
  const dir = join(root, BINDING_DIR);
  const path = join(dir, BINDING_FILE);
  if (isLink(dir) || isLink(path)) return { problem: `${BINDING_PATH} is a symbolic link` };
  let bytes;
  try { bytes = readFileSync(path); } catch (err) {
    if (err?.code === "ENOENT" || err?.code === "ENOTDIR") return { missing: true };
    return { problem: `${BINDING_PATH} can't be read` };
  }
  if (bytes.length > MAX_BYTES) return { problem: `${BINDING_PATH} is too large` };
  let value;
  try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { return { problem: `${BINDING_PATH} is not valid JSON` }; }
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).join(",") !== "pg_service") {
    return { problem: `${BINDING_PATH} must be exactly {"pg_service": "<entry name>"}` };
  }
  if (typeof value.pg_service !== "string" || !SERVICE_NAME.test(value.pg_service)) {
    return { problem: `${BINDING_PATH} names an entry that isn't a service name (letters, digits, _ . -)` };
  }
  return { service: value.pg_service, from: "project" };
}

export function bindingFor(root, { env = process.env } = {}) {
  const named = env?.[BINDING_ENV];
  let fromEnv = null;
  if (named !== undefined && named !== "") {
    if (!SERVICE_NAME.test(named)) return { problem: `${BINDING_ENV} isn't a service name (letters, digits, _ . -)` };
    fromEnv = { service: named, from: "env" };
  }
  const file = root ? fromFile(root) : { missing: true };
  if (file.problem) return file;
  if (fromEnv && file.service && file.service !== fromEnv.service) {
    return { problem: `${BINDING_ENV} names [${fromEnv.service}] but ${BINDING_PATH} names [${file.service}]` };
  }
  return fromEnv ?? file;
}

export function writeBinding(root, name) {
  const dir = join(root, BINDING_DIR);
  if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) throw new Error(`${BINDING_DIR} is a symbolic link`);
  mkdirSync(dir, { recursive: true });
  const fd = openSync(join(dir, BINDING_FILE), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o644);
  try { writeSync(fd, `${JSON.stringify({ pg_service: name })}\n`); } finally { closeSync(fd); }
}

/* phisc_<app>: the project folder's name, lower case, anything but a-z 0-9 _ made _, at most 40 characters. */
export function projectServiceName(dir) {
  const app = basename(String(dir)).toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);
  return `phisc_${app || "app"}`;
}
