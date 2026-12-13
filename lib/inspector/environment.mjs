/* The environment mark (evaluator_api.md 1.4): which environment the person says a project's database entry points at,
 * as they marked it at setup, in a terminal, in that project's folder. Stored in <config dir>/environment.json
 * (~/.config/custosa/environment.json unless CUSTOSA_CONFIG_DIR says otherwise) as exactly
 *   {"source": "setup", "marks": {<key>: "development" | "staging" | "production" | "unknown", ...}}
 * one mark per key, where a key is a hash of the entry's target (host, port and dbname, as libpq defaults them) and
 * the project's folder (T29 CL2): a mark made for app A's entry is never read for app B, nor for A's entry once it
 * points elsewhere. The keys stay on this computer; only {value, source} goes in the fact document.
 *
 * Which entry is the project's: binding.mjs (its .custosa/config.json or CUSTOSA_PG_SERVICE). A project that names
 * none has no database and no mark: it is judged as environment unknown.
 *
 * Production readiness is judged only with value production from source setup, so the file gets the sign-in file's
 * safeguards: mode 0600, a regular file (opened with O_NOFOLLOW and checked with fstat on the open descriptor) owned
 * by this user, in a folder only this user can write. A file that fails them is refused, never read as a mark.
 *
 * readEnvironment({configDir}) -> {marks: {<key>: value}} | {missing: true} | {refused: <why>}
 * writeEnvironment(value, {configDir, key})   adds or replaces one mark, through a temporary file (0600, fsync)
 * serviceFingerprint({env, home, service}) -> <hex> | null | "unreadable"   the named entry's target, hashed
 * projectEntry(root, {env, home}) -> {binding, fingerprint, key}   the project's entry and its mark key (key null when
 *   there is no usable entry)
 * environmentFor({configDir, env, home, root}) -> {environment: {value, source: "setup"}, note: <text> | null, service}
 *   what the inspector sends: the project's mark when its entry still has one; else unknown, with a note for the
 *   assistant saying why (no binding, a binding or file that can't be used, a refused file). service: the entry's name
 *   when the project names one, for the fix proofs. */
import { closeSync, constants, fsyncSync, mkdirSync, openSync, realpathSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { configDirFor, dirProblem, readPrivateFile } from "./secrets.mjs";
import { parseServiceEntry, readServiceFile, serviceFilePath } from "./pgservice.mjs";
import { BINDING_ENV, BINDING_PATH, bindingFor } from "./binding.mjs";

export const ENVIRONMENT_FILE = "environment.json";
/* enums.ENVIRONMENTS in the contract; "setup" is the only source this file can hold */
export const ENVIRONMENTS = Object.freeze(["development", "staging", "production", "unknown"]);
export const SOURCE = "setup";
const UNKNOWN = Object.freeze({ value: "unknown", source: SOURCE });
const MAX_BYTES = 32768;
const MAX_MARKS = 256; // the oldest mark goes past this
const KEY = /^[0-9a-f]{64}$/;
const REMARK = "Ask the user to run npx custosa setup in a terminal, in this project's folder, to mark it.";

/* exactly {source: "setup", marks: {<64 hex>: <known value>}} with at most MAX_MARKS marks */
export function isMarks(v) {
  if (!v || typeof v !== "object" || Array.isArray(v) || Object.keys(v).sort().join(",") !== "marks,source" || v.source !== SOURCE) return false;
  const m = v.marks;
  if (!m || typeof m !== "object" || Array.isArray(m)) return false;
  const keys = Object.keys(m);
  return keys.length <= MAX_MARKS && keys.every((k) => KEY.test(k) && ENVIRONMENTS.includes(m[k]));
}

/* The named entry's target, defaulted as libpq does (host localhost, port 5432, dbname the user), hashed. null when
   there is no service file or no such entry; "unreadable" when the file can't be read or the entry can't be parsed. */
export function serviceFingerprint({ env = process.env, home = homedir(), service } = {}) {
  if (typeof service !== "string" || !service) throw new TypeError("serviceFingerprint needs the entry's name");
  let text;
  try { text = readServiceFile({ env, home }); } catch { return "unreadable"; }
  if (text === null) return null;
  let entry;
  try { entry = parseServiceEntry(text, service); } catch { return "unreadable"; }
  if (!entry) return null;
  const target = [entry.host || "localhost", entry.port || "5432", entry.dbname || entry.user || ""];
  return createHash("sha256").update(JSON.stringify(["phisc-service-v1", ...target])).digest("hex");
}

/* The mark's key: the entry's fingerprint and the project's folder (its real path), hashed. */
export function markKey(fingerprint, project) {
  let dir = resolve(String(project));
  try { dir = realpathSync(dir); } catch { /* judged as given */ }
  return createHash("sha256").update(JSON.stringify(["phisc-mark-v2", fingerprint, dir])).digest("hex");
}

export function projectEntry(root, { env = process.env, home = homedir() } = {}) {
  const binding = bindingFor(root, { env });
  if (!binding.service) return { binding, fingerprint: null, key: null };
  const fingerprint = serviceFingerprint({ env, home, service: binding.service });
  const key = root && fingerprint && fingerprint !== "unreadable" ? markKey(fingerprint, root) : null;
  return { binding, fingerprint, key };
}

const ENVIRONMENT_REFUSED = Object.freeze({
  not_regular: "the environment file is not a regular file",
  open_to_others: "the environment file is readable or writable by other users (run chmod 600 on it, or run setup again)",
  other_owner: "the environment file belongs to another user",
  too_large: "the environment file is not an environment mark",
  unreadable: "the environment file can't be read",
});

export function readEnvironment(options = {}) {
  const dir = configDirFor(options);
  const problem = dirProblem(dir);
  if (problem === "missing") return { missing: true };
  if (problem) return { refused: problem };
  const read = readPrivateFile(join(dir, ENVIRONMENT_FILE), MAX_BYTES);
  if (read.missing) return { missing: true };
  if (read.refused) return { refused: ENVIRONMENT_REFUSED[read.refused] };
  let value;
  try { value = JSON.parse(read.text); } catch { return { refused: "the environment file is not an environment mark" }; }
  if (!isMarks(value)) return { refused: "the environment file is not an environment mark" };
  return { marks: { ...value.marks } };
}

export function writeEnvironment(value, options = {}) {
  if (!ENVIRONMENTS.includes(value)) throw new Error(`Unknown environment "${value}". Choose from: ${ENVIRONMENTS.join(", ")}.`);
  const key = options.key;
  if (typeof key !== "string" || !KEY.test(key)) throw new Error("Can't save the environment mark: this project's database entry can't be read.");
  const dir = configDirFor(options);
  let problem = dirProblem(dir);
  if (problem === "missing") {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    problem = dirProblem(dir);
  }
  if (problem) throw new Error(`Can't save the environment mark: ${problem}.`);
  // the other projects' marks are kept; a file that can't be used is replaced, as before
  const marks = readEnvironment(options).marks ?? {};
  delete marks[key];
  marks[key] = value; // last written last, so the oldest is first
  const keys = Object.keys(marks);
  for (const old of keys.slice(0, Math.max(0, keys.length - MAX_MARKS))) delete marks[old];
  const tmp = join(dir, `.${ENVIRONMENT_FILE}.${process.pid}.${randomBytes(6).toString("hex")}`);
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    writeSync(fd, `${JSON.stringify({ source: SOURCE, marks })}\n`);
    fsyncSync(fd);
  } finally { closeSync(fd); }
  // rename replaces a symlink of that name itself, never the file it points at
  try { renameSync(tmp, join(dir, ENVIRONMENT_FILE)); } catch (err) { try { unlinkSync(tmp); } catch { /* gone */ } throw new Error(`Can't save the environment mark: ${err.code || "error"}.`); }
  return { value, source: SOURCE, key };
}

export function environmentFor({ configDir, env = process.env, home = homedir(), root = null } = {}) {
  const unknown = (note, service = null) => ({ environment: { ...UNKNOWN }, note, service });
  const { binding, fingerprint, key } = projectEntry(root, { env, home });
  if (binding.problem) {
    return unknown(`This project's database entry can't be used (${binding.problem}), so no database was read and this check is judged as environment unknown. Ask the user to fix it, or run npx custosa setup in a terminal in this project's folder.`);
  }
  if (binding.missing) {
    let file = null;
    try { file = readServiceFile({ env, home }); } catch { file = "unreadable"; }
    return unknown(file === null ? null : `This project names no database entry (${BINDING_PATH} {"pg_service": "<entry name>"}, or ${BINDING_ENV} in the server's environment), so no entry in ${serviceFilePath({ env, home })} was read and this check is judged as environment unknown. Ask the user to run npx custosa setup in a terminal in this project's folder to name one.`);
  }
  const name = binding.service;
  if (fingerprint === "unreadable") {
    return unknown(`The [${name}] database entry couldn't be read, so its environment mark can't be checked and this check is judged as environment unknown. Ask the user to fix the service file.`, name);
  }
  if (fingerprint === null) {
    return unknown(`There is no [${name}] entry in ${serviceFilePath({ env, home })}, the entry this project names, so no database was read and this check is judged as environment unknown. Ask the user to add it (npx custosa setup prints it).`, name);
  }
  const r = readEnvironment({ configDir });
  if (r.missing) return unknown(null, name);
  if (r.refused) return unknown(`The environment marked at setup can't be used (${r.refused}), so this check is judged as environment unknown. ${REMARK}`, name);
  const value = key ? r.marks[key] : undefined;
  if (value === undefined) {
    return unknown(`The [${name}] entry has no environment mark for this project (it was never marked here, or it has changed since it was marked), so this check is judged as environment unknown. ${REMARK}`, name);
  }
  return { environment: { value, source: SOURCE }, note: null, service: name };
}
