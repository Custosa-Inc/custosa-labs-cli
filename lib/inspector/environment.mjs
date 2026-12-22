/* The environment mark (evaluator_api.md 1.4): which environment the person says a project's database entry points at,
 * as they marked it at setup, in a terminal, in that project's folder. Stored in <config dir>/environment.json
 * (~/.config/custosa/environment.json unless CUSTOSA_CONFIG_DIR says otherwise) as exactly
 *   {"source": "setup", "marks": {<key>: "development" | "staging" | "production" | "unknown", ...},
 *    "said": {<key>: <the person's words>, ...}}
 * one mark per key, where a key is a hash of the entry's target (host, port and dbname, as libpq defaults them) and
 * the project's folder (T29 CL2): a mark made for app A's entry is never read for app B, nor for A's entry once it
 * points elsewhere. said is always there, and holds an entry only for a mark that has words: the person's own words
 * for a mark an assistant made with setup's --said (T29 FR3), under the mark's key; a mark picked at the terminal
 * prompt has none. A file without said is not a mark file (no earlier shape is read). Words must be a
 * plain statement of their mark's value (saidProblem); unknown takes none. The keys and the words stay on this
 * computer; only {value, source} goes in the fact document.
 *
 * Which entry is the project's: binding.mjs (its .custosa/config.json or CUSTOSA_PG_SERVICE). A project that names
 * none has no database and no mark: it is judged as environment unknown.
 *
 * Production readiness is judged only with value production from source setup, so the file gets the sign-in file's
 * safeguards: mode 0600, a regular file (opened with O_NOFOLLOW and checked with fstat on the open descriptor) owned
 * by this user, in a folder only this user can write. A file that fails them is refused, never read as a mark.
 *
 * readEnvironment({configDir}) -> {marks: {<key>: value}, said: {<key>: words}} | {missing: true} | {refused: <why>}
 * writeEnvironment(value, {configDir, key, said})   adds or replaces one mark and its words (none when said is null),
 *   through a temporary file (0600, fsync)
 * saidProblem(value, said) -> <refusal text> | null   whether said can stand as the person's words for value
 * serviceFingerprint({env, home, service}) -> <hex> | null | "unreadable"   the named entry's target, hashed
 * targetFingerprint({host, port, dbname}) -> <hex>   the same hash for a target given directly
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
const MAX_BYTES = 131072; // MAX_MARKS marks, each with words of SAID_MAX characters
const MAX_MARKS = 256; // the oldest mark goes past this
const KEY = /^[0-9a-f]{64}$/;
export const MARK_WITH_WORDS = 'custosa setup --environment <e> --said "<their words>"';
const REMARK = `Ask the user which environment this project's database entry points at, then run ${MARK_WITH_WORDS} in this project's folder to mark it (or the user runs custosa setup in a terminal there).`;
export const SAID_MAX = 300;
const CLAIMS = ENVIRONMENTS.filter((e) => e !== "unknown");

/* T29 FR3 (T29-P1-C666, T29-P3-C1259, T29-P3-C1264): the words an assistant passes for the person must be theirs and
   a short plain statement of the value, the way production is typed out in full at the terminal. Only one form passes:
   optional "this is", "it is" or "it's", optional "our" or "the", the value word itself, optional database, db, server,
   environment or app, then optional . or !, with ASCII spaces between words and ASCII whitespace trimmed at the ends
   (any case; a typographic apostrophe in it's counts as '). Anything else is refused, whatever words it uses, and the
   assistant asks the person for a plain statement. unknown is no claim and takes no words.
   T29 CN10 (P5 C73 finding 13): development alone also takes an opening "yes" (comma optional), "my" beside our and
   the, "local" before the value word, and a closing "on my", "on our" or "on this" laptop, machine or computer, each
   at most once, so "it is my local development database", "this is the development database on my laptop" and
   "yes, development" pass. Staging and production keep the form above ("yes, production" stays refused).
   CN10 low 1 (P3 C1456): the "yes" clause is written yes(?: *,)? + so it matches in linear time; yes *,? + matched the
   same words but backtracked in quadratic time on a long run of spaces, safe today only because of SAID_MAX. */
const SAID_FORM = (value) => value === "development"
  ? /^(?:yes(?: *,)? +)?(?:(?:this +is|it +is|it's) +)?(?:(?:our|the|my) +)?(?:local +)?development(?: +(?:database|db|server|environment|app))?(?: +on +(?:my|our|this) +(?:laptop|machine|computer))?[.!]?$/i
  : new RegExp(`^(?:(?:this +is|it +is|it's) +)?(?:(?:our|the) +)?${value}(?: +(?:database|db|server|environment|app))?[.!]?$`, "i");

export function saidProblem(value, said) {
  if (!CLAIMS.includes(value)) return said === null ? null : `--said goes with ${CLAIMS.slice(0, -1).join(", ")} or ${CLAIMS.at(-1)}: ${value} needs no words.`;
  const refusal = `--said must be the person's own words, one line of at most ${SAID_MAX} characters, naming ${value} and no other environment. Words that deny it, hedge, ask, or join it to another word are refused: ask the person for a plain statement such as "this is ${value}".`;
  if (typeof said !== "string" || said.length > SAID_MAX) return refusal;
  const text = said.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, "").replace(/’/g, "'");
  return SAID_FORM(value).test(text) ? null : refusal;
}

/* exactly {source: "setup", marks: {<64 hex>: <known value>}, said: {<a mark's key>: <words that can stand for that
   mark's value>}} with at most MAX_MARKS marks. said is required, empty when no mark has words. */
export function isMarks(v) {
  if (!v || typeof v !== "object" || Array.isArray(v) || v.source !== SOURCE) return false;
  if (Object.keys(v).sort().join(",") !== "marks,said,source") return false;
  const m = v.marks;
  if (!m || typeof m !== "object" || Array.isArray(m)) return false;
  const keys = Object.keys(m);
  if (!(keys.length <= MAX_MARKS && keys.every((k) => KEY.test(k) && ENVIRONMENTS.includes(m[k])))) return false;
  const w = v.said;
  if (!w || typeof w !== "object" || Array.isArray(w)) return false;
  return Object.keys(w).every((k) => Object.hasOwn(m, k) && typeof w[k] === "string" && saidProblem(m[k], w[k]) === null);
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
  return targetFingerprint({ host: entry.host, port: entry.port, dbname: entry.dbname || entry.user });
}

export function targetFingerprint({ host, port, dbname }) {
  const target = [host || "localhost", String(port || "5432"), dbname || ""];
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
  return { marks: { ...value.marks }, said: { ...value.said } };
}

export function writeEnvironment(value, options = {}) {
  if (!ENVIRONMENTS.includes(value)) throw new Error(`Unknown environment "${value}". Choose from: ${ENVIRONMENTS.join(", ")}.`);
  const key = options.key;
  if (typeof key !== "string" || !KEY.test(key)) throw new Error("Can't save the environment mark: this project's database entry can't be read.");
  const said = options.said ?? null;
  if (said !== null && saidProblem(value, said)) throw new Error(`Can't save the environment mark: ${saidProblem(value, said)}`);
  const dir = configDirFor(options);
  let problem = dirProblem(dir);
  if (problem === "missing") {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    problem = dirProblem(dir);
  }
  if (problem) throw new Error(`Can't save the environment mark: ${problem}.`);
  // the other projects' marks are kept; a file that can't be used is replaced, as before
  const saved = readEnvironment(options);
  const marks = saved.marks ?? {};
  const words = saved.said ?? {};
  delete marks[key];
  marks[key] = value; // last written last, so the oldest is first
  delete words[key]; // a mark's words go with the mark they were said for, never with the next one
  if (said !== null) words[key] = said;
  const keys = Object.keys(marks);
  for (const old of keys.slice(0, Math.max(0, keys.length - MAX_MARKS))) { delete marks[old]; delete words[old]; }
  const tmp = join(dir, `.${ENVIRONMENT_FILE}.${process.pid}.${randomBytes(6).toString("hex")}`);
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    writeSync(fd, `${JSON.stringify({ source: SOURCE, marks, said: words })}\n`);
    fsyncSync(fd);
  } finally { closeSync(fd); }
  // rename replaces a symlink of that name itself, never the file it points at
  try { renameSync(tmp, join(dir, ENVIRONMENT_FILE)); } catch (err) { try { unlinkSync(tmp); } catch { /* gone */ } throw new Error(`Can't save the environment mark: ${err.code || "error"}.`); }
  return { value, source: SOURCE, key, said };
}

export function environmentFor({ configDir, env = process.env, home = homedir(), root = null } = {}) {
  const unknown = (note, service = null) => ({ environment: { ...UNKNOWN }, note, service });
  const { binding, fingerprint, key } = projectEntry(root, { env, home });
  if (binding.problem) {
    return unknown(`This project's database entry can't be used (${binding.problem}), so no database was read and this check is judged as environment unknown. Ask the user to fix it, or run custosa setup in a terminal in this project's folder.`);
  }
  if (binding.missing) {
    let file = null;
    try { file = readServiceFile({ env, home }); } catch { file = "unreadable"; }
    return unknown(file === null ? null : `This project names no database entry (${BINDING_PATH} {"pg_service": "<entry name>"}, or ${BINDING_ENV} in the server's environment), so no entry in ${serviceFilePath({ env, home })} was read and this check is judged as environment unknown. Ask the user to run custosa setup in a terminal in this project's folder to name one.`);
  }
  const name = binding.service;
  if (fingerprint === "unreadable") {
    return unknown(`The [${name}] database entry couldn't be read, so its environment mark can't be checked and this check is judged as environment unknown. Ask the user to fix the service file.`, name);
  }
  if (fingerprint === null) {
    return unknown(`There is no [${name}] entry in ${serviceFilePath({ env, home })}, the entry this project names, so no database was read and this check is judged as environment unknown. Ask the user to add it (custosa setup prints it).`, name);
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
