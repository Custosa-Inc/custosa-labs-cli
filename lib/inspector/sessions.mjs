/* T29 CL8 (T29-P1-C845): each project root's sessions, kept on this computer in
 * <project root>/.custosa/local/sessions.json, which .custosa/.gitignore leaves out of git.
 *
 * The tools take `session` as optional: left out, a call goes on in the root's last session (the newest one an answer
 * gave for that root, while it is live: the evaluator keeps a session 24 hours from its last call). The small maps the
 * inspector keeps by session (a fix call's kept proofs, the handler maps, the questions issued, whether learning was on)
 * are kept here too, so a server restart keeps what verify needs. A session id the root doesn't know, one that expired
 * or one another root gave is refused by the tool with the id to use (tool.mjs); never swapped for another root's.
 *
 * The file is small: at most MAX_SESSIONS sessions (the oldest go first), handler maps only for the newest
 * MAX_HANDLER_SESSIONS, and MAX_BYTES in all. It is written whole through a temp file and a rename, never through a
 * symlink, mode 0600, and carries an HMAC under this computer's install key, over the root's path and the content: a
 * file the inspector didn't write here (planted in a repository, copied from another project, hand-edited, or
 * damaged) reads as empty, never as a crash, and is replaced on the next write. Nothing is written in CI or in
 * local-only mode; the process keeps its own copy then. */
import { createHmac, randomBytes } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { GITIGNORE, isLink, STATE_DIR } from "./state.mjs";
import { SESSION } from "./contracts.mjs";

export const SESSIONS_FILE = "sessions.json";
export const SESSION_LIFE_MS = 24 * 60 * 60 * 1000; // evaluator_api.md: a session lasts 24 hours from its last call
export const MAX_SESSIONS = 20;
export const MAX_HANDLER_SESSIONS = 8;
export const MAX_QUESTIONS = 2000; // issued questions kept per session
export const MAX_PROOFS = 1000; // request.schema.json proof_results maxItems
export const MAX_BYTES = 1024 * 1024;
const LOCAL_DIR = "local";
const TMP_SUFFIX = ".custosa-tmp";
const MAC_CONTEXT = "custosa-sessions-v1\0";
const SESSION_ID = new RegExp(SESSION);

const pathsOf = (root) => {
  const dir = join(root, STATE_DIR);
  const local = join(dir, LOCAL_DIR);
  return { dir, local, file: join(local, SESSIONS_FILE) };
};
const empty = () => ({ last: null, sessions: new Map() });
const macOf = (key, root, content) => createHmac("sha256", key).update(MAC_CONTEXT).update(root, "utf8").update("\0")
  .update(content, "utf8").digest("hex");
const contentOf = (last, sessions) => JSON.stringify({ last, sessions });
const isObject = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);

/* One entry as kept, or null: only the known fields, each of its own shape. */
function cleanEntry(e) {
  if (!isObject(e) || !Number.isFinite(e.at)) return null;
  const out = { at: e.at };
  if (Array.isArray(e.proofs)) {
    out.proofs = e.proofs.filter((p) => isObject(p) && typeof p.object_id === "string" && typeof p.proof_id === "string"
      && typeof p.test_sql === "string").slice(0, MAX_PROOFS).map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, test_sql: p.test_sql }));
  }
  if (isObject(e.handlers)) out.handlers = e.handlers;
  if (Array.isArray(e.questions)) {
    out.questions = e.questions.filter((q) => Array.isArray(q) && q.length === 2 && typeof q[0] === "string").slice(-MAX_QUESTIONS);
  }
  if (typeof e.learning === "boolean") out.learning = e.learning;
  return out;
}

/* The root's sessions: {last, sessions: Map id -> entry, oldest first}. Empty when there is no file, no key to check
 * it with, a symlink in the way, or a file that is too large, not JSON, another version or not signed here. */
export function readSessions(root, key) {
  if (!root || !key) return empty();
  const { dir, local, file } = pathsOf(root);
  if (isLink(dir) || isLink(local) || isLink(file)) return empty();
  try {
    if (lstatSync(file).size > MAX_BYTES) return empty();
    const data = JSON.parse(readFileSync(file, "utf8"));
    if (!isObject(data) || data.version !== 1 || typeof data.mac !== "string" || !isObject(data.sessions)) return empty();
    const mac = macOf(key, root, contentOf(data.last ?? null, data.sessions));
    if (mac.length !== data.mac.length || mac !== data.mac) return empty();
    const sessions = new Map();
    for (const [id, e] of Object.entries(data.sessions)) {
      const entry = SESSION_ID.test(id) ? cleanEntry(e) : null;
      if (entry) sessions.set(id, entry);
    }
    const last = typeof data.last === "string" && sessions.has(data.last) ? data.last : null;
    return { last, sessions };
  } catch {
    return empty();
  }
}

/* The sessions as they are written: oldest first, at most MAX_SESSIONS (the last one always kept), handler maps for
 * the newest MAX_HANDLER_SESSIONS only, and then within MAX_BYTES (the oldest's handlers, then questions, then the
 * oldest sessions go first). -> [[id, entry]] */
export function trimmed({ last, sessions }) {
  let list = [...sessions].sort((a, b) => a[1].at - b[1].at);
  while (list.length > MAX_SESSIONS) {
    const i = list.findIndex(([id]) => id !== last);
    list.splice(i, 1);
  }
  list = list.map(([id, e], i) => [id, i < list.length - MAX_HANDLER_SESSIONS && e.handlers ? (({ handlers, ...rest }) => rest)(e) : e]);
  const size = () => Buffer.byteLength(contentOf(last, Object.fromEntries(list)), "utf8") + 200;
  for (const part of ["handlers", "questions"]) {
    for (let i = 0; i < list.length && size() > MAX_BYTES; i++) {
      if (list[i][1][part]) list[i] = [list[i][0], (({ [part]: _, ...rest }) => rest)(list[i][1])];
    }
  }
  while (list.length > 1 && size() > MAX_BYTES) list.splice(list.findIndex(([id]) => id !== last), 1);
  return list;
}

/* Writes the root's sessions whole. -> true when written. */
export function writeSessions(root, key, data) {
  if (!root || !key) return false;
  const { dir, local, file } = pathsOf(root);
  if (isLink(dir) || isLink(local) || isLink(file)) return false;
  const sessions = Object.fromEntries(trimmed(data));
  const last = typeof data.last === "string" && Object.hasOwn(sessions, data.last) ? data.last : null;
  const text = `${JSON.stringify({ version: 1, mac: macOf(key, root, contentOf(last, sessions)), last, sessions })}\n`;
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}${TMP_SUFFIX}`;
  try {
    mkdirSync(local, { recursive: true, mode: 0o700 });
    if (isLink(dir) || isLink(local)) return false;
    try { writeFileSync(join(dir, ".gitignore"), GITIGNORE, { flag: "wx" }); } catch (err) { if (err.code !== "EEXIST") throw err; }
    writeFileSync(tmp, text, { flag: "wx", mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch {
    rmSync(tmp, { force: true });
    return false;
  }
}

/* The sessions of every root a process has seen. Each root's view is the file (when `persist()` says to keep one)
 * joined with what this process recorded; `key(create)` gives the install key, or null. */
export class SessionStore {
  #mem = new Map(); // root -> {last, sessions}
  #owner = new Map(); // session -> the root that recorded it, in this process
  #dropped = new Set(); // sessions the evaluator answered session_unknown for
  #persist; #key; #now;

  constructor({ persist = () => false, key = () => null, now = Date.now } = {}) {
    this.#persist = persist; this.#key = key; this.#now = now;
  }

  #memOf(root) {
    if (!this.#mem.has(root)) this.#mem.set(root, empty());
    return this.#mem.get(root);
  }

  /* The root's sessions: the file's, then this process's on top; the newest last wins. */
  view(root) {
    const mem = this.#memOf(root);
    let disk = empty();
    if (this.#persist()) { try { disk = readSessions(root, this.#key(false)); } catch { disk = empty(); } }
    const sessions = new Map([...disk.sessions, ...mem.sessions].filter(([id]) => !this.#dropped.has(id)));
    for (const id of sessions.keys()) if (!this.#owner.has(id)) this.#owner.set(id, root);
    const at = (id) => (id && sessions.has(id) ? sessions.get(id).at : -Infinity);
    const last = [disk.last, mem.last].filter((id) => id && sessions.has(id)).sort((a, b) => at(b) - at(a))[0] ?? null;
    return { last, sessions };
  }

  live(entry) { return Boolean(entry) && this.#now() - entry.at < SESSION_LIFE_MS; }

  /* The root's last session while it is live, else null. */
  lastLive(root) {
    const { last, sessions } = this.view(root);
    return last && this.live(sessions.get(last)) ? last : null;
  }

  entry(root, id) {
    return root && typeof id === "string" ? this.view(root).sessions.get(id) ?? null : null;
  }

  ownerOf(id) { return this.#owner.get(id) ?? null; }

  /* The session a call goes on in: {session} (undefined: a new one), or {refused, given, last}. */
  pick(root, given) {
    const last = this.lastLive(root);
    if (typeof given !== "string") return { session: last ?? undefined };
    const entry = this.entry(root, given);
    if (entry) return this.live(entry) || !last ? { session: given } : { refused: "session_unknown", given, last };
    const owner = this.ownerOf(given);
    if (owner && owner !== root) return { refused: "session_other_root", given, last };
    return last ? { refused: "session_unknown", given, last } : { session: given };
  }

  /* An answer's session, with its maps: `patch` replaces those fields; `last` makes it the root's last session unless
   * a newer call already gave one. */
  record(root, id, patch = {}, { last = false, at = this.#now() } = {}) {
    if (!root || typeof id !== "string" || !SESSION_ID.test(id)) return;
    this.#dropped.delete(id);
    const mem = this.#memOf(root);
    const before = this.view(root);
    const entry = cleanEntry({ ...(before.sessions.get(id) ?? {}), ...patch, at: Math.max(at, before.sessions.get(id)?.at ?? 0) });
    mem.sessions.delete(id);
    mem.sessions.set(id, entry);
    this.#owner.set(id, root);
    const lastAt = before.last ? before.sessions.get(before.last)?.at ?? 0 : -Infinity;
    mem.last = last && (before.last === id || at >= lastAt) ? id : (before.last ?? mem.last);
    while (mem.sessions.size > MAX_SESSIONS * 2) mem.sessions.delete(mem.sessions.keys().next().value);
    this.#write(root);
  }

  /* A session the evaluator no longer knows: never the default again. `write` false keeps the file as it is (a
   * get_result call writes nothing). */
  forget(root, id, { write = true } = {}) {
    if (typeof id !== "string") return;
    this.#dropped.add(id);
    const mem = root ? this.#memOf(root) : null;
    if (mem) { mem.sessions.delete(id); if (mem.last === id) mem.last = null; }
    if (root && write) this.#write(root);
  }

  #write(root) {
    if (!this.#persist()) return;
    let key = null;
    try { key = this.#key(true); } catch { key = null; }
    if (key) writeSessions(root, key, this.view(root));
  }
}
