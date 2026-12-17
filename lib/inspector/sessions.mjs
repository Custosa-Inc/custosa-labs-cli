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
 * MAX_HANDLER_SESSIONS, and MAX_BYTES in all, never more (a file past it would read as empty). A fix's proofs can be
 * far larger (up to 1,000 of up to 200,000 characters), so they are kept apart in proofs.json, by session, for the
 * newest MAX_PROOF_SESSIONS fixes within MAX_PROOF_BYTES (T29-P3-C1442 med 1); sessions.json keeps only their count.
 * Proofs that don't fit are not kept, and verify after a restart says so (tool.mjs PROOF_NOTES.not_kept) rather than
 * going on as if the fix had none. It is written whole through a temp file and a rename, never through a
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
export const PROOFS_FILE = "proofs.json";
export const SESSION_LIFE_MS = 24 * 60 * 60 * 1000; // evaluator_api.md: a session lasts 24 hours from its last call
export const MAX_SESSIONS = 20;
export const MAX_HANDLER_SESSIONS = 8;
export const MAX_QUESTIONS = 2000; // issued questions kept per session
export const MAX_PROOFS = 1000; // request.schema.json proof_results maxItems
export const MAX_BYTES = 1024 * 1024;
export const MAX_PROOF_BYTES = 16 * 1024 * 1024;
export const MAX_PROOF_SESSIONS = 4;
// the folder under .custosa these files are kept in: one constant, so a move (T29 CL9) is one line
export const LOCAL_DIR = "local";
const TMP_SUFFIX = ".custosa-tmp";
const MAC_CONTEXT = "custosa-sessions-v1\0";
const PROOF_MAC_CONTEXT = "custosa-proofs-v1\0";
const SESSION_ID = new RegExp(SESSION);

const pathsOf = (root) => {
  const dir = join(root, STATE_DIR);
  const local = join(dir, LOCAL_DIR);
  return { dir, local, file: join(local, SESSIONS_FILE), proofsFile: join(local, PROOFS_FILE) };
};
const empty = () => ({ last: null, sessions: new Map() });
const macOf = (key, root, content, context = MAC_CONTEXT) => createHmac("sha256", key).update(context).update(root, "utf8").update("\0")
  .update(content, "utf8").digest("hex");
const contentOf = (last, sessions) => JSON.stringify({ last, sessions });
const isObject = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);

/* One entry as kept, or null: only the known fields, each of its own shape. */
const cleanProofs = (list) => (Array.isArray(list) ? list.filter((p) => isObject(p) && typeof p.object_id === "string"
  && typeof p.proof_id === "string" && typeof p.test_sql === "string").slice(0, MAX_PROOFS)
  .map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, test_sql: p.test_sql })) : null);
function cleanEntry(e) {
  if (!isObject(e) || !Number.isFinite(e.at)) return null;
  const out = { at: e.at };
  // how many proofs the session's fix kept (the proofs themselves are in proofs.json)
  if (Number.isInteger(e.proof_count) && e.proof_count > 0) out.proof_count = Math.min(e.proof_count, MAX_PROOFS);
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

/* The root's kept proofs: Map session -> proofs, or null when there is no file, no key, a symlink in the way, or a
 * file past maxBytes, not JSON, another version or not signed here. */
export function readProofs(root, key, { maxBytes = MAX_PROOF_BYTES } = {}) {
  if (!root || !key) return null;
  const { dir, local, proofsFile } = pathsOf(root);
  if (isLink(dir) || isLink(local) || isLink(proofsFile)) return null;
  try {
    if (lstatSync(proofsFile).size > maxBytes) return null;
    const data = JSON.parse(readFileSync(proofsFile, "utf8"));
    if (!isObject(data) || data.version !== 1 || typeof data.mac !== "string" || !isObject(data.sessions)) return null;
    const mac = macOf(key, root, JSON.stringify(data.sessions), PROOF_MAC_CONTEXT);
    if (mac.length !== data.mac.length || mac !== data.mac) return null;
    const out = new Map();
    for (const [id, list] of Object.entries(data.sessions)) {
      const proofs = SESSION_ID.test(id) ? cleanProofs(list) : null;
      if (proofs?.length) out.set(id, proofs);
    }
    return out;
  } catch {
    return null;
  }
}

const proofsText = (key, root, sessions) => `${JSON.stringify({ version: 1, mac: macOf(key, root, JSON.stringify(sessions), PROOF_MAC_CONTEXT), sessions })}\n`;

/* Writes the root's proofs whole: [[session, proofs]] newest first, as many of them (at most MAX_PROOF_SESSIONS) as
 * fit in maxBytes, so the file is never one readProofs refuses. None fit: the file is removed. -> the sessions kept. */
export function writeProofs(root, key, newestFirst, { maxBytes = MAX_PROOF_BYTES } = {}) {
  if (!root || !key) return new Set();
  const { dir, local, proofsFile } = pathsOf(root);
  if (isLink(dir) || isLink(local) || isLink(proofsFile)) return new Set();
  const kept = {};
  for (const [id, proofs] of newestFirst) {
    if (Object.keys(kept).length >= MAX_PROOF_SESSIONS) break;
    if (!proofs?.length) continue;
    const next = { ...kept, [id]: proofs };
    if (Buffer.byteLength(proofsText(key, root, next), "utf8") <= maxBytes) kept[id] = proofs;
  }
  const ids = new Set(Object.keys(kept));
  if (!ids.size) { try { rmSync(proofsFile, { force: true }); } catch { /* left as it is: the reader checks it */ } return ids; }
  return writeWhole(dir, local, proofsFile, proofsText(key, root, kept)) ? ids : new Set();
}

/* A file written whole through a temp file and a rename, mode 0600, never through a symlink. -> true when written. */
function writeWhole(dir, local, file, text) {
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

/* Writes the root's sessions whole. -> true when written. */
export function writeSessions(root, key, data) {
  if (!root || !key) return false;
  const { dir, local, file } = pathsOf(root);
  if (isLink(dir) || isLink(local) || isLink(file)) return false;
  const sessions = Object.fromEntries(trimmed(data));
  const last = typeof data.last === "string" && Object.hasOwn(sessions, data.last) ? data.last : null;
  const text = `${JSON.stringify({ version: 1, mac: macOf(key, root, contentOf(last, sessions)), last, sessions })}\n`;
  // never a file the reader refuses (T29-P3-C1442 med 1): trimmed() keeps it under, and this holds it
  if (Buffer.byteLength(text, "utf8") > MAX_BYTES) return false;
  return writeWhole(dir, local, file, text);
}

/* The sessions of every root a process has seen. Each root's view is the file (when `persist()` says to keep one)
 * joined with what this process recorded; `key(create)` gives the install key, or null. */
export class SessionStore {
  #mem = new Map(); // root -> {last, sessions}
  #owner = new Map(); // session -> the root that recorded it, in this process
  #dropped = new Set(); // sessions the evaluator answered session_unknown for
  #proofs = new Map(); // root -> Map session -> proofs this process recorded, newest last
  #persist; #key; #now; #maxProofBytes;

  constructor({ persist = () => false, key = () => null, now = Date.now, maxProofBytes = MAX_PROOF_BYTES } = {}) {
    this.#persist = persist; this.#key = key; this.#now = now; this.#maxProofBytes = maxProofBytes;
  }

  #memOf(root) {
    if (!this.#mem.has(root)) this.#mem.set(root, { ...empty(), own: false });
    return this.#mem.get(root);
  }

  /* The root's sessions: the file's, then this process's on top. The last session is this process's own once it has
   * one (T29-P3-C1442 low 2: two chats on one root each keep theirs); the file's only before that (after a restart). */
  view(root) {
    const mem = this.#memOf(root);
    let disk = empty();
    if (this.#persist()) { try { disk = readSessions(root, this.#key(false)); } catch { disk = empty(); } }
    const sessions = new Map([...disk.sessions, ...mem.sessions].filter(([id]) => !this.#dropped.has(id)));
    for (const id of sessions.keys()) if (!this.#owner.has(id)) this.#owner.set(id, root);
    const mine = mem.own ? mem.last : disk.last;
    const last = mine && sessions.has(mine) ? mine : null;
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

  /* The session a call goes on in: {session} (undefined: a new one), with {root} when it is another root's, or
   * {refused, given, last}. `read` (get_result): an explicit session another root of this process gave is read while
   * it is live there (T29-P3-C1442 low 1); an evaluation never goes on in another root's session. `strict` (any call but
   * a read: an evaluation, answer_findings and guidance all keep a session for the root): an explicit session the root's own sessions don't know is refused
   * even when the root has no live session (T29-P3-C1559 med 1: in a new process another root's session isn't known
   * as another root's, so only the root's own file and this process can vouch for it). */
  pick(root, given, { read = false, strict = false } = {}) {
    const last = this.lastLive(root);
    if (typeof given !== "string") return { session: last ?? undefined };
    const entry = this.entry(root, given);
    if (entry) return this.live(entry) || !last ? { session: given } : { refused: "session_unknown", given, last };
    const owner = this.ownerOf(given);
    if (owner && owner !== root && read && this.live(this.entry(owner, given))) return { session: given, root: owner };
    if (owner && owner !== root) return { refused: "session_other_root", given, last };
    return last || strict ? { refused: "session_unknown", given, last } : { session: given };
  }

  /* An answer's session, with its maps: `patch` replaces those fields; `last` makes it the root's last session unless
   * a newer call already gave one. */
  record(root, id, patch = {}, { last = false, at = this.#now() } = {}) {
    if (!root || typeof id !== "string" || !SESSION_ID.test(id)) return;
    this.#dropped.delete(id);
    const mem = this.#memOf(root);
    const before = this.view(root);
    const { proofs, ...rest } = patch;
    const withProofs = Array.isArray(proofs);
    if (withProofs) {
      const kept = cleanProofs(proofs);
      if (!this.#proofs.has(root)) this.#proofs.set(root, new Map());
      const mine = this.#proofs.get(root);
      mine.delete(id);
      if (kept.length) mine.set(id, kept);
      while (mine.size > MAX_PROOF_SESSIONS) mine.delete(mine.keys().next().value);
      rest.proof_count = kept.length;
    }
    const entry = cleanEntry({ ...(before.sessions.get(id) ?? {}), ...rest, at: Math.max(at, before.sessions.get(id)?.at ?? 0) });
    mem.sessions.delete(id);
    mem.sessions.set(id, entry);
    this.#owner.set(id, root);
    const lastAt = before.last ? before.sessions.get(before.last)?.at ?? 0 : -Infinity;
    // a process's first last session is its own even when another chat's call on the root ended later
    if (last && (!mem.own || before.last === id || at >= lastAt)) { mem.last = id; mem.own = true; }
    while (mem.sessions.size > MAX_SESSIONS * 2) mem.sessions.delete(mem.sessions.keys().next().value);
    this.#write(root, { proofs: withProofs });
  }

  /* A session's fix proofs: {proofs, lost}. This process's, else the file's; lost when the session's fix kept proofs
   * (its proof_count) that can't be read back (not kept for size, or the file gone or refused). */
  proofsOf(root, id) {
    const mine = this.#proofs.get(root)?.get(id);
    if (mine) return { proofs: mine, lost: false };
    const entry = this.entry(root, id);
    if (!entry?.proof_count) return { proofs: null, lost: false };
    let disk = null;
    if (this.#persist()) { try { disk = readProofs(root, this.#key(false), { maxBytes: this.#maxProofBytes }); } catch { disk = null; } }
    const proofs = disk?.get(id) ?? null;
    return proofs ? { proofs, lost: false } : { proofs: null, lost: true };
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

  #write(root, { proofs = false } = {}) {
    if (!this.#persist()) return;
    let key = null;
    try { key = this.#key(true); } catch { key = null; }
    if (!key) return;
    const view = this.view(root);
    if (proofs) {
      // the newest sessions' proofs, this process's over the file's, for sessions sessions.json still keeps
      const kept = new Set(trimmed(view).map(([id]) => id));
      const disk = readProofs(root, key, { maxBytes: this.#maxProofBytes }) ?? new Map();
      const all = new Map([...disk, ...(this.#proofs.get(root) ?? new Map())]);
      const newestFirst = [...all].filter(([id]) => kept.has(id) && view.sessions.has(id))
        .sort((a, b) => view.sessions.get(b[0]).at - view.sessions.get(a[0]).at);
      writeProofs(root, key, newestFirst, { maxBytes: this.#maxProofBytes });
    }
    writeSessions(root, key, view);
  }
}
