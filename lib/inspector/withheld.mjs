/* The notes the CLI withholds, kept only on this computer in withheld.jsonl in the project's state folder
 * (localstate.mjs: $XDG_STATE_HOME/custosa/<project hash>), never in the project (T29 CL9). A file an earlier version
 * kept in <project root>/.custosa/local/withheld.jsonl is moved there by the next evaluation, its entries kept
 * (moveOldWithheld), when git doesn't track it (T29 CL9 r2).
 *
 * When the note screen refuses a note, the item goes out with note_withheld: true on the first try (T29 H8) and the
 * note stays here, so the developer can read what was held back. Nothing here is ever sent or shown to the assistant.
 *
 * keepWithheld(root, entries, {now}) -> boolean
 *   appends each {session, field, practice_id?, rules, note} with its time (at), then drops entries older than
 *   WITHHELD_DAYS. There is no count limit (T29 CL12): only when the file would pass MAX_WITHHELD_BYTES, the most a
 *   read takes, do the oldest go first, so what is written can always be read back. false when the file couldn't be
 *   written.
 *   A file that is there but can't be read whole (unreadable, too large) is left as it is, and that is false too (T29
 *   conventions audit B4): rewriting it from nothing would drop what it held.
 * readWithheld(root) -> [{at, ...entry}]
 *   oldest first; a line that isn't a JSON object with a string at and note is skipped. [] when there is no file or it
 *   can't be read.
 * The file is written whole through a temp file and a rename, never through a symlink, mode 0600 (as concerns.mjs). */
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { isLink, STATE_DIR } from "./state.mjs";
import { localDirOf, makeLocalDir, moveOld, oldCleared, oldLocalOf, writeWhole } from "./localstate.mjs";

export const WITHHELD_FILE = "withheld.jsonl";
export const WITHHELD_DAYS = 30;
export const MAX_WITHHELD_BYTES = 4 * 1024 * 1024;
const DAY_MS = 86_400_000;

const pathsOf = (root) => {
  const local = localDirOf(root);
  return { local, file: join(local, WITHHELD_FILE) };
};

/* T29 CL9: the old <root>/.custosa/local/withheld.jsonl moved into the state folder, its lines before the ones there.
 * T29 CL9 r2 (T29-P3-C1445 low 1): a line already there is not added again (an old file that can't be deleted is merged
 * on each evaluation), and the merge keeps the cap and the cutoff keepWithheld keeps. */
export function moveOldWithheld(root, { now = Date.now() } = {}) {
  const merge = (oldText, newText) => {
    // either past the size cap: both left as they are, as keepWithheld never rewrites a file it can't read whole
    if ([oldText, newText].some((t) => t !== null && Buffer.byteLength(t) > MAX_WITHHELD_BYTES)) return null;
    return keptText(once([...parse(oldText ?? ""), ...parse(newText ?? "")]), now);
  };
  return moveOld(root, WITHHELD_FILE, { merge });
}

/* Entries by their JSON text, once each, in the order first seen. */
const once = (entries) => [...new Map(entries.map((e) => [JSON.stringify(e), e])).values()];

/* The file's text for these entries, oldest first: none past WITHHELD_DAYS, and the newest that fit MAX_WITHHELD_BYTES.
 * A note too large to fit alone is left out and takes no other with it. */
function keptText(entries, now) {
  const lines = entries.filter((e) => Date.parse(e.at) >= now - WITHHELD_DAYS * DAY_MS).map((e) => `${JSON.stringify(e)}\n`)
    .filter((l) => Buffer.byteLength(l) <= MAX_WITHHELD_BYTES);
  let from = lines.length;
  for (let bytes = 0; from > 0; from -= 1) {
    bytes += Buffer.byteLength(lines[from - 1]);
    if (bytes > MAX_WITHHELD_BYTES) break;
  }
  return lines.slice(from).join("");
}

/* The old file's entries come first, read only, until an evaluation moves it (a read moves nothing); an entry in both
 * places is read once. Not the old file when it is not ours (git tracks it, or no clearOldLocal said otherwise). */
export function readWithheld(root) {
  const old = oldLocalOf(root);
  const before = !oldCleared(root, WITHHELD_FILE) || [join(root, STATE_DIR), old].some(isLink) ? null : load(join(old, WITHHELD_FILE), [old]);
  return once([...(before ?? []), ...(load(pathsOf(root).file, [pathsOf(root).local]) ?? [])]);
}

/* A file's text -> its entries; a line that isn't a JSON object with a string at and note is skipped. */
function parse(text) {
  const out = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const e = JSON.parse(line);
      if (e && typeof e === "object" && !Array.isArray(e) && typeof e.at === "string" && typeof e.note === "string") out.push(e);
    } catch { /* a line that isn't JSON is skipped */ }
  }
  return out;
}

/* The entries, [] when there is no file yet, null when it is there and can't be read whole. */
function load(file, dirs) {
  if (dirs.some(isLink) || isLink(file)) return null;
  try {
    const st = lstatSync(file);
    if (!st.isFile() || st.size > MAX_WITHHELD_BYTES) return null;
    return parse(readFileSync(file, "utf8"));
  } catch (err) {
    return err?.code === "ENOENT" ? [] : null;
  }
}

export function keepWithheld(root, entries, { now = Date.now() } = {}) {
  if (!root) return false;
  // T29 CL9 r2: no move here. It runs before the evaluation reads git's tracked set again, so an old file is moved
  // only by the evaluation's own moveOldLocal, after that read (it merges with what is kept here, once each).
  const { local, file } = pathsOf(root);
  if (isLink(local) || isLink(file)) return false;
  const held = load(file, [local]);
  if (!held) return false;
  const at = new Date(now).toISOString();
  const text = keptText([...held, ...entries.map((e) => ({ at, ...e }))], now);
  return makeLocalDir(local) && writeWhole(file, text);
}
