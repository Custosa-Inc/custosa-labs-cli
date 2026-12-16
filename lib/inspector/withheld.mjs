/* The notes the CLI withholds, kept only on this computer in withheld.jsonl in the project's state folder
 * (localstate.mjs: $XDG_STATE_HOME/custosa/<project hash>), never in the project (T29 CL9). A file an earlier version
 * kept in <project root>/.custosa/local/withheld.jsonl is moved there first, its entries kept (moveOldWithheld).
 *
 * When a note is still refused on a session's third refused call, the item goes out with note_withheld: true and the
 * note stays here, so the developer can read what was held back. Nothing here is ever sent or shown to the assistant.
 *
 * keepWithheld(root, entries, {now}) -> boolean
 *   appends each {session, field, practice_id?, rules, note} with its time (at), then drops entries older than
 *   WITHHELD_DAYS and the oldest past MAX_WITHHELD. false when the file couldn't be written.
 *   A file that is there but can't be read whole (unreadable, too large) is left as it is, and that is false too (T29
 *   conventions audit B4): rewriting it from nothing would drop what it held.
 * readWithheld(root) -> [{at, ...entry}]
 *   oldest first; a line that isn't a JSON object with a string at and note is skipped. [] when there is no file or it
 *   can't be read.
 * The file is written whole through a temp file and a rename, never through a symlink, mode 0600 (as concerns.mjs). */
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { isLink, STATE_DIR } from "./state.mjs";
import { localDirOf, makeLocalDir, moveOld, oldLocalOf, writeWhole } from "./localstate.mjs";

export const WITHHELD_FILE = "withheld.jsonl";
export const MAX_WITHHELD = 200;
export const WITHHELD_DAYS = 30;
const MAX_BYTES = 4 * 1024 * 1024;
const DAY_MS = 86_400_000;

const pathsOf = (root) => {
  const local = localDirOf(root);
  return { local, file: join(local, WITHHELD_FILE) };
};

/* T29 CL9: the old <root>/.custosa/local/withheld.jsonl moved into the state folder, its lines before the ones there. */
export function moveOldWithheld(root) {
  const lines = (t) => (t && !t.endsWith("\n") ? `${t}\n` : t ?? "");
  return moveOld(root, WITHHELD_FILE, { merge: (oldText, newText) => `${lines(oldText)}${lines(newText)}` });
}

/* The old file's entries come first, read only, until an evaluation moves it (a read moves nothing). */
export function readWithheld(root) {
  const old = oldLocalOf(root);
  const before = [join(root, STATE_DIR), old].some(isLink) ? null : load(join(old, WITHHELD_FILE), [old]);
  return [...(before ?? []), ...(load(pathsOf(root).file, [pathsOf(root).local]) ?? [])];
}

/* The entries, [] when there is no file yet, null when it is there and can't be read whole. */
function load(file, dirs) {
  if (dirs.some(isLink) || isLink(file)) return null;
  try {
    const st = lstatSync(file);
    if (!st.isFile() || st.size > MAX_BYTES) return null;
    const out = [];
    for (const line of readFileSync(file, "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line);
        if (e && typeof e === "object" && !Array.isArray(e) && typeof e.at === "string" && typeof e.note === "string") out.push(e);
      } catch { /* a line that isn't JSON is skipped */ }
    }
    return out;
  } catch (err) {
    return err?.code === "ENOENT" ? [] : null;
  }
}

export function keepWithheld(root, entries, { now = Date.now() } = {}) {
  if (!root) return false;
  moveOldWithheld(root);
  const { local, file } = pathsOf(root);
  if (isLink(local) || isLink(file)) return false;
  const held = load(file, [local]);
  if (!held) return false;
  const at = new Date(now).toISOString();
  const cutoff = now - WITHHELD_DAYS * DAY_MS;
  const kept = [...held, ...entries.map((e) => ({ at, ...e }))]
    .filter((e) => Date.parse(e.at) >= cutoff).slice(-MAX_WITHHELD);
  const text = kept.map((e) => `${JSON.stringify(e)}\n`).join("");
  return makeLocalDir(local) && writeWhole(file, text);
}
