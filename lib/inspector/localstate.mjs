/* Custosa's own files for a project, kept on this computer outside the project (T29 CL9, T29-P1-C845): the concern
 * texts (concerns.mjs), the withheld notes (withheld.mjs), and the reports a person asked for with their last.json
 * (report.mjs). None is in the repository, so the assistant's own search of the project never reads them back, and
 * nothing of ours lands in git. The committed .custosa/state.json stays in the project (state.mjs): it is meant to be
 * committed.
 *
 * stateRoot({env, home, platform}) -> $XDG_STATE_HOME/custosa, an absolute XDG_STATE_HOME only (the XDG spec ignores a
 *   relative one); else %LOCALAPPDATA%\custosa on Windows, and ~/.local/state/custosa everywhere else.
 * localDirOf(root, {stateRoot}) -> <stateRoot>/<32 hex>: sha256 of the project root's real path, so one project keeps
 *   one folder whatever path reached it.
 * oldLocalOf(root) -> <root>/.custosa/local, where earlier versions kept these files.
 * makeLocalDir(dir) -> true when dir is there as a folder of its own (made mode 0700), never through a symlink.
 * moveOld(root, name, {merge, stateRoot}) -> moves the old <root>/.custosa/local/<name> into the state folder: copied
 *   when nothing is there yet, else merge(oldText, newText) -> the text to keep, or null to leave both as they are
 *   (newText null: nothing there yet; a merge may still refuse an old text it can't read).
 *   The old file goes only once its text is written whole in the new place, so nothing is lost on the way; one that
 *   can't be read, or a symlink, is left as it is. An emptied old local folder goes too.
 * Each file is written whole through a temp file and a rename, never through a symlink, mode 0600. */
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { isLink, STATE_DIR } from "./state.mjs";

export const LOCAL_DIR = "local";
const TMP_SUFFIX = ".custosa-tmp";
const MAX_MOVE_BYTES = 8 * 1024 * 1024;

export function stateRoot({ env = process.env, home = homedir(), platform = process.platform } = {}) {
  const xdg = env.XDG_STATE_HOME;
  if (xdg && isAbsolute(xdg)) return join(xdg, "custosa");
  if (platform === "win32") return join(env.LOCALAPPDATA || join(home, "AppData", "Local"), "custosa");
  return join(home, ".local", "state", "custosa");
}

const realOf = (root) => {
  try { return realpathSync(root); } catch { return resolve(root); }
};

export function localDirOf(root, { stateRoot: base = stateRoot() } = {}) {
  return join(base, createHash("sha256").update(realOf(root)).digest("hex").slice(0, 32));
}

export const oldLocalOf = (root) => join(root, STATE_DIR, LOCAL_DIR);

export function makeLocalDir(dir) {
  try {
    if (isLink(dir)) return false;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    return !isLink(dir) && lstatSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/* text written whole to file, never through a symlink: -> true when it is in place. */
export function writeWhole(file, text) {
  const tmp = `${file}${TMP_SUFFIX}`;
  try {
    if (isLink(file)) return false;
    rmSync(tmp, { force: true }); // a left-over or planted temp file; "wx" then never follows a link
    writeFileSync(tmp, text, { flag: "wx", mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch {
    rmSync(tmp, { force: true });
    return false;
  }
}

/* A file of ours under the old local folder, readable as a plain file: its text, else null. */
function oldText(file) {
  try {
    const st = lstatSync(file);
    if (!st.isFile() || st.size > MAX_MOVE_BYTES) return null;
    return readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

/* The old folder (and the folders under it named in `subs`) removed when empty; never anything else. */
export function dropOldIfEmpty(root, subs = []) {
  const old = oldLocalOf(root);
  for (const p of [...subs.map((s) => join(old, s)), old]) {
    try { rmdirSync(p); } catch { /* not empty, or not there */ }
  }
}

/* Moves one old file `rel` (a name under the old local folder) to `to`, merging when `to` is there. */
export function moveOldFile(root, rel, to, { merge = null } = {}) {
  const old = oldLocalOf(root);
  const from = join(old, rel);
  if (isLink(join(root, STATE_DIR)) || isLink(old) || isLink(dirname(from)) || isLink(from) || isLink(to)) return false;
  const text = oldText(from);
  if (text === null) return false;
  let kept;
  try {
    const st = lstatSync(to);
    if (!st.isFile() || !merge) return false;
    kept = merge(text, readFileSync(to, "utf8"));
  } catch (err) {
    if (err?.code !== "ENOENT") return false;
    kept = merge ? merge(text, null) : text;
  }
  if (kept === null || kept === undefined || !writeWhole(to, kept)) return false;
  try { unlinkSync(from); } catch { return false; }
  return true;
}

export function moveOld(root, name, { merge = null, stateRoot: base } = {}) {
  if (!root) return false;
  const dir = localDirOf(root, base ? { stateRoot: base } : {});
  if (!existsQuiet(join(oldLocalOf(root), name))) return false;
  if (!makeLocalDir(dir)) return false;
  const moved = moveOldFile(root, name, join(dir, name), { merge });
  dropOldIfEmpty(root);
  return moved;
}

export function existsQuiet(path) {
  try { lstatSync(path); return true; } catch { return false; }
}
