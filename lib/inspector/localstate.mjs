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
 * clearOldLocal(root, {env}) -> T29 CL9 r2 (T29-P3-C1445 med 1): reads git's tracked set (gitread.readTracked, as the
 *   walk does) and notes which old files are ours. A file under .custosa/local that git tracks (a team committed it, or
 *   it came with a clone) is the project's: never moved, deleted or read as our local state. Nothing is ours when the
 *   tracked set can't be read, or in CI (state.ciMode), where nothing is moved. Run by each evaluation and each
 *   get_result read before an old file is touched. T29 CL9b (T29-P3-C1466 low 1): nothing is ours either when a submodule
 *   sits at or under .custosa, or a .git entry is anywhere under .custosa/local (another repository's files), or that
 *   folder can't be walked whole within maxEntries (2000).
 * oldCleared(root, rel) -> true only when the last clearOldLocal for root read the tracked set and rel is not in it.
 *   Until then no old file is read or moved.
 * shownPath(path) -> path with the home folder as ~ when home is its prefix folder.
 * Each file is written whole through a temp file and a rename, never through a symlink, mode 0600. */
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { ciMode, isLink, STATE_DIR } from "./state.mjs";
import { readTracked } from "./gitread.mjs";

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

// root's real path -> the old files git tracks, as lower-case paths from the root (a case-insensitive disk opens a
// tracked name in any case, so a match in any case counts as tracked). Absent: nothing under the old folder is ours.
const cleared = new Map();
const OLD_PREFIX = `${STATE_DIR}/${LOCAL_DIR}/`;

export async function clearOldLocal(root, { env = process.env, maxEntries = MAX_WALK_ENTRIES } = {}) {
  if (!root) return false;
  const key = realOf(root);
  cleared.delete(key);
  if (ciMode(env)) return false;
  let t;
  try { t = await readTracked(root); } catch { return false; }
  const noRepository = t.status === "not_run" && t.reason === "no_git_dir";
  if (!t.known && !noRepository) return false;
  const low = (p) => p.toLowerCase();
  // T29 CL9b (T29-P3-C1466 low 1): a submodule at or anywhere under .custosa, or another repository's .git anywhere
  // under .custosa/local (a plain clone the outer repository ignores has no gitlink): its files are that repository's
  if ([...t.gitlinks].some((p) => low(p) === STATE_DIR || low(p).startsWith(`${STATE_DIR}/`))) return false;
  if (!noNestedGit(oldLocalOf(root), maxEntries)) return false;
  // T29 CL9c (T29-P3-C1486 low 1): a plain clone at .custosa itself keeps its .git beside local/, not under it
  if (!noGitEntryIn(join(root, STATE_DIR))) return false;
  cleared.set(key, new Set([...t.paths].map(low).filter((p) => p.startsWith(OLD_PREFIX))));
  return true;
}

/* T29 CL9b: true when no .git entry (file, folder or link) is anywhere under dir, which may be missing. Walked with
 * lstat, never through a symlink; false when an entry can't be read or the walk passes maxEntries. */
const MAX_WALK_ENTRIES = 2000;
// T29 CL9c (T29-P3-C1486 low 2): the CLI's own layout is 2 folders deep; a deeper chain is not ours, and walking a
// 2000-deep one took ~450 ms on every read. Past this depth the walk stops and refuses clearance.
const MAX_WALK_DEPTH = 16;
function noNestedGit(dir, maxEntries) {
  let seen = 0;
  const stack = [];
  try {
    if (!lstatSync(dir).isDirectory()) return true;
  } catch (e) {
    return e?.code === "ENOENT";
  }
  stack.push([dir, 0]);
  try {
    while (stack.length) {
      const [d, depth] = stack.pop();
      for (const name of readdirSync(d)) {
        seen += 1;
        if (seen > maxEntries) return false;
        if (name.toLowerCase() === ".git") return false;
        const p = join(d, name);
        if (lstatSync(p).isDirectory()) {
          if (depth + 1 > MAX_WALK_DEPTH) return false;
          stack.push([p, depth + 1]);
        }
      }
    }
  } catch {
    return false;
  }
  return true;
}

/* T29 CL9c: true when dir (which may be missing) holds no entry named .git, in any case. */
function noGitEntryIn(dir) {
  try {
    return !readdirSync(dir).some((name) => name.toLowerCase() === ".git");
  } catch (e) {
    return e?.code === "ENOENT";
  }
}

/* No old folder: any clearance for root is dropped, so one made before a pull brought tracked files in is never used. */
export function forgetOldLocal(root) {
  if (root) cleared.delete(realOf(root));
}

export function oldCleared(root, rel) {
  const tracked = root ? cleared.get(realOf(root)) : undefined;
  return Boolean(tracked) && !tracked.has(`${OLD_PREFIX}${rel.split(sep).join("/")}`.toLowerCase());
}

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
  // a folder that isn't there is never touched (T29 CL9 r2: no write call in a project with no old folder)
  for (const p of [...subs.map((s) => join(old, s)), old]) {
    if (!existsQuiet(p)) continue;
    try { rmdirSync(p); } catch { /* not empty */ }
  }
}

/* Moves one old file `rel` (a name under the old local folder) to `to`, merging when `to` is there. */
export function moveOldFile(root, rel, to, { merge = null } = {}) {
  const old = oldLocalOf(root);
  const from = join(old, rel);
  if (!oldCleared(root, rel)) return false;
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
  if (!oldCleared(root, name) || !existsQuiet(join(oldLocalOf(root), name))) return false;
  if (!makeLocalDir(dir)) return false;
  const moved = moveOldFile(root, name, join(dir, name), { merge });
  dropOldIfEmpty(root);
  return moved;
}

/* A path as a note shows it: under the home folder as ~/..., else whole (T29 CL9 r2 low 3: no user name in a note). */
export function shownPath(path, home = homedir()) {
  if (!home || !isAbsolute(home)) return path;
  const h = home.endsWith(sep) ? home.slice(0, -1) : home;
  return h && path.startsWith(`${h}${sep}`) ? `~${sep}${path.slice(h.length + 1)}` : path;
}

export function existsQuiet(path) {
  try { lstatSync(path); return true; } catch { return false; }
}
