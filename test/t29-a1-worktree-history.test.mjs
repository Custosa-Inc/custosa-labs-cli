/* T29 A1 CH-C15-1: on a linked git worktree (`git worktree add`), readHistory gave truncated, unreadable, 0 commits:
 * the worktree's commondir names the main repository's .git, and every object and ref under it was read against the
 * worktree gitdir as its boundary, which refused it. And info/exclude was read at the worktree gitdir and against the
 * checkout's boundary, while git reads it from the common dir. Now the common dir is the main repository's .git, read
 * under its own boundary, only when the worktree gitdir is <that .git>/worktrees/<name> and the user owns it; a
 * commondir pointing anywhere else still reads truncated, never a pass. Real git builds the fixtures. */
import { test } from "node:test";
import assert from "node:assert/strict";
import * as cp from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { ignoreContext, isIgnored, locateGitdir } from "../lib/inspector/gitread.mjs";
import { readHistory } from "../lib/inspector/githistory.mjs";

const HAS_GIT = (() => { try { cp.execFileSync("git", ["--version"], { stdio: "ignore" }); return true; } catch { return false; } })();
const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", HOME: tmpdir(),
  GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.com", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.com" };
const git = (cwd, ...args) => cp.execFileSync("git", args, { cwd, env, encoding: "utf8" });
const temp = () => realpathSync(mkdtempSync(join(tmpdir(), "custosa-a1-wt-")));
const put = (file, text = "x\n") => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text); };

function repoWithWorktree() {
  const top = temp();
  git(top, "init", "-q");
  put(join(top, "config.js"), "export const key = 'one';\n");
  git(top, "add", "-A");
  git(top, "commit", "-qm", "first");
  put(join(top, "config.js"), "export const key = 'two';\n");
  git(top, "commit", "-qam", "second");
  const wt = join(temp(), "linked");
  git(top, "worktree", "add", "-q", wt);
  return { top, wt };
}

test("CH-C15-1: readHistory on a linked worktree reads the main repository's history, as on the main checkout", { skip: !HAS_GIT }, async () => {
  const { top, wt } = repoWithWorktree();
  const main = await readHistory(await locateGitdir(top));
  assert.equal(main.status, "ok", JSON.stringify(main));
  const loc = await locateGitdir(wt);
  assert.equal(loc.layout, "gitlink");
  const linked = await readHistory(loc);
  assert.equal(linked.status, "ok", JSON.stringify({ ...linked, blobs: linked.blobs.length }));
  assert.equal(linked.commits, main.commits);
  assert.equal(linked.commits, 2);
});

test("CH-C15-1: a worktree's info/exclude is the common dir's, as git reads it", { skip: !HAS_GIT }, async () => {
  const { top, wt } = repoWithWorktree();
  put(join(top, ".git", "info", "exclude"), "local-notes.txt\n");
  put(join(wt, "local-notes.txt"));
  assert.equal(git(wt, "check-ignore", "local-notes.txt").trim(), "local-notes.txt");   // git's own reading
  const ctx = await ignoreContext(wt, await locateGitdir(wt));
  assert.equal(await isIgnored(wt, "local-notes.txt", ctx), true);
});

test("CH-C15-1: a commondir that names anything but the worktree's own main .git reads truncated, never ok", { skip: !HAS_GIT }, async () => {
  const { wt } = repoWithWorktree();
  const loc = await locateGitdir(wt);
  const elsewhere = temp();
  git(elsewhere, "init", "-q");
  put(join(elsewhere, "a.txt"));
  git(elsewhere, "add", "-A");
  git(elsewhere, "commit", "-qm", "other");
  writeFileSync(join(loc.gitdir, "commondir"), `${join(elsewhere, ".git")}\n`);
  const got = await readHistory(loc);
  assert.notEqual(got.status, "ok");
  assert.notEqual(got.status, "empty");
});
