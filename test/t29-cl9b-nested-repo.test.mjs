/* T29 CL9b (T29-P3-C1466 low 1): another repository under .custosa is never emptied by the move out of .custosa/local.
 *
 * clearOldLocal refused the move only for a submodule at exactly .custosa or .custosa/local. A plain clone at
 * .custosa/local (the outer repository ignores it, so it has no gitlink) and a submodule deeper down
 * (.custosa/local/reports) were moved, and the nested repository then showed its committed files deleted.
 * Now any gitlink at or under .custosa, or a .git entry (file or folder) anywhere under .custosa/local, refuses the
 * move; so does a walk that hits its entry cap.
 * Stub evaluator, temp folders and throwaway git repositories only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { clearOldLocal, oldCleared } from "../lib/inspector/localstate.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const STATE = temp("custosa-cl9b-state-");
process.env.XDG_STATE_HOME = STATE;
const TOKEN = `phisc_${"t".repeat(43)}`;
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const quiet = {
  ruleset: { id: "2026-10-20.0123abcd", rules: RULES, queries: [] },
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
const hashOf = (root) => createHash("sha256").update(realpathSync(root)).digest("hex").slice(0, 32);
const localOf = (root) => join(STATE, "custosa", hashOf(root));

const PLANTED = {
  "withheld.jsonl": `${JSON.stringify({ at: new Date().toISOString(), session: null, field: "verdicts[0].note", rules: ["r1"], note: "PLANTED-WITHHELD" })}\n`,
  "reports/latest.md": "PLANTED-LATEST\n",
  "reports/last.json": `${JSON.stringify({ planted: "PLANTED-LAST" })}\n`,
};
const MARKS = ["PLANTED-WITHHELD", "PLANTED-LATEST", "PLANTED-LAST"];

const git = (root, ...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid",
  "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", ...args],
{ cwd: root, encoding: "utf8", env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });

function project() {
  const root = temp("custosa-cl9b-repo-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
function commitAll(dir) {
  git(dir, "init", "-q");
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", "init");
}
/* Every file's text under dir, [] when dir is not there. */
function texts(dir) {
  if (!existsSync(dir)) return [];
  const out = [];
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (lstatSync(p).isDirectory()) walk(p);
      else if (lstatSync(p).isFile()) out.push(readFileSync(p, "utf8"));
    }
  };
  walk(dir);
  return out;
}

async function check(root) {
  const configDir = join(temp("custosa-cl9b-cfg-"), "custosa");
  const s = await stub(() => ({ status: 200, json: EVALUATE_OK }));
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, stateEnv: {},
    now: () => Date.parse("2030-01-10T09:15:30Z"),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck({ goal: "check" }, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400));
    return out;
  } finally {
    await s.close();
  }
}

function assertKept(root, nested, rels) {
  assert.equal(git(nested, "status", "--porcelain", "-uall"), "", "the nested repository shows a change");
  for (const rel of rels) assert.equal(readFileSync(join(root, ".custosa/local", rel), "utf8"), PLANTED[rel], `${rel} moved`);
  const kept = texts(localOf(root)).join("\n");
  for (const mark of MARKS) assert.ok(!kept.includes(mark), `${mark} reached the state folder`);
}

test("a plain clone at .custosa/local (ignored by the outer repository, no gitlink) is never moved", async () => {
  const root = project();
  mkdirSync(join(root, ".custosa"), { recursive: true });
  writeFileSync(join(root, ".custosa/.gitignore"), "local/\n*.custosa-tmp\n");
  commitAll(root);
  const nested = join(root, ".custosa/local");
  mkdirSync(join(nested, "reports"), { recursive: true });
  for (const [rel, text] of Object.entries(PLANTED)) writeFileSync(join(nested, rel), text);
  commitAll(nested);
  assert.equal(await clearOldLocal(root, { env: {} }), false, "clearance for a nested repository");
  await check(root);
  assertKept(root, nested, Object.keys(PLANTED));
  assert.equal(git(root, "status", "--porcelain", "-uall"), "");
});

test("a submodule at .custosa/local/reports is never moved", async () => {
  const sub = temp("custosa-cl9b-sub-");
  writeFileSync(join(sub, "latest.md"), PLANTED["reports/latest.md"]);
  writeFileSync(join(sub, "last.json"), PLANTED["reports/last.json"]);
  commitAll(sub);
  const root = project();
  commitAll(root);
  git(root, "submodule", "add", "-q", sub, ".custosa/local/reports");
  git(root, "commit", "-q", "-m", "submodule");
  const nested = join(root, ".custosa/local/reports");
  assert.equal(await clearOldLocal(root, { env: {} }), false, "clearance with a submodule under .custosa");
  await check(root);
  assertKept(root, nested, ["reports/latest.md", "reports/last.json"]);
  assert.equal(git(root, "status", "--porcelain", "-uall"), "");
});

test("a .git file deep under .custosa/local refuses clearance; plain untracked files still clear", async () => {
  const root = project();
  mkdirSync(join(root, ".custosa"), { recursive: true });
  writeFileSync(join(root, ".custosa/.gitignore"), "local/\n*.custosa-tmp\n");
  commitAll(root);
  const deep = join(root, ".custosa/local/a/b");
  mkdirSync(deep, { recursive: true });
  writeFileSync(join(root, ".custosa/local/withheld.jsonl"), PLANTED["withheld.jsonl"]);
  assert.equal(await clearOldLocal(root, { env: {} }), true, "untracked files with no nested repository clear");
  assert.equal(oldCleared(root, "withheld.jsonl"), true);
  writeFileSync(join(deep, ".git"), "gitdir: /nowhere\n");
  assert.equal(await clearOldLocal(root, { env: {} }), false, "a .git file under .custosa/local");
  assert.equal(oldCleared(root, "withheld.jsonl"), false);
});

test("a walk that hits its entry cap refuses clearance", async () => {
  const root = project();
  mkdirSync(join(root, ".custosa"), { recursive: true });
  writeFileSync(join(root, ".custosa/.gitignore"), "local/\n*.custosa-tmp\n");
  commitAll(root);
  const old = join(root, ".custosa/local");
  mkdirSync(old, { recursive: true });
  for (let i = 0; i < 5; i += 1) writeFileSync(join(old, `f${i}.md`), "x\n");
  assert.equal(await clearOldLocal(root, { env: {}, maxEntries: 10 }), true);
  assert.equal(await clearOldLocal(root, { env: {}, maxEntries: 4 }), false, "the cap was hit");
});

/* T29 CL9c (P3 T29-P3-C1486 low 1): a plain clone at .custosa itself, which the outer repository ignores, has no
 * gitlink and its .git sits beside local/, not under it. Its files are that repository's: no clearance. */
test("a .git entry at .custosa itself refuses clearance", async () => {
  const root = project();
  writeFileSync(join(root, ".gitignore"), ".custosa/\n");
  commitAll(root);
  mkdirSync(join(root, ".custosa/local"), { recursive: true });
  writeFileSync(join(root, ".custosa/local/withheld.jsonl"), PLANTED["withheld.jsonl"]);
  assert.equal(await clearOldLocal(root, { env: {} }), true, "no repository at .custosa: clears");
  mkdirSync(join(root, ".custosa/.git"));
  assert.equal(await clearOldLocal(root, { env: {} }), false, "a .git folder at .custosa");
  assert.equal(oldCleared(root, "withheld.jsonl"), false);
});

/* T29 CL9c (C1486 low 2): a 2000-deep folder chain took ~450 ms on every read. The walk stops past MAX_WALK_DEPTH
 * folders and refuses clearance; any layout the CLI wrote is 2 deep. */
test("a folder chain deeper than the walk's depth cap refuses clearance", async () => {
  const root = project();
  mkdirSync(join(root, ".custosa"), { recursive: true });
  writeFileSync(join(root, ".custosa/.gitignore"), "local/\n*.custosa-tmp\n");
  commitAll(root);
  const old = join(root, ".custosa/local");
  mkdirSync(join(old, "reports"), { recursive: true });
  writeFileSync(join(old, "reports/latest.md"), "x\n");
  assert.equal(await clearOldLocal(root, { env: {} }), true, "the CLI's own 2-deep layout clears");
  mkdirSync(join(old, ...Array.from({ length: 40 }, () => "d")), { recursive: true });
  assert.equal(await clearOldLocal(root, { env: {} }), false, "40 folders deep");
});
