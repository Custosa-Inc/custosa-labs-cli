/* T29 CL9 r2 (T29-P3-C1445): the move out of the old .custosa/local, made safe.
 *
 * Med 1: a file under .custosa/local that git tracks (a team that committed them, or a cloned repo) is the project's,
 *   not ours: never moved, deleted or read as Custosa's local state. In CI nothing is moved at all.
 * Low 1: an old withheld.jsonl that can't be deleted is merged once, not once per evaluation, and the merge keeps the
 *   30-day cutoff and every newer note (no count limit since T29 CL12).
 * Low 2: writeState's .custosa/.gitignore no longer names local/, which nothing writes now.
 * Low 3: report_written shows the home folder as ~.
 * Nit: report sent to get_result or schema_guidance points to check_schema (TU1), and record still takes it.
 * Stub evaluator, temp folders and throwaway git repositories only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, wrongToolProblem, NAME, GUIDANCE_NAME, RESULT_NAME, RECORD_NAME } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { readTexts } from "../lib/inspector/concerns.mjs";
import { readWithheld } from "../lib/inspector/withheld.mjs";
import { readLast } from "../lib/inspector/report.mjs";
import { writeState } from "../lib/inspector/state.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const STATE = temp("custosa-cl9r2-state-");
process.env.XDG_STATE_HOME = STATE;
const TOKEN = `phisc_${"t".repeat(43)}`;
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const quiet = {
  ruleset: { id: "2026-10-20.0123abcd", rules: RULES, queries: [] },
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
const hashOf = (root) => createHash("sha256").update(realpathSync(root)).digest("hex").slice(0, 32);
const localOf = (root, base = process.env.XDG_STATE_HOME) => join(base, "custosa", hashOf(root));

const ID_PLANT = "cn_00000000000000c3";
const PLANTED = {
  "concerns.json": `${JSON.stringify({ version: 1, concerns: { [ID_PLANT]: { text: "PLANTED-CONCERN-TEXT", category: "logging" } } })}\n`,
  "withheld.jsonl": `${JSON.stringify({ at: new Date().toISOString(), session: null, field: "verdicts[0].note", rules: ["r1"], note: "PLANTED-WITHHELD" })}\n`,
  "reports/last.json": `${JSON.stringify({ planted: "PLANTED-LAST" })}\n`,
  "reports/latest.md": "PLANTED-LATEST\n",
};
const MARKS = ["PLANTED-CONCERN-TEXT", "PLANTED-WITHHELD", "PLANTED-LAST", "PLANTED-LATEST"];

const git = (root, ...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid",
  "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { cwd: root, encoding: "utf8",
  env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });

function project() {
  const root = temp("custosa-cl9r2-repo-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
function plant(root) {
  mkdirSync(join(root, ".custosa/local/reports"), { recursive: true });
  for (const [rel, text] of Object.entries(PLANTED)) writeFileSync(join(root, ".custosa/local", rel), text);
}
/* A repository that committed its .custosa/local files, as a team might, or as a clone of one has them. */
function trackedRepo() {
  const root = project();
  plant(root);
  git(root, "init", "-q");
  git(root, "add", "-A");
  git(root, "commit", "-q", "-m", "init");
  return root;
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

async function check(root, { stateEnv = {}, args = { goal: "check" }, handler = () => ({ status: 200, json: EVALUATE_OK }) } = {}) {
  const configDir = join(temp("custosa-cl9r2-cfg-"), "custosa");
  const s = await stub(handler);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, stateEnv,
    now: () => Date.parse("2030-01-10T09:15:30Z"),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck(args, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400));
    return out;
  } finally {
    await s.close();
  }
}

for (const [mode, stateEnv] of [["CI unset", {}], ["CI=true", { CI: "true" }]]) {
  test(`Med 1 (${mode}): old .custosa/local files git tracks are never moved, deleted or read as ours`, async () => {
    const root = trackedRepo();
    const out = await check(root, { stateEnv });
    assert.notEqual(out.status, "done", "a plain check that does not end done");
    assert.equal(git(root, "status", "--porcelain", "-uall"), "", "the run changed the repository");
    for (const [rel, text] of Object.entries(PLANTED)) assert.equal(readFileSync(join(root, ".custosa/local", rel), "utf8"), text, rel);
    const kept = texts(localOf(root)).join("\n");
    for (const mark of MARKS) assert.ok(!kept.includes(mark), `${mark} reached the state folder`);
    assert.ok(!JSON.stringify(out).includes("PLANTED"), "tracked content in the answer or its local_notes");
    assert.equal(readTexts(root).has(ID_PLANT), false, "a tracked concerns.json read as our concern texts");
    assert.ok(!readWithheld(root).some((e) => e.note === "PLANTED-WITHHELD"), "a tracked withheld.jsonl read as our notes");
    assert.equal(readLast(root).status, "missing", "a tracked last.json taken as our last run");
  });
}

test("Med 1: untracked old files (git ignores them, as earlier versions set up) still move; in CI they stay", async () => {
  const ignoredRepo = () => {
    const root = project();
    mkdirSync(join(root, ".custosa"), { recursive: true });
    writeFileSync(join(root, ".custosa/.gitignore"), "local/\n*.custosa-tmp\n");
    git(root, "init", "-q");
    git(root, "add", "-A");
    git(root, "commit", "-q", "-m", "init");
    plant(root);
    return root;
  };
  const ci = ignoredRepo();
  await check(ci, { stateEnv: { CI: "true" } });
  for (const [rel, text] of Object.entries(PLANTED)) assert.equal(readFileSync(join(ci, ".custosa/local", rel), "utf8"), text, `CI moved ${rel}`);
  assert.equal(existsSync(localOf(ci)), false, "CI wrote the state folder");

  const root = ignoredRepo();
  await check(root);
  assert.equal(existsSync(join(root, ".custosa/local")), false, "the untracked old files moved, and the emptied folder went");
  assert.equal(git(root, "status", "--porcelain", "-uall"), "");
  assert.equal(readTexts(root).get(ID_PLANT)?.text, "PLANTED-CONCERN-TEXT");
  assert.equal(readFileSync(join(localOf(root), "reports", "latest.md"), "utf8"), "PLANTED-LATEST\n");
});

test("Low 1: an old withheld.jsonl that can't be deleted is merged once over 3 evaluations", { skip: process.getuid?.() === 0 }, async () => {
  const root = project();
  const old = join(root, ".custosa/local");
  mkdirSync(old, { recursive: true });
  writeFileSync(join(old, "withheld.jsonl"), PLANTED["withheld.jsonl"]);
  chmodSync(old, 0o555);
  try {
    for (let i = 0; i < 3; i += 1) await check(root);
    assert.equal(existsSync(join(old, "withheld.jsonl")), true, "the old file could not go");
  } finally { chmodSync(old, 0o755); }
  const lines = readFileSync(join(localOf(root), "withheld.jsonl"), "utf8").split("\n").filter((l) => l.includes("PLANTED-WITHHELD"));
  assert.equal(lines.length, 1, "one copy in the state folder");
  assert.equal(readWithheld(root).filter((e) => e.note === "PLANTED-WITHHELD").length, 1, "one copy read back");
});

test("Low 1: the merge keeps the 30-day cutoff, and every newer entry (T29 CL12: no count limit)", async () => {
  const root = project();
  const now = Date.now();
  const line = (at, note) => `${JSON.stringify({ at: new Date(at).toISOString(), session: null, field: "f", rules: ["r1"], note })}\n`;
  mkdirSync(join(root, ".custosa/local"), { recursive: true });
  let text = line(now - 31 * 86_400_000, "too old");
  for (let i = 0; i < 210; i += 1) text += line(now - 3_600_000 + i, `n${i}`);
  writeFileSync(join(root, ".custosa/local/withheld.jsonl"), text);
  mkdirSync(localOf(root), { recursive: true });
  writeFileSync(join(localOf(root), "withheld.jsonl"), line(now - 60_000, "in the state folder"));
  await check(root);
  const kept = readFileSync(join(localOf(root), "withheld.jsonl"), "utf8").trimEnd().split("\n").map((l) => JSON.parse(l).note);
  assert.equal(kept.length, 211);
  assert.ok(!kept.includes("too old"));
  assert.equal(kept.at(-1), "in the state folder");
  assert.equal(kept[0], "n0");
});

test("Low 2: writeState's .custosa/.gitignore names only the temp files, not local/", () => {
  const root = project();
  writeState(root, { status: "missing" }, {}, { env: {} });
  assert.equal(readFileSync(join(root, ".custosa/.gitignore"), "utf8"), "*.custosa-tmp\n");
});

const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const keyOf = (select, part) => JSON.stringify([Object.fromEntries(Object.entries(select).sort()), part ?? "detail"]);
const READS = new Map(Object.entries(FIXTURE.reads).map(([k, v]) => { const [s, p] = JSON.parse(k); return [keyOf(s, p), v]; }));
const doneAnswers = (call) => {
  const b = call.body;
  if (!b.select) return { status: 200, json: FIXTURE.page };
  const got = READS.get(keyOf(b.select, b.part)) ?? { matched: 0, part: b.part ?? "detail", results: [], select: b.select };
  return { status: 200, json: { goal: b.goal, session: FIXTURE.page.session, ...got, is_fetch_only: true, charged_units: 0,
    correlation_id: "corr_12345678" } };
};

test("Low 3: report_written shows the home folder as ~, and the whole path when home is not a prefix", async () => {
  const saved = { HOME: process.env.HOME, XDG_STATE_HOME: process.env.XDG_STATE_HOME };
  const dir = temp("custosa-cl9r2-home-");
  const NAME_MD = "custosa-report-20300110T091530Z.md";
  try {
    process.env.HOME = join(dir, "h");
    process.env.XDG_STATE_HOME = join(dir, "h", "state");
    const root = project();
    const out = await check(root, { args: { goal: "check", report: true }, handler: doneAnswers });
    const note = (out.local_notes ?? []).find((n) => n.startsWith("report_written:"));
    assert.ok(note, JSON.stringify(out.local_notes));
    assert.ok(note.includes(`is ~/state/custosa/${hashOf(root)}/reports/${NAME_MD} `), note);
    assert.ok(!note.includes(dir), note);

    process.env.XDG_STATE_HOME = join(dir, "hh");   // home "<dir>/h" is a string prefix of "<dir>/hh", not a folder of it
    const other = project();
    const out2 = await check(other, { args: { goal: "check", report: true }, handler: doneAnswers });
    const note2 = (out2.local_notes ?? []).find((n) => n.startsWith("report_written:"));
    assert.ok(note2 && note2.includes(`is ${join(dir, "hh", "custosa", hashOf(other), "reports", NAME_MD)} `), note2);
  } finally {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});

test("nit: report sent to get_result or schema_guidance points to check_schema; record still takes it", () => {
  const right = new RegExp(`^report belongs to ${NAME}, not `);
  assert.match(wrongToolProblem(RESULT_NAME, { session: "ps_abcdefghijklmnopqrstuv", select: { list: "fails" }, report: true }) ?? "", right);
  assert.match(wrongToolProblem(GUIDANCE_NAME, { goal: "plan", report: true }) ?? "", right);
  assert.equal(wrongToolProblem(RECORD_NAME, { session: "ps_abcdefghijklmnopqrstuv", rows: [], report: true }), null);
  assert.equal(wrongToolProblem(NAME, { goal: "check", report: true }), null);
});
