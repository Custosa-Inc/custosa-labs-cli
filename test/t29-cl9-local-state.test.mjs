/* T29 CL9 (T29-P1-C845): reports out of the user's repository.
 *
 * Every completed run wrote a dated report (up to 100), latest.md, last.json, concerns.json and a .gitignore into the
 * project, and the assistant's own Grep later read stale reports back. Now Custosa's own files for a project live in
 * the user's state folder, $XDG_STATE_HOME/custosa/<project hash>/ (~/.local/state, or %LOCALAPPDATA% on Windows,
 * when unset), a report is written only when asked (report: true) and with no cap, and a concern text already kept in
 * the old place (.custosa/local/concerns.json) is read once and moved, never lost.
 *
 * The pin: after a run, the repository holds no new file from us except what the person asked for.
 * Stub evaluator and temp folders only; XDG_STATE_HOME points into this process's own temp folder. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import * as REPORT from "../lib/inspector/report.mjs";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { readTexts, rememberRaised } from "../lib/inspector/concerns.mjs";
import { keepWithheld } from "../lib/inspector/withheld.mjs";
import { clearOldLocal } from "../lib/inspector/localstate.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const STATE = temp("custosa-cl9-state-");
process.env.XDG_STATE_HOME = STATE;
const TOKEN = `phisc_${"t".repeat(43)}`;
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const keyOf = (select, part) => JSON.stringify([Object.fromEntries(Object.entries(select).sort()), part ?? "detail"]);
const READS = new Map(Object.entries(FIXTURE.reads).map(([k, v]) => { const [s, p] = JSON.parse(k); return [keyOf(s, p), v]; }));
const RULES = loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url)));
const quiet = {
  ruleset: { id: "2026-10-20.0123abcd", rules: RULES, queries: [] },
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};

// The state folder of a project: a stable hash of the project root's real path, under $XDG_STATE_HOME/custosa.
const localOf = (root) => join(STATE, "custosa", createHash("sha256").update(realpathSync(root)).digest("hex").slice(0, 32));

function repo() {
  const root = temp("custosa-cl9-repo-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
/* Every path under root, folders too, so a new empty .custosa counts as well. */
function tree(root) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      out.push(relative(root, p));
      if (lstatSync(p).isDirectory()) walk(p);
    }
  };
  walk(root);
  return out.sort();
}

function answers() {
  return (call) => {
    const b = call.body;
    if (!b.select) return { status: 200, json: FIXTURE.page };
    const got = READS.get(keyOf(b.select, b.part)) ?? { matched: 0, part: b.part ?? "detail", results: [], select: b.select };
    return { status: 200, json: { goal: b.goal, session: FIXTURE.page.session, ...got, is_fetch_only: true, charged_units: 0,
      correlation_id: "corr_12345678" } };
  };
}

async function reportRun(args, root) {
  const configDir = join(temp("custosa-cl9-cfg-"), "custosa");
  const s = await stub(answers());
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: {}, now: () => Date.parse("2030-01-10T09:15:30Z"),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
    environmentFor: () => ({ environment: { value: "unknown", source: "setup" }, note: null }),
    build: async () => ({ notes: [], documents: [{ project: 0, label: "", nested: false, other: false, skipped: false,
      root_id: "0".repeat(64), abs: root, document: { session: null } }] }) });
  try {
    return await runCheck(args, { roots: [root] });
  } finally {
    await s.close();
  }
}

test("a done check that asked for no report writes no report, here or in the project", async () => {
  const root = repo();
  const before = tree(root);
  const out = await reportRun({ goal: "check" }, root);
  assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400));
  assert.deepEqual(tree(root), before);
  assert.equal(existsSync(join(localOf(root), "reports")), false);
  assert.ok(!(out.local_notes ?? []).some((n) => /^report_(not_)?written:/.test(n)), JSON.stringify(out.local_notes));
});

test("a done check with report: true writes the report and last.json in the state folder, and the note names it", async () => {
  const root = repo();
  const before = tree(root);
  const out = await reportRun({ goal: "check", report: true }, root);
  assert.deepEqual(tree(root), before, "nothing new in the project");
  const reports = join(localOf(root), "reports");
  assert.deepEqual(readdirSync(reports).sort(), ["custosa-report-20300110T091530Z.md", "last.json", "latest.md"]);
  assert.equal(lstatSync(join(reports, "latest.md")).mode & 0o777, 0o600);
  assert.equal(lstatSync(localOf(root)).mode & 0o777, 0o700);
  const note = out.local_notes.find((n) => n.startsWith("report_written:"));
  assert.ok(note && note.includes(join(reports, "custosa-report-20300110T091530Z.md")), JSON.stringify(out.local_notes));
});

test("reports asked for are all kept: no cap of 100", async () => {
  assert.equal(REPORT.MAX_REPORTS, undefined);
  const root = repo();
  const reports = join(localOf(root), "reports");
  mkdirSync(reports, { recursive: true });
  for (let i = 0; i < 100; i += 1) writeFileSync(join(reports, `custosa-report-202901${String(1 + (i % 28)).padStart(2, "0")}T0000${String(i).padStart(2, "0")}Z.md`), "old\n");
  await reportRun({ goal: "check", report: true }, root);
  assert.equal(readdirSync(reports).filter((n) => n.startsWith("custosa-report-")).length, 101);
});

const A = { category: "access", area: "access", file_kind: "route_handler", practice_id: "authz-every-handler", proposed_severity: "high" };
const TEXT_A = "The notes handler loads a note by its id without checking that the caller owns it.";
const TEXT_OLD = "Failed sign-ins are not recorded anywhere the team can read.";
const ID_A = "cn_00000000000000a1", ID_OLD = "cn_00000000000000b2";
const listed = (id, meta, extra = {}) => ({ concern_id: id, ...meta, severity: meta.proposed_severity, status: "unconfirmed",
  label: "waits for a confirm", raised_now: false, next: { awaiting: "confirm", options: [{ id: "real_problem" }] }, ...extra });
const INDEX = (concerns) => ({
  result_counts: { by_state: { pass: 0, fail: 0, not_applicable: 0, needs_review: 0, unknown: 0, error: 0 }, by_severity: {},
    by_state_and_severity: [] },
  practices: [], fails: [], open: [], questions: [], concerns, fixes: [], lists: [],
});
const oldConcerns = (root) => {
  mkdirSync(join(root, ".custosa/local"), { recursive: true });
  writeFileSync(join(root, ".custosa/local/concerns.json"), `${JSON.stringify({ version: 1, concerns: { [ID_OLD]: { text: TEXT_OLD, category: "logging" } } })}\n`);
};

test("a concern text is kept in the state folder, never in the project", () => {
  const root = repo();
  const before = tree(root);
  const kept = rememberRaised(root, [{ ...A, note: TEXT_A }], { concerns: [listed(ID_A, A, { raised_now: true })] });
  assert.equal(kept.note, null);
  assert.deepEqual(tree(root), before);
  const file = join(localOf(root), "concerns.json");
  assert.equal(lstatSync(file).mode & 0o777, 0o600);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).concerns[ID_A].text, TEXT_A);
});

test("a concern text in the old .custosa/local/concerns.json is read, then moved on the next write, never lost", async () => {
  const root = repo();
  oldConcerns(root);
  // T29 CL9 r2: an old file is read or moved only once clearOldLocal has found git doesn't track it (each evaluation runs it)
  assert.equal(readTexts(root).has(ID_OLD), false, "not read before the tracked check");
  assert.equal(await clearOldLocal(root, { env: {} }), true);
  assert.equal(readTexts(root).get(ID_OLD)?.text, TEXT_OLD, "read from the old place before it moves");
  rememberRaised(root, [{ ...A, note: TEXT_A }], { concerns: [listed(ID_A, A, { raised_now: true })] });
  assert.equal(existsSync(join(root, ".custosa/local/concerns.json")), false, "the old file is gone");
  assert.equal(existsSync(join(root, ".custosa/local")), false, "and its empty folder");
  const kept = JSON.parse(readFileSync(join(localOf(root), "concerns.json"), "utf8")).concerns;
  assert.deepEqual(Object.keys(kept), [ID_OLD, ID_A]);
  assert.equal(kept[ID_OLD].text, TEXT_OLD);
  assert.deepEqual([...readTexts(root).keys()], [ID_OLD, ID_A]);
});

test("a withheld note is kept in the state folder, never in the project", () => {
  const root = repo();
  const before = tree(root);
  assert.equal(keepWithheld(root, [{ session: null, field: "verdicts[0].note", rules: ["r1"], note: "held" }]), true);
  assert.deepEqual(tree(root), before);
  assert.ok(existsSync(join(localOf(root), "withheld.jsonl")));
});

// The pin: Claude's own Grep must never find our files in the tree. A check that raises a concern (kept local), and a
// done check that asked for its report, leave the repository exactly as it was.
test("after a run, the repository holds no new file from us except what the person asked for", async () => {
  const root = repo();
  const before = tree(root);
  const configDir = join(temp("custosa-cl9-cfg-"), "custosa");
  const s = await stub(() => ({ status: 200, json: { ...EVALUATE_OK, index: INDEX([listed(ID_A, A, { raised_now: true })]) } }));
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, buildOptions: quiet, stateEnv: {},
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  try {
    const out = await runCheck({ goal: "check", concerns: [{ ...A, note: TEXT_A }] }, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400));
    assert.equal(out.index.concerns[0].local_text, TEXT_A);
  } finally { await s.close(); }
  assert.deepEqual(tree(root), before);
  await reportRun({ goal: "check", report: true }, root);
  assert.deepEqual(tree(root), before);
  assert.ok(existsSync(join(localOf(root), "reports", "latest.md")));
});

test("an evaluation moves an old concern file even when it raises nothing; the old reports go with it", async () => {
  const root = repo();
  oldConcerns(root);
  const oldReports = join(root, ".custosa/local/reports");
  mkdirSync(oldReports, { recursive: true });
  writeFileSync(join(oldReports, "custosa-report-20290101T000000Z.md"), "old report\n");
  writeFileSync(join(oldReports, "latest.md"), "old report\n");
  await reportRun({ goal: "check" }, root);
  assert.equal(existsSync(join(root, ".custosa/local")), false, JSON.stringify(tree(root)));
  assert.equal(readTexts(root).get(ID_OLD)?.text, TEXT_OLD);
  assert.equal(readFileSync(join(localOf(root), "reports", "custosa-report-20290101T000000Z.md"), "utf8"), "old report\n");
});

test("the state folder: XDG_STATE_HOME, else ~/.local/state, or %LOCALAPPDATA% on Windows", async () => {
  const { stateRoot } = await import("../lib/inspector/localstate.mjs");
  assert.equal(stateRoot({ env: { XDG_STATE_HOME: "/x/state" }, home: "/h", platform: "linux" }), join("/x/state", "custosa"));
  assert.equal(stateRoot({ env: { XDG_STATE_HOME: "" }, home: "/h", platform: "darwin" }), join("/h", ".local", "state", "custosa"));
  assert.equal(stateRoot({ env: {}, home: "/h", platform: "linux" }), join("/h", ".local", "state", "custosa"));
  assert.equal(stateRoot({ env: { LOCALAPPDATA: "C:\\Users\\a\\AppData\\Local" }, home: "C:\\Users\\a", platform: "win32" }),
    join("C:\\Users\\a\\AppData\\Local", "custosa"));
  // a relative XDG_STATE_HOME is not used (the XDG spec says to ignore it)
  assert.equal(stateRoot({ env: { XDG_STATE_HOME: "rel/state" }, home: "/h", platform: "linux" }), join("/h", ".local", "state", "custosa"));
});
