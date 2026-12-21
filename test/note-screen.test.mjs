/* Screening design §4, §8, §13 items 8 and 18: before anything is sent, check_schema screens each verdict and
 * concern note with screen.mjs, on the snapshot ids of the first root's fact document and the session's previous
 * accepted note. T29 H8: a refused note never refuses the call; on the first try it is withheld (note_withheld: true),
 * kept only in withheld.jsonl in the project's state folder (T29 CL9), and the call goes on; local_notes name each
 * withheld note and its rules, never the note itself. Rules here are S3's made-up parity rule file, since the
 * shipped one waits on the evaluator's rule file. Stub evaluator and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, NOTE_WITHHELD } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { rulesFromDoc } from "../lib/screen.mjs";
import { snapshotIds } from "../lib/inspector/snapshot.mjs";
import { readWithheld } from "../lib/inspector/withheld.mjs";
import { rootId } from "../lib/inspector/ids.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/screen-parity.a042bef7.json", import.meta.url), "utf8"));
const NOTE_RULES = rulesFromDoc(FIXTURE.doc, FIXTURE.sets);
const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const TOKEN = `phisc_${"t".repeat(43)}`;
const SESSION = EVALUATE_OK.session;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
function repo() {
  const root = temp("notes-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
const dev = () => ({ environment: { value: "development", source: "setup" }, note: null, service: "app" });
async function setup({ noteRules = NOTE_RULES, now, key, respond = (c) => ({ status: 200, json: { ...EVALUATE_OK, goal: c.body.goal ?? "check" } }) } = {}) {
  const configDir = join(temp("notes-cfg-"), "custosa");
  const s = await stub(respond);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const builds = [];
  // learning on, so notes leave and are screened (the gate has its own tests, learning-gate)
  // marked development, so the rewrite tests can refuse a fix for its finding_ids (the one refusal that keeps a build)
  const runCheck = makeRunCheck({ sessions: knownSessions(now ? { now } : {}), configDir, localOnly: false, buildOptions: quiet, noteRules, learningFor: () => true, ...(now ? { now } : {}),
    environmentFor: dev,
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
    build: async (roots, opts) => { builds.push(opts); return (await import("../lib/inspector/factdoc.mjs")).buildFactDocuments(roots, key ? { ...opts, key } : opts); } });
  return { s, runCheck, builds };
}

const NAMED = "The notes for Jane Smith are logged.";
const MRN = "Patient MRN 4471-882-19 is logged.";
const CLEAN = "The insert has no owner check.";
const verdict = (note) => ({ practice_id: "authz-every-handler", state: "fail", reason_code: "control_missing", ...(note ? { note } : {}) });
const concern = (note) => ({ category: "logging", area: "logging", file_kind: "server_module", proposed_severity: "high", note });
/* T29-P1-C1017: an install key whose root_id for this root holds `text`. root_id is a random-looking 64-hex HMAC of the
 * temp root's path, so about 1 run in 1,070 it held "4471" by chance (labs-cli run 50391542985, test 1329). */
function keyWhoseRootIdHolds(root, text) {
  for (let i = 0; ; i++) {
    const key = Buffer.alloc(32);
    key.writeUInt32BE(i);
    if (rootId(key, root).includes(text)) return key;
  }
}

test("the first root's document has the snapshot ids a note may name in backticks", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    await runCheck({ goal: "check" }, { roots: [root] });
    assert.ok(snapshotIds(s.calls[0].body.fact_document).has("src/db.ts"));
  } finally { await s.close(); }
});

test("H8: a refused note is withheld on the first call, and local_notes name each withheld note and its rules, never the note", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const out = await runCheck({ goal: "check", session: SESSION, verdicts: [verdict(CLEAN), verdict(NAMED)], concerns: [concern(MRN)] }, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.equal(s.calls.length, 1);
    const said = out.local_notes.find((n) => n.startsWith(NOTE_WITHHELD.split("{")[0]));
    assert.ok(said, JSON.stringify(out.local_notes));
    assert.match(said, /verdicts\[1\]\.note \(context_name, name_alone, name_pair, placeholder_value\)/);
    assert.match(said, /concerns\[0\]\.note \(hotword_digits, digit_run\)/);
    assert.ok(!said.includes("verdicts[0]"));
    assert.ok(!said.includes("Jane") && !said.includes("4471"));
  } finally { await s.close(); }
});

test("a note with a backticked snapshot name passes and is sent as written; an unknown backticked name is refused", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const ok = "`src/db.ts` inserts rows without an owner check.";
    await runCheck({ goal: "check", session: SESSION, verdicts: [verdict(ok)], concerns: [concern(CLEAN)] }, { roots: [root] });
    assert.equal(s.calls.length, 1);
    assert.deepEqual(s.calls[0].body.verdicts, [verdict(ok)]);
    assert.deepEqual(s.calls[0].body.concerns, [concern(CLEAN)]);
    const out = await runCheck({ goal: "check", session: SESSION, verdicts: [verdict("`nope.ts` is open.")] }, { roots: [root] });
    assert.equal(s.calls.length, 2);
    assert.deepEqual(s.calls[1].body.verdicts, [{ ...verdict(), note_withheld: true }]);
    assert.match(out.local_notes.join("\n"), /verdicts\[0\]\.note \(unknown_backtick_ref\)/);
  } finally { await s.close(); }
});

test("H8: each refused note is withheld and kept locally on the first call, and the call goes on", async () => {
  const root = repo();
  // a root_id that holds the note's digits, so the check below must look past it (it is no note text)
  const { s, runCheck } = await setup({ key: keyWhoseRootIdHolds(root, "4471") });
  try {
    const args = { goal: "check", session: SESSION, verdicts: [verdict(CLEAN), verdict(NAMED)], concerns: [concern(MRN)] };
    await runCheck(args, { roots: [root] });
    assert.equal(s.calls.length, 1);
    const body = s.calls[0].body;
    assert.deepEqual(body.verdicts, [verdict(CLEAN), { ...verdict(), note_withheld: true }]);
    assert.deepEqual(body.concerns, [{ ...concern(), note: undefined, note_withheld: true }].map(({ note, ...c }) => c));
    // no note text anywhere in the body; root_id is left out of the scan, since it is hex that can hold any digits
    assert.ok(body.fact_document.root_id.includes("4471"));
    const sent = JSON.stringify({ ...body, fact_document: { ...body.fact_document, root_id: null } });
    assert.ok(!sent.includes("Jane") && !sent.includes("4471"));
    const kept = readWithheld(root);
    assert.deepEqual(kept.map((e) => [e.session, e.field, e.note, e.rules]), [
      [SESSION, "verdicts[1].note", NAMED, ["context_name", "name_alone", "name_pair", "placeholder_value"]],
      [SESSION, "concerns[0].note", MRN, ["hotword_digits", "digit_run"]],
    ]);
  } finally { await s.close(); }
});

test("with no note rule file, notes go out as before (the local value screens still run first)", async () => {
  const root = repo();
  const { s, runCheck } = await setup({ noteRules: null });
  try {
    await runCheck({ goal: "check", session: SESSION, verdicts: [verdict(NAMED)] }, { roots: [root] });
    assert.equal(s.calls.length, 1);
  } finally { await s.close(); }
});

/* The rewrite tests below: since T29 H8 a refused note never refuses a call, so a fix refused for its finding_ids is
 * the refused call whose build is kept. BAD names a file the check never walked, GOOD a walked one. */
const BAD = ["authz-every-handler@src/missing.ts:3"];
const GOOD = ["authz-every-handler@src/db.ts:1"];

test("a rewrite after a refused call reuses the document already built, never rescans (§13 item 8)", async () => {
  const root = repo();
  let skew = 0; // the client's deadlines are real time, so the clock is too, moved on by skew
  const { s, runCheck, builds } = await setup({ now: () => Date.now() + skew });
  try {
    const refused = { goal: "fix", session: SESSION, finding_ids: BAD };
    assert.equal((await runCheck(refused, { roots: [root] })).error, "finding_ids_refused");
    assert.equal(builds.length, 1);
    writeFileSync(join(root, "src/later.ts"), "export const x = 1;\n"); // a rescan would see this file
    await runCheck({ ...refused, finding_ids: GOOD }, { roots: [root] });
    assert.equal(builds.length, 1, "the rewrite reused the built document");
    assert.equal(s.calls.length, 1);
    assert.ok(!JSON.stringify(s.calls[0].body.fact_document).includes("src/later.ts"));
    // used once: the next call builds anew
    await runCheck({ ...refused, finding_ids: GOOD }, { roots: [root] });
    assert.equal(builds.length, 2);
  } finally { await s.close(); }
});

test("a built document is reused only by the same session, roots and answers, and only for 10 minutes", async () => {
  const root = repo();
  let skew = 0; // the client's deadlines are real time, so the clock is too, moved on by skew
  const { s, runCheck, builds } = await setup({ now: () => Date.now() + skew });
  try {
    const refused = { goal: "fix", session: SESSION, finding_ids: BAD };
    assert.equal((await runCheck(refused, { roots: [root] })).error, "finding_ids_refused");
    await runCheck({ ...refused, session: "ps_zyxwvutsrqponmlkjihgfe", finding_ids: GOOD }, { roots: [root] });
    assert.equal(builds.length, 2, "another session builds anew");
    await runCheck({ ...refused, finding_ids: GOOD, include_other_roots: true }, { roots: [root] });
    assert.equal(builds.length, 3, "other arguments to the build build anew");
    await runCheck(refused, { roots: [root] });
    assert.equal(builds.length, 3, "a second refusal reuses the first call's document and keeps it again");
    skew += 10 * 60_000 + 1;
    await runCheck({ ...refused, finding_ids: GOOD }, { roots: [root] });
    assert.equal(builds.length, 4, "an old document is never reused");
  } finally { await s.close(); }
});

test("a get_result read that issues new expects for the answers between a refused call and its rewrite makes the rewrite build anew", async () => {
  // The build reads the session's issued expects, so the kept document is reused only while they hold.
  const root = repo();
  let skew = 0;
  const q = { question_id: "location", object_id: "a-b@one", practice_id: "a-b", ask: "Where is it?", answers: ["here", "not_found", "not_present"], expects: ["call", "function"] };
  const { s, runCheck, builds } = await setup({ now: () => Date.now() + skew,
    respond: (call) => ({ status: 200, json: call.body.select ? { goal: "check", session: call.body.session, select: call.body.select,
      part: "detail", matched: 1, results: [q], is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } : { ...EVALUATE_OK, goal: call.body.goal } }) });
  try {
    const answer = { object_id: "a-b@one", question_id: "location", answer: "here", location: "src/db.ts:1" };
    const refused = { goal: "fix", session: SESSION, answers: [answer], finding_ids: BAD };
    assert.equal((await runCheck(refused, { roots: [root] })).error, "finding_ids_refused");
    await runCheck({ goal: "check", session: SESSION, select: { list: "questions.a-b" } }, { roots: [root] });
    await runCheck({ ...refused, finding_ids: GOOD }, { roots: [root] });
    assert.deepEqual(builds.map((b) => b.answers[0]?.expects), [undefined, ["call", "function"]], "the rewrite built anew, with the new expects");
    assert.ok(s.calls.at(-1).body.fact_document, "the rewrite was sent");
  } finally { await s.close(); }
});

// the note screen's default rule file is the copy sync-rules makes from core's manifest contracts,
// lib/inspector/contracts/screen_rules.json, which the package ships. With it, a full name in a note refuses; the tool
// never falls back to no note screen.
test("the default note rules are the synced contracts copy, and they refuse a full name", async () => {
  const tool = await import("../lib/inspector/tool.mjs");
  const { screenRaw } = await import("../lib/screen.mjs");
  assert.equal(fileURLToPath(tool.NOTE_RULES_FILE), fileURLToPath(new URL("../lib/inspector/contracts/screen_rules.json", import.meta.url)));
  const rules = tool.defaultNoteRules();
  assert.ok(rules, "the shipped rule file loads");
  assert.equal(tool.defaultNoteRules(), rules, "loaded once");
  assert.equal(screenRaw("Windy Okafor was admitted", [], rules).decision, "refuse");
  assert.equal(screenRaw("rename foo to baz in settle.py", [], rules).decision, "pass");
});
