/* T29 H8 (now half, R1-F8): with learning on, a verdict or concern note the note screen refuses never refuses the
 * call. On the first try the note is dropped, the verdict (or concern) goes out without it (note_withheld: true), the
 * note is kept only in withheld.jsonl on this computer, and the answer's local_notes name each withheld note's field
 * and rules, never the note. Before, the session's first two such calls were refused whole (note_refused) and sent
 * nothing, the valid verdicts with them (7 of 15 check calls in two fullhp runs). Shipped note rules, stub evaluator,
 * temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeRunCheck, defaultNoteRules } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { screenRaw } from "../lib/screen.mjs";
import { readWithheld } from "../lib/inspector/withheld.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const SESSION = EVALUATE_OK.session;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const quiet = {
  ruleset: RULESET,
  collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
  collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
};
function repo() {
  const root = temp("h8-notes-");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  return root;
}
async function setup() {
  const configDir = join(temp("h8-cfg-"), "custosa");
  const s = await stub(() => ({ status: 200, json: EVALUATE_OK }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  // the shipped note rules (noteRules not given), learning on so notes leave and are screened
  const runCheck = makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false, buildOptions: quiet, learningFor: () => true,
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  return { s, runCheck };
}

const REFUSED = "Patient MRN 4471-882-19 is logged.";
const CLEAN = "The insert has no owner check.";
const verdict = (note, practice_id = "authz-every-handler") => ({ practice_id, state: "fail", reason_code: "control_missing", ...(note ? { note } : {}) });
const concern = (note) => ({ category: "logging", area: "logging", file_kind: "server_module", proposed_severity: "high", note });

test("the shipped screen refuses the note these tests use, and passes the clean one", () => {
  assert.equal(screenRaw(REFUSED, [], defaultNoteRules()).decision, "refuse");
  assert.equal(screenRaw(CLEAN, [], defaultNoteRules()).decision, "pass");
});

test("H8: a refused verdict note is dropped and the verdict is sent without it on the first call, never a refusal", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const out = await runCheck({ goal: "check", session: SESSION, verdicts: [verdict(CLEAN), verdict(REFUSED, "rls-on")] }, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.equal(s.calls.length, 1, "sent on the first call");
    assert.deepEqual(s.calls[0].body.verdicts, [verdict(CLEAN), { ...verdict(null, "rls-on"), note_withheld: true }]);
    assert.ok(!JSON.stringify({ ...s.calls[0].body, fact_document: null }).includes("4471"), "the note is never sent");
    // the assistant is told which note was withheld and why, never the note
    const said = (out.local_notes ?? []).join("\n");
    assert.match(said, /verdicts\[1\]\.note \(hotword_digits, digit_run\)/, said);
    assert.match(said, /withheld/);
    assert.ok(!said.includes("4471"));
    assert.deepEqual(readWithheld(root).map((e) => [e.session, e.field, e.note]), [[SESSION, "verdicts[1].note", REFUSED]]);
  } finally { await s.close(); }
});

test("H8: a refused concern note is withheld and the concern sent on the first call, never a refusal", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    const out = await runCheck({ goal: "check", session: SESSION, verdicts: [verdict(CLEAN)], concerns: [concern(REFUSED)] }, { roots: [root] });
    assert.equal(out.error, undefined, JSON.stringify(out));
    assert.equal(s.calls.length, 1);
    const { note, ...rest } = concern(REFUSED);
    assert.deepEqual(s.calls[0].body.concerns, [{ ...rest, note_withheld: true }]);
    assert.deepEqual(s.calls[0].body.verdicts, [verdict(CLEAN)]);
    assert.match((out.local_notes ?? []).join("\n"), /concerns\[0\]\.note \(hotword_digits, digit_run\)/);
  } finally { await s.close(); }
});

test("H8: every call of a session goes out, the same refused note or not", async () => {
  const root = repo();
  const { s, runCheck } = await setup();
  try {
    for (let i = 1; i <= 3; i += 1) {
      const out = await runCheck({ goal: "check", session: SESSION, verdicts: [verdict(REFUSED)] }, { roots: [root] });
      assert.equal(out.error, undefined, JSON.stringify(out));
      assert.equal(s.calls.length, i);
    }
  } finally { await s.close(); }
});
