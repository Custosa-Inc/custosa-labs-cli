/* T29 H16b r2 (T29-P3-C1485 med 1). A fix call with include_other_roots asks its one question from inside the tool, after
 * the note screen. The screen's previous note is the last note really sent (screen.mjs), and a withheld note is kept in
 * .custosa/local/withheld.jsonl only for a call that goes on. So a declined fix, or a 2026-07-28 confirm_fix never
 * answered, moves neither. Three calls, one session, parity note rules and learning on: a check sends a note with "mrn";
 * a fix with another note is declined or never answered; a check with "the value is 4829" is refused, as on base
 * 1ae58828, since the last note sent still names the mrn. Both eras: 2025 elicitation and 2026-07-28 input_required. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startServer } from "../lib/inspector/server.mjs";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { rulesFromDoc } from "../lib/screen.mjs";
import { EVALUATE_OK, stub } from "./stub-evaluator.mjs";

const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/screen-parity.5e907cf8.json", import.meta.url), "utf8"));
const NOTE_RULES = rulesFromDoc(FIXTURE.doc, FIXTURE.sets);
const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const MODERN = "2026-07-28";
const SESSION = EVALUATE_OK.session;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const dev = (x) => ({ environment: { value: "development", source: "setup" }, note: null, service: "app" });
const concern = (note) => ({ category: "logging", area: "logging", file_kind: "server_module", proposed_severity: "high", note });
const SEED = "seed row 1 has an mrn";
const CLEAN = "the insert has no owner check";
const VALUE = "the value is 4829";
const FIX = { goal: "fix", session: SESSION, finding_ids: ["rls-off@public.patients"], include_other_roots: true };

function project() {
  const root = temp("custosa-h16b-notes-");
  mkdirSync(join(root, ".git"));
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src/db.ts"), 'export async function save(p) { await db.from("patients").insert(p); }\n');
  mkdirSync(join(root, "inner", ".git", "objects"), { recursive: true });
  writeFileSync(join(root, "inner", ".git", "HEAD"), "ref: refs/heads/main\n");
  writeFileSync(join(root, "inner", "x.ts"), "export const x = 1;\n");
  return root;
}

/* The real tool with parity note rules and learning on, behind the real server. `answer` is the 2025 host's answer to
 * the elicitation. */
async function harness({ modern = false, answer = { action: "decline" } } = {}) {
  const configDir = join(temp("custosa-h16b-cfg-"), "custosa");
  const s = await stub((c) => ({ status: 200, json: { ...EVALUATE_OK, goal: c.body.goal } }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, environmentFor: dev, noteRules: NOTE_RULES, learningFor: () => true,
    buildOptions: {
      ruleset: RULESET,
      collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
    },
    runProofs: async (proofs) => proofs.map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, result: "pass" })),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  const stdin = new PassThrough(), stdout = new PassThrough();
  const root = project();
  const done = startServer({ stdin, stdout, root, runCheck, markFor: dev });
  let buffer = "", nextId = 1;
  const pending = new Map(), asked = [];
  const send = (msg) => stdin.write(JSON.stringify(msg) + "\n");
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.method === "elicitation/create") { asked.push(msg.params); send({ jsonrpc: "2.0", id: msg.id, result: answer }); }
      else if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => new Promise((ok) => { const id = nextId++; pending.set(id, ok); send({ jsonrpc: "2.0", id, method, params }); });
  const caps = { elicitation: {} };
  const envelope = { _meta: { "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientInfo": { name: "h16b-test", version: "0" }, "io.modelcontextprotocol/clientCapabilities": caps } };
  if (!modern) {
    await request("initialize", { protocolVersion: "2025-11-25", clientInfo: { name: "h16b-test", version: "0" }, capabilities: caps });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
  }
  const call = async (args) => (await request("tools/call", { name: "check_schema", arguments: args, ...(modern ? envelope : {}) })).result;
  return { s, call, asked, root, end: async () => { stdin.end(); await done; await s.close(); } };
}
const refusal = (r) => JSON.parse(r.content[0].text.slice(r.content[0].text.indexOf("\n\n") + 2));
const sentNotes = (s) => s.calls.flatMap((c) => (c.body.concerns ?? []).map((x) => x.note));

for (const modern of [false, true]) {
  const era = modern ? "2026-07-28, confirm_fix never answered" : "2025 elicitation, declined";
  test(`C1485 med 1 (${era}): a fix not sent leaves the last sent note in place; the next note is screened against it`, async () => {
    const h = await harness({ modern });
    try {
      const one = await h.call({ goal: "check", session: SESSION, concerns: [concern(SEED)] });
      assert.equal(one.isError, undefined, JSON.stringify(one));
      assert.deepEqual(sentNotes(h.s), [SEED]);
      const two = await h.call({ ...FIX, concerns: [concern(CLEAN)] });
      if (modern) assert.ok(two.inputRequests?.confirm_fix, JSON.stringify(two));
      else { assert.equal(h.asked.length, 1); assert.equal(two.structuredContent?.headline, "The person did not approve fixes.", JSON.stringify(two)); }
      assert.equal(h.s.calls.length, 1, "the fix sent nothing");
      const three = await h.call({ goal: "check", session: SESSION, concerns: [concern(VALUE)] });
      assert.equal(three.isError, true, JSON.stringify(three));
      assert.equal(refusal(three).error, "note_refused");
      assert.equal(h.s.calls.length, 1, "nothing sent");
      assert.ok(!sentNotes(h.s).includes(VALUE));
    } finally { await h.end(); }
  });

  test(`C1485 med 1 (${era}): a note withheld on a fix not sent is not written to withheld.jsonl`, async () => {
    const h = await harness({ modern });
    try {
      const file = join(h.root, ".custosa", "local", "withheld.jsonl");
      await h.call({ goal: "check", session: SESSION, concerns: [concern(SEED)] });
      // the session's two refused calls: the value, after the mrn
      for (let i = 0; i < 2; i += 1) {
        const r = await h.call({ goal: "check", session: SESSION, concerns: [concern(VALUE)] });
        assert.equal(r.isError, true, JSON.stringify(r));
        assert.equal(refusal(r).error, "note_refused");
      }
      // a third note still refused is withheld, on a call that then is not sent
      const two = await h.call({ ...FIX, concerns: [concern(VALUE)] });
      if (modern) assert.ok(two.inputRequests?.confirm_fix, JSON.stringify(two));
      else assert.equal(two.structuredContent?.headline, "The person did not approve fixes.", JSON.stringify(two));
      assert.equal(h.s.calls.length, 1, "the fix sent nothing");
      assert.equal(existsSync(file), false, "no withheld note kept for a call that was not sent");
    } finally { await h.end(); }
  });
}
