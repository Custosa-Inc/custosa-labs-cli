// T29 tracker H4, CLI slice 2 (P3 C1115, plan lab/T29/h4/plan.md): the CLI's own checks of a verdict or concern
// (the tool's input schema, verdictsProblem, concernsProblem) refuse that item alone, as rows are (C641): the bad one
// is never sent, the rest are, and the answer lists it in verdicts_refused or concerns_refused by its index in the
// call. The note screen (note_refused) is left as it is: H8 deletes it (C690).
import { test } from "node:test";
import assert from "node:assert/strict";
import { realpathSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import AjvModule from "ajv";
import { TOOLS } from "../lib/inspector/tool.mjs";
import { EVALUATE_OK } from "./stub-evaluator.mjs";

const Ajv = AjvModule.default ?? AjvModule;
const SESSION = EVALUATE_OK.session;
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const GOOD = { practice_id: "rls-enabled", state: "pass", reason_code: "control_at" };

test("check_schema's input schema takes a call whose one verdict or concern is malformed; that item is refused alone later", () => {
  const validate = new Ajv({ strict: false }).compile(TOOLS[0].inputSchema);
  const body = { goal: "check", session: SESSION, verdicts: [GOOD, { ...GOOD, practice_id: "audit-log-reads", state: "maybe" }] };
  assert.ok(validate(body), JSON.stringify(validate.errors));
});

test("through the server, a verdict with a blank note is refused alone: the rest are sent and the summary names it", async () => {
  const { PassThrough } = await import("node:stream");
  const { startServer } = await import("../lib/inspector/server.mjs");
  const stdin = new PassThrough(), stdout = new PassThrough();
  const root = temp("h4-cli-");
  const seen = [];
  const done = startServer({ stdin, stdout, root, runCheck: async (args) => { seen.push(args); return { ...EVALUATE_OK }; } });
  let buffer = "", id = 0;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    for (let nl; (nl = buffer.indexOf("\n")) >= 0;) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => new Promise((ok) => { const n = ++id; pending.set(n, ok); stdin.write(JSON.stringify({ jsonrpc: "2.0", id: n, method, params }) + "\n"); });
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" }, capabilities: {} });
  stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  const bad = { ...GOOD, practice_id: "audit-log-reads", note: "   " };
  const out = await request("tools/call", { name: TOOLS[0].name, arguments: { goal: "check", session: SESSION, verdicts: [bad, GOOD] } });
  assert.equal(out.result.isError, undefined, JSON.stringify(out.result));
  assert.deepEqual(seen.map((a) => a.verdicts), [[GOOD]]);
  assert.match(out.result.content[0].text, /Verdicts: 1 refused alone \(verdicts_refused\), the others were taken: verdicts\[0\]\.note \(bad_note\)/);
  stdin.end();
  await done;
});
