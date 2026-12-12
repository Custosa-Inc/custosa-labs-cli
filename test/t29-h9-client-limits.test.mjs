/* T29 tracker H9: the client's result limits. Measured on Claude Code 2.1.340 (lab/T29/h9, T29-P3-C1155): the model
 * sees only a tool result's structuredContent, never the text block, and the text block isn't counted toward the
 * limit; `_meta["anthropic/maxResultSizeChars"]` on a tool sets that tool's limit (a result past it goes to a file
 * with a 2 KB preview). So for Claude Code (clientInfo.name "claude-code") the summary goes into structuredContent as
 * `summary`, the text keeps no second copy of the JSON, and every tool declares a limit with room over core's 50,000
 * budget. Other clients keep the summary plus the whole response in the text, as before. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import AjvModule from "ajv";
import { startServer, toolsListResult } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { CLIENT_OUTPUT_CHARS } from "../lib/inspector/concerns.mjs";
import { EVALUATE_OK } from "./stub-evaluator.mjs";

const { OUTPUT_SCHEMA, RESULT_OUTPUT_SCHEMA, GUIDANCE_OUTPUT_SCHEMA } = tool;
const RESULT_SIZE_CHARS = tool.RESULT_SIZE_CHARS; // read softly, so the red run fails per test
const Ajv = AjvModule.default ?? AjvModule;
const validateOutput = new Ajv({ strict: false }).compile(OUTPUT_SCHEMA);
const LIMIT_FIELD = "anthropic/maxResultSizeChars";
const repo = () => { const dir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-h9-"))); mkdirSync(join(dir, ".git")); return dir; };

function serve({ runCheck, root, clientName }) {
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root, runCheck });
  let buffer = "", nextId = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.method === "roots/list") stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { roots: [] } })}\n`);
      else if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => {
    const id = nextId++;
    const p = new Promise((ok) => pending.set(id, ok));
    stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return p;
  };
  const handshake = async () => {
    await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: clientName, version: "0" }, capabilities: {} });
    stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  };
  return { request, handshake, end: () => { stdin.end(); return done; } };
}

const check = async (clientName, response = EVALUATE_OK) => {
  const s = serve({ runCheck: async () => response, root: repo(), clientName });
  await s.handshake();
  const res = (await s.request("tools/call", { name: "check_schema", arguments: { goal: "check" } })).result;
  await s.end();
  return res;
};

test("H9: every tool declares Claude Code's result limit, with room over core's answer budget", () => {
  assert.ok(Number.isInteger(RESULT_SIZE_CHARS) && RESULT_SIZE_CHARS >= 2 * CLIENT_OUTPUT_CHARS, String(RESULT_SIZE_CHARS));
  const { tools } = toolsListResult();
  assert.ok(tools.length >= 4);
  for (const t of tools) assert.equal(t._meta?.[LIMIT_FIELD], RESULT_SIZE_CHARS, t.name);
});

test("H9: Claude Code gets the summary inside structuredContent, and the text holds no second copy of the JSON", async () => {
  const res = await check("claude-code");
  const sc = res.structuredContent;
  assert.equal(typeof sc.summary, "string");
  assert.ok(sc.summary.startsWith(EVALUATE_OK.headline), sc.summary);
  assert.match(sc.summary, /Next step: Answer the questions\./);
  assert.equal(Object.keys(sc)[0], "summary", "the summary comes first, so it is read first");
  const { summary, ...rest } = sc;
  assert.deepEqual(rest, EVALUATE_OK, "the response itself is unchanged");
  assert.ok(validateOutput(sc), JSON.stringify(validateOutput.errors));
  const text = res.content[0].text;
  assert.ok(!text.includes(EVALUATE_OK.correlation_id) && text.endsWith("The full response is in structuredContent."), text);
});

test("H9: the summary carries the local notes line too, since Claude Code shows nothing else", async () => {
  const res = await check("claude-code", { ...EVALUATE_OK, local_notes: ["A note said by this computer."] });
  assert.match(res.structuredContent.summary, /Local notes: A note said by this computer\./);
});

test("H9: a client not known to show structuredContent keeps the old shape", async () => {
  const res = await check("test");
  assert.deepEqual(res.structuredContent, EVALUATE_OK);
  assert.deepEqual(JSON.parse(res.content[0].text.split("\n").at(-1)), EVALUATE_OK);
});

test("H9: the output schemas declare summary as a string", () => {
  for (const schema of [OUTPUT_SCHEMA, GUIDANCE_OUTPUT_SCHEMA, RESULT_OUTPUT_SCHEMA]) {
    for (const branch of schema.anyOf) assert.deepEqual(branch.properties.summary, { type: "string" }, JSON.stringify(Object.keys(branch.properties)));
  }
});

/* T29-P2-C1091 med 1: a get_result answer has a results array too (its matched lines). Its summary must not read it
 * as roots ("2 roots checked. Root undefined:"), for either kind of client. */
const LINES = { goal: "check", session: EVALUATE_OK.session, matched: 2, results: [
  { rule_id: "r.one", state: "fail", path: "a.sql", line: 1 }, { rule_id: "r.two", state: "fail", path: "b.sql", line: 2 }] };
const getResult = async (clientName, response) => {
  const s = serve({ runCheck: async () => response, root: repo(), clientName });
  await s.handshake();
  const res = (await s.request("tools/call", { name: "get_result",
    arguments: { goal: "check", session: EVALUATE_OK.session, select: { state: "fail" } } })).result;
  await s.end();
  return res;
};

for (const clientName of ["claude-code", "test"]) {
  for (const [label, response] of [["2 lines", LINES], ["0 lines", { ...LINES, matched: 0, results: [] }]]) {
    test(`H9: a get_result answer with ${label} is not summarized as roots (${clientName})`, async () => {
      const res = await getResult(clientName, response);
      const summary = clientName === "claude-code" ? res.structuredContent.summary : res.content[0].text.split("\n\n")[0];
      assert.equal(typeof summary, "string", JSON.stringify(res));
      assert.doesNotMatch(summary, /roots checked|Root undefined/, summary);
      assert.match(summary, new RegExp(`${response.matched} matched`), summary);
    });
  }
}

test("H9: a multi-root answer still gets the roots summary", async () => {
  const res = await check("claude-code", { results: [{ root: 0, response: EVALUATE_OK }, { root: 1, response: EVALUATE_OK }] });
  assert.match(res.structuredContent.summary, /^2 roots checked\.\nRoot 0: /, res.structuredContent.summary);
});
