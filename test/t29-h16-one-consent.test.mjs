/* T29 H16, one consent (owner ruling 12-11, T29-P1-C848). After the first loop's score there is one ask, "do you want
 * to make changes to solve these problems?". On yes the fixes of that session are built, applied and verified with no
 * further question per fix. The ask is offered only when the project's environment mark is development (CL3): on any
 * other mark, unknown included, there is no question, and the fix call is refused by the tool naming the mark. The
 * runCheck stub stands for the evaluator call: each call is one fetch. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { startServer } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";

const repo = () => { const dir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-h16-"))); mkdirSync(join(dir, ".git")); return dir; };
const MODERN = "2026-07-28";
const S1 = "ps_AbCdEfGhIjKlMnOpQrStUv";
const S2 = "ps_ZyXwVuTsRqPoNmLkJiHgFe";
const mark = (value, source = "setup") => () => ({ environment: { value, source }, note: null, service: "app" });

// `roots`: a box whose `roots` (folder paths) a roots-capable host answers to roots/list; none: a host without roots.
function harness({ answer = { action: "accept", content: { apply: true } }, modern = false, markFor = mark("development"), roots = null, runCheck: given = null } = {}) {
  const stdin = new PassThrough(), stdout = new PassThrough();
  const fetches = [], marked = [];
  const runCheck = given ?? (async (args) => { fetches.push(args); return { goal: args.goal ?? "check", status: "done", ...(args.session ? { session: args.session } : {}), next_step: "x", charged_units: 1 }; });
  const done = startServer({ stdin, stdout, root: repo(), runCheck, markFor: (root) => { marked.push(root); return markFor(root); } });
  let buffer = "", nextId = 1;
  const pending = new Map(), asked = [];
  const send = (msg) => stdin.write(JSON.stringify(msg) + "\n");
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.method === "elicitation/create") { asked.push(msg.params); send({ jsonrpc: "2.0", id: msg.id, result: typeof answer === "function" ? answer() : answer }); }
      else if (msg.method === "roots/list") send({ jsonrpc: "2.0", id: msg.id, result: { roots: roots.roots.map((r) => ({ uri: pathToFileURL(r).href })) } });
      else if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => new Promise((ok) => { const id = nextId++; pending.set(id, ok); send({ jsonrpc: "2.0", id, method, params }); });
  const caps = { elicitation: {}, ...(roots ? { roots: {} } : {}) };
  const envelope = (extra = {}) => ({ _meta: { "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientInfo": { name: "h16-test", version: "0" }, "io.modelcontextprotocol/clientCapabilities": caps }, ...extra });
  const open = async () => {
    if (modern) return;
    await request("initialize", { protocolVersion: "2025-11-25", clientInfo: { name: "h16-test", version: "0" }, capabilities: caps });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
  };
  const call = async (args, extra = {}) => (await request("tools/call", { name: "check_schema", arguments: args, ...(modern ? envelope(extra) : {}) })).result;
  return { open, call, fetches, asked, marked, end: () => { stdin.end(); return done; } };
}

test("one yes covers every fix call of the session: one question, every call goes on, confirmed by the person", async () => {
  const h = harness();
  await h.open();
  const rs = [];
  for (const ids of [["a@public.t"], ["b@public.t"], ["c@src/x.js:1"]]) rs.push(await h.call({ goal: "fix", session: S1, finding_ids: ids }));
  assert.equal(h.asked.length, 1);
  assert.equal(h.fetches.length, 3);
  for (const r of rs) assert.equal(r.structuredContent.confirmed_by, "person");
  await h.end();
});

test("the yes is the session's: another session asks its own question once", async () => {
  const h = harness();
  await h.open();
  await h.call({ goal: "fix", session: S1 });
  await h.call({ goal: "fix", session: S2 });
  await h.call({ goal: "fix", session: S2 });
  await h.call({ goal: "fix", session: S1 });
  assert.equal(h.asked.length, 2);
  assert.equal(h.fetches.length, 4);
  await h.end();
});

test("C1452 low 1: the yes is the session's for the project it was given for: roots changed to another project ask again", async () => {
  const a = repo(), b = repo();
  const box = { roots: [a] };
  const h = harness({ roots: box });
  await h.open();
  const first = await h.call({ goal: "fix", session: S1 });
  assert.equal(first.structuredContent.confirmed_by, "person");
  assert.equal(h.asked.length, 1);
  box.roots = [b];
  const other = await h.call({ goal: "fix", session: S1 });
  assert.equal(h.asked.length, 2, "a yes given for one project root does not carry to another");
  assert.equal(other.structuredContent.confirmed_by, "person");
  assert.equal(h.marked.at(-1), b, "the mark read is the new root's");
  // each root's yes stays its own: back to the first root, no new question
  box.roots = [a];
  await h.call({ goal: "fix", session: S1 });
  assert.equal(h.asked.length, 2);
  assert.equal(h.fetches.length, 3);
  await h.end();
});

test("C1452 low 1: a host declining the new root's question sends nothing, though the session said yes for another root", async () => {
  const a = repo(), b = repo();
  const box = { roots: [a] };
  let answer = { action: "accept", content: { apply: true } };
  const h = harness({ roots: box, answer: () => answer });
  await h.open();
  await h.call({ goal: "fix", session: S1 });
  assert.equal(h.fetches.length, 1);
  box.roots = [b];
  answer = { action: "decline" };
  const r = await h.call({ goal: "fix", session: S1 });
  assert.equal(h.asked.length, 2);
  assert.equal(h.fetches.length, 1, "nothing sent for the root with no yes");
  assert.equal(r.structuredContent.headline, "The person did not approve fixes.");
  await h.end();
});

test("C1452 low 2: the kept yeses drop the least recently used session, not the oldest yes", async () => {
  const h = harness();
  await h.open();
  const id = (i) => `ps_${String(i).padStart(22, "0")}`;
  await h.call({ goal: "fix", session: S1 }); // S1's yes is the oldest
  for (let i = 0; i < 49; i++) await h.call({ goal: "fix", session: id(i) }); // 50 kept: the cap
  assert.equal(h.asked.length, 50);
  await h.call({ goal: "fix", session: S1 }); // S1 used again: now the most recent
  assert.equal(h.asked.length, 50);
  await h.call({ goal: "fix", session: id(49) }); // the 51st yes drops one: the least recently used, id(0)
  assert.equal(h.asked.length, 51);
  await h.call({ goal: "fix", session: S1 });
  assert.equal(h.asked.length, 51, "S1 was used since id(0), so it is kept");
  await h.call({ goal: "fix", session: id(0) });
  assert.equal(h.asked.length, 52, "id(0) was the least recently used, so it asks again");
  await h.end();
});

test("a no is not kept: the next fix call of the session asks again and nothing is sent until a yes", async () => {
  const h = harness({ answer: { action: "decline" } });
  await h.open();
  await h.call({ goal: "fix", session: S1 });
  await h.call({ goal: "fix", session: S1 });
  assert.equal(h.asked.length, 2);
  assert.equal(h.fetches.length, 0);
  await h.end();
});

test("the one question asks to make changes to solve the problems, says no further question follows, and names no count", async () => {
  const h = harness({ answer: { action: "decline" } });
  await h.open();
  await h.call({ goal: "fix", session: S1, finding_ids: ["rls-forced@public.patients"] });
  const [asked] = h.asked;
  assert.match(asked.message, /Do you want to make changes to solve these problems\?/);
  assert.match(asked.message, /local development database/);
  assert.match(asked.message, /no further question/i);
  assert.doesNotMatch(asked.message, /[0-9]|patients/);
  assert.deepEqual(Object.keys(asked.requestedSchema.properties), ["apply"]);
  await h.end();
});

test("no question on an entry not marked development: the call goes to the tool, which refuses it naming the mark", async () => {
  for (const markFor of [mark("production"), mark("staging"), mark("unknown"), mark("development", "said"),
    () => ({ environment: { value: "unknown", source: "none" }, note: "no entry", service: null })]) {
    const h = harness({ markFor });
    await h.open();
    const r = await h.call({ goal: "fix", session: S1 });
    assert.equal(h.asked.length, 0, JSON.stringify(markFor()));
    assert.equal(h.fetches.length, 1);
    assert.equal(r.structuredContent?.confirmed_by, undefined);
    assert.equal(h.marked.length, 1);
    await h.end();
  }
});

test("the mark is read for the project root the call checks, and only for a fix", async () => {
  const h = harness();
  await h.open();
  await h.call({ goal: "check" });
  await h.call({ goal: "verify", session: S1 });
  assert.equal(h.marked.length, 0);
  await h.call({ goal: "fix", session: S1 });
  assert.equal(h.marked.length, 1);
  assert.equal(typeof h.marked[0], "string");
  await h.end();
});

test("2026-07-28: the yes rides input_required once; the session's next fix call goes on with no question", async () => {
  const h = harness({ modern: true });
  const first = await h.call({ goal: "fix", session: S1 });
  assert.ok(first.inputRequests?.confirm_fix, JSON.stringify(first));
  const yes = await h.call({ goal: "fix", session: S1 }, { inputResponses: { confirm_fix: { action: "accept", content: { apply: true } } } });
  assert.equal(yes.structuredContent.confirmed_by, "person");
  const next = await h.call({ goal: "fix", session: S1, finding_ids: ["b@public.t"] });
  assert.equal(next.inputRequests, undefined, JSON.stringify(next));
  assert.equal(next.structuredContent.confirmed_by, "person");
  assert.equal(h.fetches.length, 2);
  await h.end();
});

test("2026-07-28: no input_required question on an entry not marked development", async () => {
  const h = harness({ modern: true, markFor: mark("production") });
  const r = await h.call({ goal: "fix", session: S1 });
  assert.equal(r.inputRequests, undefined, JSON.stringify(r));
  assert.equal(h.fetches.length, 1);
  await h.end();
});

test("fixMark is the one mark test the tool's refusal and the question share", () => {
  assert.equal(typeof tool.fixMark, "function");
  assert.equal(tool.fixMark({ value: "development", source: "setup" }), "development");
  assert.equal(tool.fixMark({ value: "production", source: "setup" }), "production");
  assert.equal(tool.fixMark({ value: "development", source: "said" }), "unknown");
  assert.equal(tool.fixMark({ value: "lab", source: "setup" }), "unknown");
  assert.equal(tool.fixMark(null), "unknown");
  assert.equal(tool.fixMark(undefined), "unknown");
});

test("the server instructions say a yes covers every fix, applied to the local development database and verified", () => {
  const flat = tool.INSTRUCTIONS.replace(/\s+/g, " ");
  assert.match(flat, /every fix/);
  assert.match(flat, /local development database/);
  assert.doesNotMatch(flat, /in whole or in part/);
});
