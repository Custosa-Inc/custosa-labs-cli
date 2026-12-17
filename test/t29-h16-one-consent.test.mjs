/* T29 H16, one consent (owner ruling 12-11, T29-P1-C848). After the first loop's score there is one ask, "do you want
 * to make changes to solve these problems?". On yes the fixes of that session are built, applied and verified with no
 * further question per fix. The ask is offered only when the project's environment mark is development (CL3): on any
 * other mark, unknown included, there is no question, and the fix call is refused by the tool naming the mark. The
 * runCheck stub stands for the evaluator call: each call is one fetch. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { startServer } from "../lib/inspector/server.mjs";
import * as tool from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { EVALUATE_OK, knownSessions, stub } from "./stub-evaluator.mjs";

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
  const root = repo();
  const done = startServer({ stdin, stdout, root, runCheck, markFor: (root) => { marked.push(root); return markFor(root); } });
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
  return { open, call, fetches, asked, marked, root, end: () => { stdin.end(); return done; } };
}

/* The real tool (makeRunCheck) with a stub evaluator, as in t29-cl3-apply-mark: the mark it reads is `markFor`, the
 * same one the server's question reads. Nothing is collected from a database or a platform. */
async function realTool(markFor) {
  const configDir = join(realpathSync(mkdtempSync(join(tmpdir(), "custosa-h16-cfg-"))), "custosa");
  const s = await stub((c) => ({ status: 200, json: { ...EVALUATE_OK, goal: c.body.goal } }));
  writeToken(`phisc_${"t".repeat(43)}`, { configDir, host: new URL(s.url).origin });
  // the tests send EVALUATE_OK.session by name mid-session: the root takes it as its own (T29 CL8, knownSessions)
  const runCheck = tool.makeRunCheck({ sessions: knownSessions(), configDir, localOnly: false, environmentFor: markFor,
    buildOptions: {
      collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
    },
    runProofs: async (proofs) => proofs.map((p) => ({ object_id: p.object_id, proof_id: p.proof_id, result: "pass" })),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} } });
  return { s, runCheck, fixes: () => s.calls.filter((c) => c.body.goal === "fix").length };
}
// A tool error comes back as isError text: the next step, then the local error as JSON.
const refusal = (r) => JSON.parse(r.content[0].text.slice(r.content[0].text.indexOf("\n\n") + 2));
const IDS = ["rls-off@public.patients"];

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
  for (const [markFor, named] of [[mark("production"), "production"], [mark("staging"), "staging"], [mark("unknown"), "unknown"],
    [mark("development", "said"), "unknown"], [() => ({ environment: { value: "unknown", source: "none" }, note: "no entry", service: null }), "unknown"]]) {
    const t = await realTool(markFor);
    const h = harness({ markFor, runCheck: t.runCheck });
    try {
      await h.open();
      const r = await h.call({ goal: "fix", session: EVALUATE_OK.session, finding_ids: IDS });
      assert.equal(h.asked.length, 0, named);
      assert.equal(h.marked.length, 1);
      assert.equal(r.isError, true, JSON.stringify(r));
      assert.equal(r.structuredContent, undefined, "no confirmed_by on a refusal");
      const out = refusal(r);
      assert.equal(out.error, "fix_not_development");
      assert.equal(out.next_step, tool.TOOL_ERRORS.fix_not_development.replace("{mark}", named));
      assert.ok(out.next_step.startsWith("No fixes were built") && out.next_step.includes(`marked ${named}`), out.next_step);
      assert.equal(t.s.calls.length, 0, `${named}: nothing sent`);
    } finally { await h.end(); await t.s.close(); }
  }
});

test("C1452 low 3: a mark changed to production after a yes: the next fix asks nothing and the tool refuses it naming the mark", async () => {
  let value = "development";
  const markFor = () => ({ environment: { value, source: "setup" }, note: null, service: "app" });
  const t = await realTool(markFor);
  const h = harness({ markFor, runCheck: t.runCheck });
  try {
    await h.open();
    const yes = await h.call({ goal: "fix", session: EVALUATE_OK.session, finding_ids: IDS });
    assert.equal(h.asked.length, 1);
    assert.equal(yes.isError, undefined, JSON.stringify(yes));
    assert.equal(yes.structuredContent.confirmed_by, "person");
    assert.equal(t.fixes(), 1, "the fix went out after the yes");
    value = "production";
    const sent = t.s.calls.length;
    const r = await h.call({ goal: "fix", session: EVALUATE_OK.session, finding_ids: IDS });
    assert.equal(h.asked.length, 1, "no question on production");
    assert.equal(r.isError, true, JSON.stringify(r));
    assert.equal(r.structuredContent, undefined, "no confirmed_by on a refusal");
    const out = refusal(r);
    assert.equal(out.error, "fix_not_development");
    assert.equal(out.next_step, tool.TOOL_ERRORS.fix_not_development.replace("{mark}", "production"));
    assert.equal(t.s.calls.length, sent, "nothing sent");
    // the yes went with the development mark: marked development again, the person is asked again
    value = "development";
    await h.call({ goal: "fix", session: EVALUATE_OK.session, finding_ids: IDS });
    assert.equal(h.asked.length, 2);
    assert.equal(t.fixes(), 2);
  } finally { await h.end(); await t.s.close(); }
});

test("the mark is read for the project root the call checks, and only for a fix", async () => {
  const h = harness();
  await h.open();
  await h.call({ goal: "check" });
  await h.call({ goal: "verify", session: S1 });
  assert.equal(h.marked.length, 0);
  await h.call({ goal: "fix", session: S1 });
  assert.deepEqual(h.marked, [h.root], "the working directory's root, the one the call checks");
  await h.end();
  // a roots-capable host: the first root it gives, the one the tool reads its own mark for
  const a = repo(), b = repo();
  const g = harness({ roots: { roots: [a, b] } });
  await g.open();
  await g.call({ goal: "fix", session: S1 });
  assert.deepEqual(g.marked, [a]);
  await g.end();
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

/* T29 H16b (T29-P3-C1459 low): with include_other_roots, every root the call would send is held to its own mark
 * (CL3), so the question waits for those marks. A nested repository "inner" marked production: no question, and the
 * tool refuses the fix naming inner, with nothing sent. All roots development: the one question, asked once, and every
 * root's fix goes out. The server's mark read gets a folder; the tool's gets {configDir, root}. */
const byRoot = (inner) => (x) => {
  const root = typeof x === "string" ? x : x?.root;
  return { environment: { value: String(root).endsWith("/inner") ? inner : "development", source: "setup" }, note: null, service: "app" };
};
const nest = (root) => {
  mkdirSync(join(root, "inner", ".git", "objects"), { recursive: true });
  writeFileSync(join(root, "inner", ".git", "HEAD"), "ref: refs/heads/main\n");
  writeFileSync(join(root, "inner", "x.ts"), "export const x = 1;\n");
};
const OTHER = { goal: "fix", session: EVALUATE_OK.session, finding_ids: IDS, include_other_roots: true };

test("H16b (C1459 low): include_other_roots with a nested root marked production: no question, refused naming it, nothing sent", async () => {
  for (const modern of [false, true]) {
    const markFor = byRoot("production");
    const t = await realTool(markFor);
    const h = harness({ markFor, runCheck: t.runCheck, modern });
    try {
      nest(h.root);
      await h.open();
      const r = await h.call(OTHER);
      assert.equal(r.inputRequests, undefined, JSON.stringify(r));
      assert.equal(h.asked.length, 0, `modern ${modern}: the person is not asked for a fix that can't run`);
      assert.equal(r.isError, true, JSON.stringify(r));
      assert.equal(r.structuredContent, undefined, "no confirmed_by on a refusal");
      const out = refusal(r);
      assert.equal(out.error, "fix_not_development");
      assert.equal(out.next_step, tool.TOOL_ERRORS.fix_not_development_other.replace("{root}", "inner").replace("{mark}", "production"));
      assert.equal(t.s.calls.length, 0, "nothing sent");
    } finally { await h.end(); await t.s.close(); }
  }
});

test("H16b (C1459 low): include_other_roots with every root development: one question, then both roots' fixes go out", async () => {
  const markFor = byRoot("development");
  const t = await realTool(markFor);
  const h = harness({ markFor, runCheck: t.runCheck });
  try {
    nest(h.root);
    await h.open();
    const r = await h.call(OTHER);
    assert.equal(h.asked.length, 1);
    assert.equal(r.isError, undefined, JSON.stringify(r));
    assert.equal(r.structuredContent.confirmed_by, "person");
    assert.equal(t.fixes(), 2, "the project's fix and inner's");
    const again = await h.call(OTHER);
    assert.equal(h.asked.length, 1, "the yes covers the session's next fix call");
    assert.equal(again.structuredContent.confirmed_by, "person");
    assert.equal(t.fixes(), 4);
  } finally { await h.end(); await t.s.close(); }
});

test("H16b (C1459 low): include_other_roots, every root development, a no: nothing sent", async () => {
  const markFor = byRoot("development");
  const t = await realTool(markFor);
  const h = harness({ markFor, runCheck: t.runCheck, answer: { action: "decline" } });
  try {
    nest(h.root);
    await h.open();
    const r = await h.call(OTHER);
    assert.equal(h.asked.length, 1);
    assert.equal(r.structuredContent.headline, "The person did not approve fixes.");
    assert.equal(t.s.calls.length, 0, "nothing sent");
  } finally { await h.end(); await t.s.close(); }
});

test("H16b (C1459 low): 2026-07-28, include_other_roots, every root development: the yes rides input_required, then the fixes go out", async () => {
  const markFor = byRoot("development");
  const t = await realTool(markFor);
  const h = harness({ markFor, runCheck: t.runCheck, modern: true });
  try {
    nest(h.root);
    const first = await h.call(OTHER);
    assert.ok(first.inputRequests?.confirm_fix, JSON.stringify(first));
    assert.equal(t.s.calls.length, 0, "nothing sent before the yes");
    const yes = await h.call(OTHER, { inputResponses: { confirm_fix: { action: "accept", content: { apply: true } } } });
    assert.equal(yes.isError, undefined, JSON.stringify(yes));
    assert.equal(yes.structuredContent.confirmed_by, "person");
    assert.equal(t.fixes(), 2);
  } finally { await h.end(); await t.s.close(); }
});
