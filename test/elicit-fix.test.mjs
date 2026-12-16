/* Before any fixes are given, the person confirms in their own editor. check_schema
 * goal fix asks with elicitation/create when the host declared the capability; on a decline it makes no evaluator call
 * and charges nothing. Hosts without the capability go on as before (confirmed_by: instructions). Only fix asks. The
 * runCheck stub stands for the evaluator call: each call is one fetch. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startServer } from "../lib/inspector/server.mjs";

const repo = () => { const dir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-elicit-"))); mkdirSync(join(dir, ".git")); return dir; };
const MODERN = "2026-07-28";
// T29 H16: the question is offered only on an entry marked development; these tests stand on one
const DEV = () => ({ environment: { value: "development", source: "setup" }, note: null, service: "app" });

function harness({ elicitation, answer = null, modern = false }) {
  const stdin = new PassThrough(), stdout = new PassThrough();
  const fetches = [];
  const runCheck = async (args) => { fetches.push(args); return { goal: args.goal ?? "check", status: "done", next_step: "show the person the fixes", charged_units: 1 }; };
  const done = startServer({ stdin, stdout, root: repo(), runCheck, markFor: DEV });
  let buffer = "", nextId = 1;
  const pending = new Map(), asked = [];
  const send = (msg) => stdin.write(JSON.stringify(msg) + "\n");
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.method === "elicitation/create") {
        asked.push(msg.params);
        if (answer?.rpcError) send({ jsonrpc: "2.0", id: msg.id, error: answer.rpcError });
        else send({ jsonrpc: "2.0", id: msg.id, result: answer ?? { action: "decline" } });
      } else if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => new Promise((ok) => { const id = nextId++; pending.set(id, ok); send({ jsonrpc: "2.0", id, method, params }); });
  const caps = elicitation ? { elicitation: {} } : {};
  const envelope = (extra = {}) => ({ _meta: { "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientInfo": { name: "elicit-test", version: "0" }, "io.modelcontextprotocol/clientCapabilities": caps }, ...extra });
  const open = async () => {
    if (modern) return;
    await request("initialize", { protocolVersion: "2025-11-25", clientInfo: { name: "elicit-test", version: "0" }, capabilities: caps });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
  };
  const call = async (args, extra = {}) => (await request("tools/call", { name: "check_schema", arguments: args, ...(modern ? envelope(extra) : {}) })).result;
  return { open, call, fetches, asked, end: () => { stdin.end(); return done; } };
}

test("A declined fix makes no evaluator call and says so", async () => {
  const h = harness({ elicitation: true, answer: { action: "decline" } });
  await h.open();
  const r = await h.call({ goal: "fix" });
  assert.equal(h.fetches.length, 0);
  assert.equal(h.asked.length, 1);
  assert.equal(r.isError, undefined);
  assert.equal(r.structuredContent.goal, "fix");
  assert.equal(r.structuredContent.charged_units, 0);
  assert.match(r.structuredContent.next_step, /ask again only if they ask for fixes/);
  await h.end();
});

// Cursor closes the question after about 60 s and can hide it in a
// collapsed tool row, so a decline may be a question the person never saw. Every decline, the 2025 call and the
// 2026-07-28 retry alike, says so in the text and in next_step, and still makes no evaluator call.
test("A declined fix says to call again if the person missed the question", async () => {
  for (const [modern, extra] of [[false, {}], [true, { inputResponses: { confirm_fix: { action: "decline" } } }]]) {
    const h = harness({ elicitation: true, answer: { action: "decline" }, modern });
    await h.open();
    const r = await h.call({ goal: "fix" }, extra);
    assert.equal(h.fetches.length, 0);
    assert.match(r.content[0].text, /If you missed the question, call again/);
    assert.match(r.structuredContent.local_notes.join(" "), /If you missed the question, call again/);
    assert.match(r.structuredContent.next_step, /missed the question/);
    assert.match(r.structuredContent.next_step, /ask again only if they ask for fixes/);
    await h.end();
  }
});

test("A fix accepted with yes makes exactly one evaluator call, confirmed by the person", async () => {
  const h = harness({ elicitation: true, answer: { action: "accept", content: { apply: true } } });
  await h.open();
  const r = await h.call({ goal: "fix" });
  assert.equal(h.fetches.length, 1);
  assert.equal(r.structuredContent.confirmed_by, "person");
  await h.end();
});

test("Accepting with no, or cancelling, gives no fixes and makes no call", async () => {
  for (const answer of [{ action: "accept", content: { apply: false } }, { action: "cancel" }]) {
    const h = harness({ elicitation: true, answer });
    await h.open();
    const r = await h.call({ goal: "fix" });
    assert.equal(h.fetches.length, 0, JSON.stringify(answer));
    assert.equal(r.structuredContent.charged_units, 0);
    await h.end();
  }
});

// T29 CN9 (P5 C73 finding 12): in a claude -p session no one can answer the question. A question that was never
// answered (cancel, an error from the host, or the 2026-07-28 retry's cancel) says no one could be asked and is never
// confirmed by the person; only a real no (decline, or accept with no) says the person did not approve.
test("An unanswered fix question says no one could be asked, never that the person refused", async () => {
  const cases = [
    [false, { action: "cancel" }, {}],
    [false, { rpcError: { code: -32603, message: "elicitation is not available in non-interactive mode" } }, {}],
    [true, null, { inputResponses: { confirm_fix: { action: "cancel" } } }],
  ];
  for (const [modern, answer, extra] of cases) {
    const h = harness({ elicitation: true, answer, modern });
    await h.open();
    const r = await h.call({ goal: "fix" }, extra);
    const what = JSON.stringify({ modern, answer });
    assert.equal(h.fetches.length, 0, what);
    assert.equal(r.structuredContent.charged_units, 0, what);
    assert.match(r.content[0].text, /no one could be asked/i, what);
    assert.doesNotMatch(r.content[0].text, /did not approve/, what);
    assert.notEqual(r.structuredContent.confirmed_by, "person", what);
    assert.match(r.structuredContent.next_step, /ask the person in chat/i, what);
    await h.end();
  }
  for (const answer of [{ action: "decline" }, { action: "accept", content: { apply: false } }]) {
    const h = harness({ elicitation: true, answer });
    await h.open();
    const r = await h.call({ goal: "fix" });
    assert.match(r.content[0].text, /The person did not approve fixes/, JSON.stringify(answer));
    assert.equal(r.structuredContent.confirmed_by, "person", JSON.stringify(answer));
    await h.end();
  }
});

// T29 CN9b (T29-P3-C1462 low 1): accept with no boolean apply is no answer, not the person's no, on the 2025 call and
// the 2026-07-28 retry alike. Decline and accept with no stay the person's no; accept with yes stays a yes.
test("An accept with no apply answer reads as unanswered, on both paths", async () => {
  const cases = [
    [false, { action: "accept" }, {}],
    [true, null, { inputResponses: { confirm_fix: { action: "accept" } } }],
  ];
  for (const [modern, answer, extra] of cases) {
    const h = harness({ elicitation: true, answer, modern });
    await h.open();
    const r = await h.call({ goal: "fix" }, extra);
    const what = JSON.stringify({ modern, answer, extra });
    assert.equal(h.fetches.length, 0, what);
    assert.equal(r.structuredContent.charged_units, 0, what);
    assert.equal(r.structuredContent.confirmed_by, "no_one", what);
    assert.match(r.content[0].text, /no one could be asked/i, what);
    assert.doesNotMatch(r.content[0].text, /did not approve/, what);
    await h.end();
  }
  const real = [
    [false, { action: "decline" }, {}, "person"],
    [false, { action: "accept", content: { apply: false } }, {}, "person"],
    [true, null, { inputResponses: { confirm_fix: { action: "decline" } } }, "person"],
    [true, null, { inputResponses: { confirm_fix: { action: "accept", content: { apply: false } } } }, "person"],
  ];
  for (const [modern, answer, extra] of real) {
    const h = harness({ elicitation: true, answer, modern });
    await h.open();
    const r = await h.call({ goal: "fix" }, extra);
    const what = JSON.stringify({ modern, answer, extra });
    assert.equal(h.fetches.length, 0, what);
    assert.match(r.content[0].text, /The person did not approve fixes/, what);
    assert.equal(r.structuredContent.confirmed_by, "person", what);
    await h.end();
  }
  for (const [modern, answer, extra] of [
    [false, { action: "accept", content: { apply: true } }, {}],
    [true, null, { inputResponses: { confirm_fix: { action: "accept", content: { apply: true } } } }],
  ]) {
    const h = harness({ elicitation: true, answer, modern });
    await h.open();
    const r = await h.call({ goal: "fix" }, extra);
    assert.equal(h.fetches.length, 1, JSON.stringify({ modern }));
    assert.equal(r.structuredContent.confirmed_by, "person", JSON.stringify({ modern }));
    await h.end();
  }
});

// T29 CN9b (T29-P3-C1462 low 2): no one answered, so "if you missed the question, call again" would invite a re-ask
// loop in a run where no one can answer. The unanswered next_step is one clear sentence with no such note.
test("The unanswered next step is one sentence and never says to call again for a missed question", async () => {
  const cases = [
    [false, { action: "cancel" }, {}],
    [true, null, { inputResponses: { confirm_fix: { action: "cancel" } } }],
  ];
  for (const [modern, answer, extra] of cases) {
    const h = harness({ elicitation: true, answer, modern });
    await h.open();
    const r = await h.call({ goal: "fix" }, extra);
    const what = JSON.stringify({ modern });
    const next = r.structuredContent.next_step;
    assert.doesNotMatch(r.content[0].text, /missed the question/i, what);
    assert.doesNotMatch(r.structuredContent.local_notes.join(" "), /call again/i, what);
    assert.match(next, /^[^.;]+\.$/, `${what} ${next}`);
    assert.match(next, /ask the person in chat/i, what);
    assert.match(next, /only if they/i, what);
    await h.end();
  }
});

test("A host without elicitation goes on, confirmed by instructions", async () => {
  const h = harness({ elicitation: false });
  await h.open();
  const r = await h.call({ goal: "fix" });
  assert.equal(h.fetches.length, 1);
  assert.equal(h.asked.length, 0);
  assert.equal(r.structuredContent.confirmed_by, "instructions");
  await h.end();
});

test("Only fix asks; check and verify never do", async () => {
  const h = harness({ elicitation: true, answer: { action: "decline" } });
  await h.open();
  await h.call({ goal: "check" });
  await h.call({ goal: "verify" });
  assert.equal(h.asked.length, 0);
  assert.equal(h.fetches.length, 2);
  await h.end();
});

// The box shows no count of findings; it points to the report and asks once.
const NO_LINK = "Your PHI Schema Check report is ready in this chat. Do you want to make changes to solve these problems? On yes, each fix is made in your code and local development database and then verified, with no further question.";
test("The question points to the report, with no number of findings and no table, column or file", async () => {
  const h = harness({ elicitation: true, answer: { action: "decline" } });
  await h.open();
  await h.call({ goal: "fix", finding_ids: ["rls-forced@public.patients", "phi-in-logs@src/api/visits.ts"] });
  const [asked] = h.asked;
  assert.equal(asked.message, NO_LINK);
  assert.doesNotMatch(asked.message, /[0-9]|patients|visits/);
  assert.deepEqual(Object.keys(asked.requestedSchema.properties), ["apply"]);
  assert.equal(asked.requestedSchema.properties.apply.type, "boolean");
  await h.end();
});

test("The confirmation rides input_required, and a declined retry makes no call", async () => {
  const h = harness({ elicitation: true, modern: true });
  const first = await h.call({ goal: "fix" });
  assert.equal(h.fetches.length, 0);
  assert.ok(first.inputRequests?.confirm_fix, JSON.stringify(first));
  assert.equal(first.inputRequests.confirm_fix.params.message, NO_LINK);
  const declined = await h.call({ goal: "fix" }, { inputResponses: { confirm_fix: { action: "decline" } } });
  assert.equal(h.fetches.length, 0);
  assert.equal(declined.structuredContent.charged_units, 0);
  const accepted = await h.call({ goal: "fix" }, { inputResponses: { confirm_fix: { action: "accept", content: { apply: true } } } });
  assert.equal(h.fetches.length, 1);
  assert.equal(accepted.structuredContent.confirmed_by, "person");
  await h.end();
});

// a done check's page 1 carries report_url, the account page where the run is
// listed. The fix question in that session points there; another session, or a link that isn't https, keeps "in this chat".
const SESSION = "ps_AbCdEfGhIjKlMnOpQrStUv";
const LINK = "https://custosa.com/billing#results";
test("The fix question names the check's report link in that session, and only there", async () => {
  const stdin = new PassThrough(), stdout = new PassThrough();
  const asked = [];
  const runCheck = async (args) => (args.goal === "check"
    ? { goal: "check", status: "done", session: SESSION, report_url: LINK, next_step: "show the person", charged_units: 1 }
    : { goal: args.goal, status: "done", next_step: "x", charged_units: 1 });
  const done = startServer({ stdin, stdout, root: repo(), runCheck, markFor: DEV });
  const h = wire(stdin, stdout, asked);
  await h.open();
  await h.call({ goal: "fix", session: SESSION });
  assert.equal(asked.at(-1).message, NO_LINK);
  await h.call({ goal: "check" });
  await h.call({ goal: "fix", session: SESSION });
  assert.equal(asked.at(-1).message, `Your PHI Schema Check report is ready: ${LINK}. Do you want to make changes to solve these problems? On yes, each fix is made in your code and local development database and then verified, with no further question.`);
  assert.doesNotMatch(asked.at(-1).message.replace(LINK, ""), /[0-9]/);
  await h.call({ goal: "fix", session: "ps_ZyXwVuTsRqPoNmLkJiHgFe" });
  assert.equal(asked.at(-1).message, NO_LINK);
  stdin.end(); await done;
});

test("A report_url that isn't an https link is never shown", async () => {
  for (const bad of ["http://custosa.com/billing#results", "javascript:alert(1)", `https://custosa.com/${"a".repeat(300)}`, "https://custosa.com/a b"]) {
    const stdin = new PassThrough(), stdout = new PassThrough();
    const asked = [];
    const runCheck = async (args) => ({ goal: args.goal, status: "done", session: SESSION, report_url: bad, next_step: "x", charged_units: 1 });
    const done = startServer({ stdin, stdout, root: repo(), runCheck, markFor: DEV });
    const h = wire(stdin, stdout, asked);
    await h.open();
    await h.call({ goal: "check" });
    await h.call({ goal: "fix", session: SESSION });
    assert.equal(asked.at(-1).message, NO_LINK, bad);
    stdin.end(); await done;
  }
});

/* A bare client on the server's stdio that declines every question and keeps it in `asked`. */
function wire(stdin, stdout, asked) {
  let buffer = "", nextId = 1;
  const pending = new Map();
  const send = (msg) => stdin.write(JSON.stringify(msg) + "\n");
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.method === "elicitation/create") { asked.push(msg.params); send({ jsonrpc: "2.0", id: msg.id, result: { action: "decline" } }); }
      else if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const request = (method, params) => new Promise((ok) => { const id = nextId++; pending.set(id, ok); send({ jsonrpc: "2.0", id, method, params }); });
  return {
    open: async () => {
      await request("initialize", { protocolVersion: "2025-11-25", clientInfo: { name: "elicit-test", version: "0" }, capabilities: { elicitation: {} } });
      send({ jsonrpc: "2.0", method: "notifications/initialized" });
    },
    call: async (args) => (await request("tools/call", { name: "check_schema", arguments: args })).result,
  };
}

// T29 H16: on 2026-07-28 with a roots-capable host the question waits for the project (its entry's mark decides
// whether there is one): the first round asks for the roots alone, the next asks again for them with the question,
// and a round that answers both goes on with one evaluator call.
test("2026-07-28 with roots: the roots come first, then the roots again with the question", async () => {
  const stdin = new PassThrough(), stdout = new PassThrough();
  const fetches = [], marked = [];
  const root = repo();
  const runCheck = async (args) => { fetches.push(args); return { goal: args.goal, status: "done", next_step: "x", charged_units: 1 }; };
  const done = startServer({ stdin, stdout, root: null, runCheck, markFor: (dir) => { marked.push(dir); return DEV(); } });
  let buffer = "", nextId = 1;
  const pending = new Map();
  stdout.on("data", (d) => {
    buffer += d;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const msg = JSON.parse(buffer.slice(0, nl)); buffer = buffer.slice(nl + 1);
      if (msg.id !== undefined && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
    }
  });
  const call = (extra = {}) => new Promise((ok) => {
    const id = nextId++; pending.set(id, (m) => ok(m.result));
    stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "check_schema", arguments: { goal: "fix", session: SESSION },
      _meta: { "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientInfo": { name: "elicit-test", version: "0" },
        "io.modelcontextprotocol/clientCapabilities": { elicitation: {}, roots: {} } }, ...extra } }) + "\n");
  });
  const roots = { roots: { roots: [{ uri: `file://${root}` }] } };
  const first = await call();
  assert.deepEqual(Object.keys(first.inputRequests ?? {}), ["roots"], JSON.stringify(first));
  const second = await call({ inputResponses: roots });
  assert.deepEqual(Object.keys(second.inputRequests ?? {}).sort(), ["confirm_fix", "roots"], JSON.stringify(second));
  assert.deepEqual(marked, [root]);
  assert.equal(fetches.length, 0);
  const third = await call({ inputResponses: { ...roots, confirm_fix: { action: "accept", content: { apply: true } } } });
  assert.equal(third.structuredContent?.confirmed_by, "person", JSON.stringify(third));
  assert.equal(fetches.length, 1);
  stdin.end(); await done;
});
