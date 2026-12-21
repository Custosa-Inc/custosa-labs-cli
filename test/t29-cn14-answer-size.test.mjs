/* T29 tracker CN14 (P5 cold check T29-P5-C73, finding 17): each check or record answer ran to 44,000 to 52,000
 * characters. Measured on core's own answer, almost all of it is core's response passed through. What the inspector
 * added was the summary, and most of that was a verbatim copy of next_step, which the same result carries beside it.
 * A long next_step is now named in the summary, not copied; the response itself, every id and fact in it, is unchanged.
 * T29-P1-C943: the answer is core's check answer with the findings database (core cf976c64, page 1 as respond_full and
 * api.py's index build it on the rules-off demo make_fixture2 used): 36,478 characters as JSON, next_step 2,839, and
 * the records ledger in place of index.fails. On it the summary went from 4,038 characters to 1,260. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { startServer } from "../lib/inspector/server.mjs";

const PAGE = JSON.parse(readFileSync(new URL("./fixtures/cn14/check-answer-fdb.json", import.meta.url), "utf8"));
const PAGE_CHARS = JSON.stringify(PAGE).length;
const SUMMARY_ROOM = 1_500; // the most the inspector's summary may add to core's answer on this check
const repo = () => { const dir = realpathSync(mkdtempSync(join(tmpdir(), "custosa-cn14-"))); mkdirSync(join(dir, ".git")); return dir; };

async function call(clientName) {
  const stdin = new PassThrough(), stdout = new PassThrough();
  const done = startServer({ stdin, stdout, root: repo(), runCheck: async () => structuredClone(PAGE) });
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
  await request("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: clientName, version: "0" }, capabilities: {} });
  stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  const res = (await request("tools/call", { name: "check_schema", arguments: { goal: "check" } })).result;
  stdin.end();
  await done;
  return res;
}

// every id the answer names: object, practice and question ids, each index.practices line's practice id, and the
// session's own ids (the findings database's answer has no index.fails or index.open; its records ledger names them)
const IDS = [...new Set([
  ...PAGE.index.questions.flatMap((q) => [q.object_id, q.practice_id, q.question_id]),
  ...Object.keys(PAGE.index.practices),   // T29 Line B, B1b: one line per practice, by id (records.by_practice is gone)
  PAGE.session, PAGE.correlation_id, PAGE.ruleset_id, PAGE.registry_id,
].filter((x) => typeof x === "string"))];

test("CN14: the fixture is a real-sized findings-database check answer with ids to keep", () => {
  assert.ok(PAGE_CHARS > 15_000, String(PAGE_CHARS));
  assert.ok(PAGE.records.records > 0 && Object.keys(PAGE.index.practices).length > 0, "the records ledger and practice lines are there");
  assert.equal(PAGE.index.fails, undefined, "no index.fails: the findings database removed it");
  assert.ok(PAGE.next_step.length > 2_000, String(PAGE.next_step.length));
  assert.ok(IDS.length > 20, String(IDS.length));
});

test("CN14: Claude Code's structuredContent adds at most the summary room to core's answer, and keeps every id", async () => {
  const sc = (await call("claude-code")).structuredContent;
  const size = JSON.stringify(sc).length;
  assert.ok(size <= PAGE_CHARS + SUMMARY_ROOM, `structuredContent ${size} characters, core's answer ${PAGE_CHARS}`);
  const { summary, ...rest } = sc;
  assert.deepEqual(rest, PAGE, "the response itself is unchanged");
  assert.ok(!summary.includes(PAGE.next_step), "the summary names next_step, it doesn't copy it");
  assert.match(summary, /Next step: read next_step/);
  assert.ok(summary.startsWith(PAGE.headline));
  const shown = JSON.stringify(sc);
  for (const id of IDS) assert.ok(shown.includes(id), id);
});

test("CN14: a text-only client's text is the summary and the whole response, at most the summary room over it", async () => {
  const res = await call("test");
  const text = res.content[0].text;
  assert.ok(text.length <= PAGE_CHARS + SUMMARY_ROOM, `text ${text.length} characters, core's answer ${PAGE_CHARS}`);
  assert.deepEqual(JSON.parse(text.split("\n").at(-1)), PAGE);
  assert.deepEqual(res.structuredContent, PAGE);
  // the findings database's next_step holds quotes, so in the response's JSON line it is escaped: count that form, and
  // the plain form must not be in the summary lines either
  const inJson = JSON.stringify(PAGE.next_step).slice(1, -1);
  assert.equal(text.split(inJson).length - 1, 1, "next_step is in the text once, inside the response");
  assert.ok(!text.split("\n").slice(0, -1).join("\n").includes(PAGE.next_step), "the summary doesn't copy next_step");
});
