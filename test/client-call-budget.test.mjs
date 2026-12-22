/* The call's time budget follows the client's own documented tool limit. Claude Code lets a stdio tool call stay silent
 * for 30 minutes, so its calls get 590 s and a longer collection; every other client keeps 290 s and 120 s. A limit the
 * person set for Claude Code (MCP_TOOL_TIMEOUT, CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT) is kept to when it is lower. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import * as TOOL from "../lib/inspector/tool.mjs";
import { buildFactDocuments, COLLECT_BUDGET_MS, timedOut, TOTAL_BUDGET_MS } from "../lib/inspector/factdoc.mjs";
import { EVALUATOR_TIMEOUT_MS, MIN_SEND_MS } from "../lib/inspector/client.mjs";
import { loadRules } from "../lib/inspector/rules.mjs";
import { startServer } from "../lib/inspector/server.mjs";
import { EVALUATE_OK } from "./stub-evaluator.mjs";

const { CALL_BUDGET_MS, makeRunCheck } = TOOL;
const budgetFor = (...a) => TOOL.callBudgetFor(...a);
const TODAY = { callMs: 290_000, collectMs: 120_000 };
const LONG = { callMs: 590_000, collectMs: 420_000 };
const STEPS = TOTAL_BUDGET_MS - COLLECT_BUDGET_MS;
const TOOL_VAR = "MCP_TOOL_TIMEOUT", IDLE_VAR = "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT";
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const RULESET = { id: "2026-10-20.0123abcd", rules: loadRules(fileURLToPath(new URL("./fixtures/rules/", import.meta.url))), queries: [] };
const doc = (i) => ({ project: i, label: "", nested: false, other: i > 0, skipped: false, root_id: `${i}`.repeat(64), document: { session: null, n: i } });
const OK = { ok: true, body: EVALUATE_OK };

/* The tool with a fake evaluator; `sent` holds {body, options} of each evaluation. */
function tool(extra = {}) {
  const sent = [];
  const runCheck = makeRunCheck({ localOnly: false, stateEnv: {}, configDir: join(temp("cl-budget-cfg-"), "custosa"),
    readToken: () => ({ token: `phisc_${"t".repeat(43)}`, host: "https://e.test" }),
    evaluatorUrl: () => ({ url: "https://e.test", origin: "https://e.test" }),
    environmentFor: () => ({ environment: { value: "development", source: "setup" }, note: null }),
    build: async () => ({ documents: [doc(0)], notes: [] }),
    evaluate: async (body, options) => { sent.push({ body, options }); return OK; }, ...extra });
  return { runCheck, sent };
}

test("only Claude Code gets a longer call; any other name, or none, keeps the 290 s call and its 120 s of collecting", () => {
  assert.deepEqual(budgetFor("claude-code", {}), LONG);
  for (const name of [undefined, null, "", "codex-mcp-client", "cursor-vscode", "claude-ai", "Claude-Code", "claude-code-x", "xclaude-code", 7, {}, ["claude-code"]]) {
    assert.deepEqual(budgetFor(name, {}), TODAY, String(name));
    // another client's calls never depend on Claude Code's variables
    assert.deepEqual(budgetFor(name, { [TOOL_VAR]: "100000", [IDLE_VAR]: "3600000" }), TODAY, String(name));
  }
  assert.equal(CALL_BUDGET_MS, TODAY.callMs);
});

test("the longer call keeps the steps after collecting and one whole evaluator answer, far inside 30 silent minutes", () => {
  const { callMs, collectMs } = budgetFor("claude-code", {});
  assert.equal(collectMs + STEPS + EVALUATOR_TIMEOUT_MS, callMs);
  // the longest silence: an evaluation sent with MIN_SEND_MS left may take its whole timeout
  assert.ok(callMs - MIN_SEND_MS + EVALUATOR_TIMEOUT_MS <= 1_800_000 / 2);
});

test("a lower limit the person set is kept to; a longer one, or no idle limit, never adds to the budget", () => {
  for (const v of [TOOL_VAR, IDLE_VAR]) {
    assert.deepEqual(budgetFor("claude-code", { [v]: "300000" }), TODAY, "the README's value: as today");
    assert.deepEqual(budgetFor("claude-code", { [v]: " 400000 " }), { callMs: 390_000, collectMs: 220_000 });
    assert.deepEqual(budgetFor("claude-code", { [v]: "100000000" }), LONG);
    assert.deepEqual(budgetFor("claude-code", { [v]: "" }), LONG, "empty is unset");
  }
  assert.deepEqual(budgetFor("claude-code", { [IDLE_VAR]: "0" }), LONG);
  assert.deepEqual(budgetFor("claude-code", { [IDLE_VAR]: "0", [TOOL_VAR]: "400000" }), { callMs: 390_000, collectMs: 220_000 });
  assert.deepEqual(budgetFor("claude-code", { [IDLE_VAR]: "500000", [TOOL_VAR]: "400000" }), { callMs: 390_000, collectMs: 220_000 });
});

test("a limit under 300 s shortens the collecting only, and the first evaluation may always start after it", () => {
  assert.deepEqual(budgetFor("claude-code", { [TOOL_VAR]: "180000" }), { callMs: 200_000, collectMs: 90_000 });
  for (let limit = MIN_SEND_MS; limit <= 700_000; limit += 1_000) {
    const { callMs, collectMs } = budgetFor("claude-code", { [TOOL_VAR]: String(limit) });
    assert.ok(callMs - collectMs - STEPS >= MIN_SEND_MS, `${limit}: the first evaluation may start`);
    assert.ok(collectMs >= Math.min(COLLECT_BUDGET_MS, limit / 2), `${limit}: ${collectMs}`);
    assert.ok(collectMs + STEPS < limit, `${limit}: the build ends inside the limit`);
    if (limit >= 300_000) assert.ok(callMs <= limit - 10_000 && collectMs >= COLLECT_BUDGET_MS, String(limit));
    else assert.ok(collectMs <= COLLECT_BUDGET_MS && callMs <= CALL_BUDGET_MS, String(limit));
  }
});

test("a value that is no number of milliseconds, or too short for any split, leaves today's budget, never a longer one", () => {
  for (const v of [TOOL_VAR, IDLE_VAR]) {
    for (const junk of ["5m", "abc", "-1", "1e6", "600.5", "0x10", "Infinity", "NaN", "9".repeat(40), "600000,1", "89999", "1000", "1"]) {
      assert.deepEqual(budgetFor("claude-code", { [v]: junk }), TODAY, `${v}=${junk}`);
    }
  }
  assert.deepEqual(budgetFor("claude-code", { [TOOL_VAR]: "0" }), TODAY, "documented as one second");
  assert.deepEqual(budgetFor("claude-code", { [TOOL_VAR]: "junk", [IDLE_VAR]: "400000" }), TODAY);
  for (const junk of ["junk", "1000"]) for (const [bad, good] of [[TOOL_VAR, IDLE_VAR], [IDLE_VAR, TOOL_VAR]]) {
    assert.deepEqual(budgetFor("claude-code", { [bad]: junk, [good]: "100000" }), budgetFor("claude-code", { [good]: "100000" }),
      `${bad}=${junk}: the other limit is still kept to`);
  }
});

test("a call uses its client's budget: the build's collecting time and the evaluation's deadline", async () => {
  for (const [client, env, want] of [["claude-code", {}, LONG], ["claude-code", { [TOOL_VAR]: "400000" }, { callMs: 390_000, collectMs: 220_000 }],
    ["codex-mcp-client", {}, TODAY], [undefined, {}, TODAY]]) {
    let options = null;
    const { runCheck, sent } = tool({ stateEnv: env, now: () => 1_000, build: async (_, o) => { options = o; return { documents: [doc(0)], notes: [] }; } });
    await runCheck({ goal: "check" }, { roots: ["/p"], client });
    assert.equal(options.timeBudgetMs, want.collectMs, String(client));
    assert.equal(sent[0].options.deadline, 1_000 + want.callMs, String(client));
  }
  // a budget the caller fixes for the build stays the build's
  let options = null;
  const { runCheck } = tool({ buildOptions: { timeBudgetMs: 5 }, build: async (_, o) => { options = o; return { documents: [doc(0)], notes: [] }; } });
  await runCheck({ goal: "check" }, { roots: ["/p"], client: "claude-code" });
  assert.equal(options.timeBudgetMs, 5);
});

test("the rules end 5 s before collecting does, and the hard end stays 20 s after it, under the longer budget too", async () => {
  const root = temp("cl-budget-");
  writeFileSync(join(root, "a.ts"), "export const x = 1;\n");
  for (const client of ["claude-code", "cursor-vscode"]) {
    const { collectMs } = budgetFor(client, {});
    let seen = null;
    const before = Date.now();
    await buildFactDocuments([root], { configDir: temp("cl-budget-cfg-"), ruleset: RULESET, timeBudgetMs: collectMs,
      collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
      collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
      runRules: async (r, input, o) => { seen = o; throw new Error("enough"); } });
    const after = Date.now();
    assert.ok(seen.deadline >= before + collectMs - 5_000 && seen.deadline <= after + collectMs - 5_000, client);
    assert.equal(seen.hardDeadline - seen.deadline, STEPS + 5_000, client);
  }
});

test("a further root starts while the longer call has 90 s left; the ones it does not reach are listed", async () => {
  const run = async (client, n) => {
    let clock = 0;
    let sends = 0;
    const { runCheck } = tool({ now: () => clock, build: async () => ({ documents: Array.from({ length: n }, (_, i) => doc(i)), notes: [] }),
      evaluate: async () => { sends += 1; clock += 140_000; return OK; } });
    const out = await runCheck({ goal: "check", include_other_roots: true }, { roots: ["/p"], client });
    return { out, n: sends };
  };
  const other = await run("cursor-vscode", 6), long = await run("claude-code", 6);
  assert.equal(other.n, 2);
  assert.equal(long.n, 4);   // at 0, 140, 280 and 420 s; at 560 s 30 s are left
  assert.deepEqual(long.out.other_roots.not_sent_root_ids, ["4".repeat(64), "5".repeat(64)]);
  assert.equal(long.out.other_roots.checked, 3);
});

test("the wait for the person moves the longer deadline on by the wait and no more", async () => {
  let clock = 0;
  const { runCheck, sent } = tool({ now: () => clock, build: async () => { clock += 400_000; return { documents: [doc(0)], notes: [] }; } });
  await runCheck({ goal: "fix", include_other_roots: true }, { roots: ["/p"], client: "claude-code",
    confirm: async () => { clock += 250_000; return null; } });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].options.deadline, LONG.callMs + 250_000);
});

test("a cancel while collecting under the longer budget ends the call with nothing sent", async () => {
  const c = new AbortController();
  const { runCheck, sent } = tool({ build: (_, o) => new Promise((_ok, fail) => {
    o.signal.addEventListener("abort", () => fail(o.signal.reason), { once: true });
    setTimeout(() => c.abort(), 20);
  }) });
  await assert.rejects(runCheck({ goal: "check" }, { roots: ["/p"], client: "claude-code", signal: c.signal }), { name: "AbortError" });
  assert.equal(sent.length, 0);
});

test("a cancel after sending keeps the request under the longer budget: the repeat goes out with its key", async () => {
  const c = new AbortController();
  const keys = [];
  const { runCheck } = tool({ evaluate: async (_, o) => {
    keys.push(o.idempotencyKey);
    if (keys.length === 1) { setTimeout(() => c.abort(), 20); await new Promise((ok) => setTimeout(ok, 100)); }
    return OK;
  } });
  await assert.rejects(runCheck({ goal: "check" }, { roots: ["/p"], client: "claude-code", signal: c.signal }), { name: "AbortError" });
  await new Promise((ok) => setTimeout(ok, 150));
  await runCheck({ goal: "check" }, { roots: ["/p"], client: "claude-code" });
  assert.equal(keys.length, 2);
  assert.equal(keys[0], keys[1]);
});

test("a cancel during the secret scan stops the scan at its next file, not at the end of the budget", async (t) => {
  const root = temp("cl-budget-secrets-");
  for (let i = 0; i < 400; i += 1) writeFileSync(join(root, `f${i}.txt`), `${i}\n`);
  const c = new AbortController();
  let scans = 0;
  const said = [];
  t.mock.method(process.stderr, "write", (text) => { said.push(String(text)); return true; });
  await assert.rejects(buildFactDocuments([root], { configDir: temp("cl-budget-cfg-"), ruleset: RULESET, signal: c.signal,
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }),
    scanSecrets: () => { scans += 1; c.abort(); return { secrets: [], truncated: [] }; } }), { name: "AbortError" });
  assert.equal(scans, 1);
  assert.deepEqual(said.filter((l) => l.includes("collector failed")), [], "a cancel is not a collector that failed");
});

test("a file not read in time still reads time_limit and its collector truncated, under any budget", async () => {
  const root = temp("cl-budget-late-");
  writeFileSync(join(root, "a.ts"), "export const x = 1;\n");
  const { documents } = await buildFactDocuments([root], { configDir: temp("cl-budget-cfg-"), ruleset: RULESET, timeBudgetMs: 1,
    collectCatalog: async () => ({ status: "not_run", count: 0, reason: "service_missing", preflight: null, queries: [] }),
    collectPlatform: async () => ({ provider: null, status: "not_run", reason: "no_token", settings: {} }) });
  assert.equal(documents[0].problem, null, JSON.stringify(documents[0].problem));
  assert.equal(timedOut(documents[0].document), true);
  const rules = documents[0].document.collection.find((e) => e.collector === "rules");
  assert.equal(rules.status, "truncated");
  assert.ok(documents[0].document.files.not_analyzed.some((e) => e.path.endsWith("a.ts") && e.reason === "time_limit"));
});

test("through the server: the name the client gives at initialize picks the budget", async () => {
  const root = temp("cl-budget-srv-");
  mkdirSync(join(root, ".git"));
  for (const [name, want] of [["claude-code", LONG], ["codex-mcp-client", TODAY]]) {
    let options = null;
    const { runCheck, sent } = tool({ now: () => 0, build: async (_, o) => { options = o; return { documents: [doc(0)], notes: [] }; } });
    const stdin = new PassThrough(), stdout = new PassThrough();
    let text = "";
    stdout.on("data", (d) => { text += d; });
    const served = startServer({ stdin, stdout, root, runCheck });
    const say = (m) => stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
    say({ id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name, version: "1" } } });
    say({ method: "notifications/initialized" });
    say({ id: 2, method: "tools/call", params: { name: "check_schema", arguments: { goal: "check" } } });
    for (let i = 0; i < 500 && !text.includes('"id":2'); i += 1) await new Promise((ok) => setTimeout(ok, 10));
    stdin.end();
    await served;
    assert.ok(options, text.slice(0, 300));
    assert.equal(options.timeBudgetMs, want.collectMs, name);
    assert.equal(sent[0].options.deadline, want.callMs, name);
  }
});
