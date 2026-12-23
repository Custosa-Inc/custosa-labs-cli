/* The local inspector: a stdio MCP server offering check_schema, schema_guidance and get_result (./tool.mjs).
 *
 * Protocol revisions: serveStdio (@modelcontextprotocol/server) picks the era from the client's first message. A
 * client that opens with initialize gets the 2025-11-25 protocol (earlier 2025 revisions too); a client that sends
 * server/discover or a request carrying the per-request _meta envelope gets 2026-07-28 (no handshake, no session,
 * resultType on every result). One factory (makeServer) serves both, so the tools and their answers are the same.
 *
 * Stdout carries protocol messages only; every log line goes to stderr. The server starts no child process and makes
 * no network call of its own: the tools' handler (./tool.mjs) sends the fact documents it builds to the hosted
 * evaluator (./client.mjs), and only once the person has signed in (custosa login).
 *
 * Project roots, read per check_schema call: when the client offers MCP roots, the server uses the usable ones it
 * names (file: URIs of existing folders, realpathed) and never falls back to the working directory, even when none of
 * them is usable: a client that offers roots decides the project. On 2025-11-25 the server asks with roots/list; on
 * 2026-07-28, where a server sends no requests, check_schema answers input_required with a roots/list input request
 * and the client retries with the roots. A client that offers no roots gets the git root of the working directory
 * (found by looking for a .git entry, never by running git). A root that is a filesystem root, the home folder, a
 * folder above it or a folder of repositories is refused with a message saying so (projectroot.mjs). With no root
 * possible, check_schema returns that message; schema_guidance and get_result need no root.
 *
 * Project root override: CUSTOSA_PROJECT_ROOT (or custosa inspect --stdio --root <dir>) names the project folder and
 * takes precedence over the client's roots and the working directory. It is judged like any other root
 * (projectroot.mjs) and, when refused, calls return that message: the server never falls back from an explicit setting.
 *
 * Results: a successful call carries the response as structuredContent (matching the tool's outputSchema) and a text
 * block (textFor, below); for a client that shows only structuredContent (STRUCTURED_CLIENTS), structuredContent also
 * carries the text's summary as `summary`. A refusal or failure (not signed in, evaluator unreachable, zero balance, any evaluator 4xx or
 * 5xx, a local problem) is isError: true, with the next step for the person in the text and no structuredContent.
 * Cancellation (notifications/cancelled) aborts the request's signal, which stops the scan, its rule workers and any
 * evaluator call in flight. Progress notifications go out when the request carries a progressToken (throttled).
 *
 * Fixes (T29 H16, one consent): the first check_schema goal fix of a session asks the person once with
 * elicitation/create, when the host declared it and the project's entry is marked development, before any evaluator
 * call; only a yes goes on, and that yes covers every later fix call of the session on the same project root
 * (confirmFix, below). */
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import AjvModule from "ajv";
import {
  CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY, ProtocolError, ProtocolErrorCode, Server, deserializeMessage, inputRequired, inputResponse,
  serializeMessage,
} from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { ANSWER_NAME, CONFIRM_STOPPED, FINDINGS_NAMES, GUIDANCE_NAME, INSTRUCTIONS, NAME, RECORD_NAME, RESULT_NAME, TOOLS, asLabel, findingsArgs, concernsProblem, decisionsProblem, findingsProblem, fixMark, locationProblem, REFS_REFUSED, runCheck as defaultRunCheck, sendsOtherRoots, verdictsProblem, withItemsRefused, wrongToolProblem } from "./tool.mjs";
import { environmentFor } from "./environment.mjs";
import { configDirFor } from "./secrets.mjs";
import { preloadRuleset } from "./factdoc.mjs";
import { WarmPool } from "./rules.mjs";
import { projectRootProblem } from "./projectroot.mjs";

const VERSION = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")).version;
const ROOTS_TIMEOUT_MS = 10_000; // a 2025-11-25 client's answer to roots/list

export const NO_ROOT_MESSAGE = "custosa inspect: no project root. Start it from inside a git repository (a folder with "
  + "a .git entry at or above the working directory), or from an assistant that shares its workspace roots.";
export const UNUSABLE_ROOTS_MESSAGE = "custosa inspect: the assistant shares workspace roots, but none of them is a "
  + "folder on this computer (only file: folders that exist are used), and the inspector won't guess the project from "
  + "its working directory. Open the project folder in the assistant and call check_schema again.";
export const ROOTS_UNREADABLE_MESSAGE = "custosa inspect: the assistant offers workspace roots but did not list them. "
  + "Restart the assistant from the project folder and call check_schema again.";

const overrideMissingMessage = (dir) => `custosa inspect: the project root set in CUSTOSA_PROJECT_ROOT (or --root), ${dir}, `
  + "is not an existing folder given as an absolute path. Fix the setting in the assistant's configuration for this server, then restart it.";

const log = (line) => process.stderr.write(`custosa inspect: ${line.replace(/^custosa inspect: /, "")}\n`);

/* The nearest folder at or above `start` holding a .git entry (a folder, or a file as in worktrees and submodules),
 * or null. Only checks that the entry exists: nothing inside it is read and git is never run. */
export function findGitRoot(start) {
  let dir = resolve(start);
  for (;;) {
    try { lstatSync(join(dir, ".git")); return dir; } catch { /* not here */ }
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/* The usable entries of a host's roots list, judged one by one: file: URIs naming an existing directory, realpathed
 * (so later containment checks compare real paths), in the order given, without repeats. Anything else is skipped. */
export function rootsFromHost(roots) {
  const out = [];
  for (const root of Array.isArray(roots) ? roots : []) {
    try {
      if (typeof root?.uri !== "string") continue;
      const url = new URL(root.uri);
      if (url.protocol !== "file:") continue;
      const path = fileURLToPath(url);
      if (!isAbsolute(path)) continue;
      const real = realpathSync(path);
      if (statSync(real).isDirectory() && !out.includes(real)) out.push(real);
    } catch { /* not a usable root */ }
  }
  return out;
}

/* The SDK checks a result against its schema before handing it over, and its roots schema refuses the whole list for
 * one odd entry. This Standard Schema passes the raw result through; rootsFromHost then judges each entry. */
const RAW_RESULT = Object.freeze({ "~standard": Object.freeze({ version: 1, vendor: "custosa", validate: (value) => ({ value }) }) });

const Ajv = AjvModule.default ?? AjvModule;
const ajv = new Ajv({ allErrors: false, strict: true });
const VALIDATORS = new Map(TOOLS.map((t) => [t.name, ajv.compile(t.inputSchema)]));

/* T29 H4 (CLI slice 2): the CLI's own checks of one verdict or concern (its item schema in the tool's input schema,
 * then verdictsProblem or concernsProblem on it alone) refuse that item alone, as core does, so one bad item never
 * refuses the call. The bad one is never sent. Returns the arguments without them, each refused one as
 * {i, reason, at} by its index in the call, and each kept item's index in the call (to map core's indexes back). */
const ITEM_FIELDS = new Set(["state", "reason_code", "refs", "note", "note_withheld", "note_kept_local", "searched",
  "category", "area", "file_kind", "proposed_severity"]);
const ITEM_VALIDATORS = new Map(TOOLS.map((t) => [t.name, Object.fromEntries(["decisions", "verdicts", "concerns"]
  .filter((k) => t.inputSchema?.properties?.[k]?.items)
  .map((k) => [k, ajv.compile(t.inputSchema.properties[k].items)]))]));
const DECIDED_BY_REFUSED = "Never send decided_by: send each decision as {object_id, decision} or {object_id, option}, only "
  + "after the person said it in this conversation; the tool records it as the person's (decided_by person) itself.";
const NO_PERSON_REFUSED = "A person's option is not taken while a CI variable is set (no_person_in_ci); unset it if a "
  + "person is at this machine.";
const DECISION_FIELDS = new Set(["decision", "decided_by", "option", "decider_ref"]);
function itemReason(at) {
  const [, part, , field = ""] = at.split("/");
  if (part === "decisions") return field === "object_id" ? "unknown_object" : DECISION_FIELDS.has(field) ? `bad_${field}` : "bad_item";
  return field === "practice_id" ? "unknown_practice" : ITEM_FIELDS.has(field) ? `bad_${field}` : "bad_item";
}
/* T29 H4 (CLI slice 4): one decision the CLI refuses itself, before its item schema: decided_by sent (the tool
 * sets it), or an option while a CI variable says no person is at the machine. Returns [at, reason] or null. */
function decisionRefusal(item, i) {
  const problem = decisionsProblem({ decisions: [item] });
  if (!problem) return null;
  return problem.startsWith("decisions[0].decided_by") ? [`/decisions/${i}/decided_by`, "bad_decided_by"]
    : [`/decisions/${i}/option`, "no_person_in_ci"];
}
export function splitItems(tool, args) {
  const out = { args, refused: { decisions: [], verdicts: [], concerns: [] }, index: { decisions: null, verdicts: null, concerns: null } };
  const validators = ITEM_VALIDATORS.get(tool) ?? {};
  for (const part of ["decisions", "verdicts", "concerns"]) {
    if (!validators[part] || !Array.isArray(args?.[part])) continue;
    const kept = [], index = [];
    for (const [i, item] of args[part].entries()) {
      let at = null;
      const own = part === "decisions" && item && typeof item === "object" ? decisionRefusal(item, i) : null;
      if (own) { out.refused[part].push({ i, reason: own[1], at: own[0] }); continue; }
      if (!validators[part](item)) {
        const [e] = validators[part].errors;
        at = `/${part}/${i}${e.instancePath.split("/").slice(0, 2).join("/")}`;
      } else if (part !== "decisions") {
        const problem = (part === "verdicts" ? verdictsProblem : concernsProblem)({ [part]: [item] });
        if (problem) {
          const m = /^\w+\[0\]\.(\w+)/.exec(problem);
          at = `/${part}/${i}${m ? `/${m[1]}` : ""}`;
        }
      }
      if (at === null) { kept.push(item); index.push(i); continue; }
      out.refused[part].push({ i, reason: itemReason(at), at });
    }
    if (out.refused[part].length) {
      out.args = { ...out.args, [part]: kept };
      out.index[part] = index;
    }
  }
  return out;
}
function argumentProblem(tool, args) {
  const elsewhere = wrongToolProblem(tool, args);
  if (elsewhere) return elsewhere;
  const decided = decisionsProblem(args);
  if (decided) return decided;
  const validateArgs = VALIDATORS.get(tool);
  if (!validateArgs(args)) {
    const [e] = validateArgs.errors;
    const where = e.instancePath ? e.instancePath.slice(1).replaceAll("/", ".") : "arguments";
    const key = e.params?.additionalProperty;
    const extra = key === undefined ? "" : asLabel(key) ? ` ("${key}")` : " (an unknown argument)";
    const message = e.keyword === "pattern" ? "is not in the form the tool's input schema gives" : e.message;
    return `${where}: ${message}${extra}.`;
  }
  return (FINDINGS_NAMES.includes(tool) ? findingsProblem(tool, args) : null) ?? locationProblem(args);
}

const toolError = (text) => ({ isError: true, content: [{ type: "text", text }] });

/* Point process.stdout.write at stderr while the transport owns the real stdout, so a stray write anywhere in the
 * process can't corrupt the protocol stream. Returns the stream the transport should use and a restore function. */
function guardStdout(stdout) {
  if (stdout !== process.stdout) return { stream: stdout, restore() {} };
  const write = process.stdout.write;
  const real = write.bind(process.stdout);
  const stream = {
    write: (chunk, ...rest) => real(chunk, ...rest),
    once: (event, fn) => { process.stdout.once(event, fn); return stream; },
    on: (event, fn) => { process.stdout.on(event, fn); return stream; },
  };
  process.stdout.write = (chunk, ...rest) => process.stderr.write(chunk, ...rest);
  return { stream, restore() { if (process.stdout.write !== write) process.stdout.write = write; } };
}

/* The stdio transport serveStdio is given. The SDK's own drops a line it can't read (onerror only), so the client
 * waits for an answer that never comes. This one answers it: -32700 (parse error) for a line that isn't JSON, -32600
 * (invalid request) for JSON that isn't a JSON-RPC request, with the request's id when one can be read, else null.
 * Lines end at \n (a trailing \r is dropped); blank lines are skipped. It uses only the SDK's public message
 * helpers. */
export class InspectorStdioTransport {
  constructor(stdin, stdout) {
    this._stdin = stdin;
    this._stdout = stdout;
    this._buffer = null;
    this._closed = false;
    this.closed = new Promise((ok) => { this._onClosed = ok; });
    this._ondata = (chunk) => { this._buffer = this._buffer ? Buffer.concat([this._buffer, chunk]) : chunk; this._drain(); };
    this._onend = () => { this.close().catch(() => {}); };
    this._onerror = (error) => this.onerror?.(error);
  }

  async start() {
    this._stdin.on("data", this._ondata);
    this._stdin.once("end", this._onend);
    this._stdin.once("close", this._onend);
    this._stdin.on("error", this._onerror);
  }

  send(message) {
    if (this._closed) return Promise.resolve();
    return new Promise((ok) => { this._stdout.write(serializeMessage(message), () => ok()); });
  }

  async close() {
    if (this._closed) return;
    this._closed = true;
    this._stdin.off("data", this._ondata);
    this._stdin.off("end", this._onend);
    this._stdin.off("close", this._onend);
    this._stdin.off("error", this._onerror);
    this._buffer = null;
    this.onclose?.();
    this._onClosed();
  }

  _drain() {
    for (;;) {
      if (!this._buffer || this._closed) return;
      const index = this._buffer.indexOf("\n");
      if (index === -1) return;
      const line = this._buffer.toString("utf8", 0, index).replace(/\r$/, "");
      this._buffer = this._buffer.subarray(index + 1);
      let message;
      try { message = deserializeMessage(line); } catch { this._refuse(line); continue; }
      try { this.onmessage?.(message); } catch (error) { this.onerror?.(error); }
    }
  }

  /* A line that failed the JSON-RPC schema. A line that isn't JSON gets -32700 (id null). Of the JSON lines, only a
   * request (an object with a method and an id) gets -32600; anything else (a response or batch from the client, a
   * notification, a bare value) is ignored and logged, since JSON-RPC answers only requests (L1). */
  _refuse(line) {
    if (line.trim() === "") return;
    let parsed;
    try { parsed = JSON.parse(line); } catch {
      this.onerror?.(new Error("a line from the client is not JSON (answered -32700)"));
      this.send({ jsonrpc: "2.0", id: null, error: { code: ProtocolErrorCode.ParseError, message: "Parse error: the line is not JSON." } });
      return;
    }
    const isRequest = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) && "method" in parsed && "id" in parsed;
    if (!isRequest) { this.onerror?.(new Error("a JSON line from the client is not a JSON-RPC message (ignored)")); return; }
    this.onerror?.(new Error("a request from the client is not a valid JSON-RPC request (answered -32600)"));
    const id = typeof parsed.id === "string" || Number.isInteger(parsed.id) ? parsed.id : null;
    this.send({ jsonrpc: "2.0", id, error: { code: ProtocolErrorCode.InvalidRequest, message: "Invalid request: the line is not a JSON-RPC 2.0 request." } });
  }
}

/* The tools/list result, the same on every revision, run and machine: the tools in a fixed order with nothing taken
 * from the environment. scripts/tools-list-hash.mjs hashes it into tools-list.sha256 (shipped beside this file). On
 * 2026-07-28 the SDK adds resultType and the cache fields (ttlMs 0, cacheScope private). */
export const toolsListResult = () => ({ tools: [...TOOLS] });

/* Clients known to show the model a tool result's structuredContent. For them the text block is a short summary; for
 * every other client it is the summary followed by the whole response as JSON, since a client that reads only text
 * would otherwise lose the findings, questions and fixes the next call depends on. Matched against clientInfo.name.
 * T29 H9: Claude Code, measured on 2.1.340 (lab/T29/h9, T29-P3-C1155), shows the model only structuredContent: the text
 * block is never shown and isn't counted toward its limit. So for these clients the summary itself goes into
 * structuredContent too (`summary`, first), or the model would never read it. */
export const STRUCTURED_CLIENTS = Object.freeze(["claude-code"]);

const count = (v) => (Array.isArray(v) ? v.length : 0);
/* a done check carries report_url, the account page where the run is listed.
 * Only a plain https link fits the response schema (maxLength 300); anything else is never shown or put in a question. */
const REPORT_LINKS_KEPT = 50;
const REPORT_LINK = /^https:\/\/[!-~]{1,292}$/;
export const reportLinkOf = (r) => (typeof r?.report_url === "string" && REPORT_LINK.test(r.report_url) ? r.report_url : null);

/* A next_step up to this long is copied into the summary; a longer one is named, since it is in the response beside it. */
export const NEXT_STEP_COPIED = 400;
export const NEXT_STEP_POINTER = "Next step: read next_step in this response, whole, before the next call.";

/* One response's short summary: headline, score label, counts, status, session, the report link and the next step.
 * at names where the response sits in the answer: "" for a one-root answer, "results[i].response." for root i of a
 * multi-root one, which has no top-level next_step (T29 CN14b, T29-P3-C1465 low 1). */
function summaryOf(r, at = "") {
  if (!r || typeof r !== "object") return "";
  if (r.local_only) return "Local-only mode: the fact documents were built and checked locally; nothing was sent.";
  const lines = [];
  if (r.headline) lines.push(r.headline);
  // T29-P2-C80 point 1: score_label names both figures ("N% settled, M% verified by Custosa"). percent alone is the
  // verified share (E1 and E2), so it is never shown as the readiness score; the E3 passes get their own line below.
  const rd = r.readiness && typeof r.readiness === "object" ? r.readiness : {};
  const pct = typeof rd.score_label === "string" && rd.score_label ? rd.score_label : null;
  const cited = Number.isInteger(rd.pass_by_grade?.custosa_on_cited_facts) ? rd.pass_by_grade.custosa_on_cited_facts : 0;
  // T29 o2: the counts come from the index, which counts every result (the lists themselves are get_result's)
  const ix = r.index && typeof r.index === "object" ? r.index : {};
  const byState = ix.result_counts?.by_state ?? {};
  const results = Object.values(byState).reduce((a, n) => a + (Number.isInteger(n) ? n : 0), 0);
  const grouped = (list, groups) => count(list) || (Array.isArray(groups) ? groups.reduce((a, g) => a + (Number.isInteger(g?.count) ? g.count : 0), 0) : 0);
  const concerns = grouped(ix.concerns, ix.concerns_grouped);
  const fixes = count(ix.fixes) + grouped(null, ix.fixes_grouped);   // T29 CF7: the worst are listed, the rest counted
  const unresolved = Array.isArray(ix.concerns) ? ix.concerns.filter((c) => c?.status === "unconfirmed" || c?.status === "confirmed_open").length
    : (Array.isArray(ix.concerns_grouped) ? ix.concerns_grouped.filter((g) => g?.status === "unconfirmed" || g?.status === "confirmed_open").reduce((a, g) => a + (g.count || 0), 0) : 0);
  // T29-P1-C287 item 2: failing counts each assistant verdict that fails every line of its practice once; the lines
  // stay listed, and their number follows
  const failLines = Number.isInteger(byState.fail) ? byState.fail : 0;
  const sentOnce = Number.isInteger(ix.result_counts?.fail_counting_verdicts_once) ? ix.result_counts.fail_counting_verdicts_once : null;
  // T29-P1-C299 item 9: the total is taken only when it is the lines less each named verdict's other lines
  const named = Array.isArray(ix.result_counts?.fail_by_practice_verdict)
    ? ix.result_counts.fail_by_practice_verdict.filter((e) => typeof e?.practice_id === "string" && Number.isInteger(e?.count)) : [];
  const expectedOnce = failLines - named.reduce((a, e) => a + e.count - 1, 0);
  // T29-P1-C310 item 7: and only when each named count is its practice's own fail lines (the practice list's counts,
  // or the fails listed by practice), and no practice is named twice
  // T29 Line B, B1b: core's index.practices is one line per practice, by id; its fails are the line's "fail <n>" part
  const ownFails = (pid) => {
    const line = ix.practices && typeof ix.practices === "object" && !Array.isArray(ix.practices)
      && Object.hasOwn(ix.practices, pid) ? ix.practices[pid] : undefined;
    const m = typeof line === "string" ? /(?:^|; )fail (\d+)(?:;|$)/.exec(line) : null;
    return m ? Number(m[1]) : null;
  };
  const twice = named.find((e, i) => named.findIndex((x) => x.practice_id === e.practice_id) !== i);
  const notOwn = twice ? undefined : named.find((e) => ownFails(e.practice_id) !== e.count);
  const failOnce = sentOnce !== null && named.length && !twice && !notOwn && sentOnce === expectedOnce ? sentOnce : null;
  const counts = [`${results} results`, failOnce === null ? `${failLines} failing` : `${failOnce} failing (${failLines} lines)`,
    `${grouped(ix.questions, ix.questions_grouped)} questions`, `${fixes} fixes`,
    ...(concerns ? [`${concerns} concerns (${unresolved} unresolved)`] : [])];
  if (Number.isInteger(r.matched)) counts.splice(0, counts.length, `${r.matched} matched`);   // a get_result answer
  lines.push([`goal ${r.goal}`, r.status ? `status ${r.status}` : null, pct, ...(r.goal === "plan" || r.goal === "pattern" || r.goal === "explain" ? [] : counts),
    r.session ? `session ${r.session}` : null].filter(Boolean).join(", "));
  // T29-P1-C271 (a): a practice-level verdict fails every line of its practice. The counts stay per line; this names
  // each practice whose fails are all the assistant's one verdict, as the headline does.
  const byVerdict = named;
  // T29 findings DB: every failing line is in a record, read with read_findings
  const listed = `All ${failLines} failing lines are in records (read_findings).`;
  if (sentOnce !== null && failOnce === null && !Number.isInteger(r.matched) && twice) {
    lines.push(`The evaluator's counted-once total (fail_counting_verdicts_once ${sentOnce}) names verdicts that can't be `
      + `counted: ${twice.practice_id} is named twice. Read failing per line.`);
  } else if (sentOnce !== null && failOnce === null && !Number.isInteger(r.matched) && notOwn) {
    const has = ownFails(notOwn.practice_id);
    lines.push(`The evaluator's counted-once total (fail_counting_verdicts_once ${sentOnce}) names verdicts whose lines `
      + `aren't their practice's own: ${notOwn.practice_id} names ${notOwn.count}, has ${has === null ? "no fail lines listed" : has}. `
      + "Read failing per line.");
  } else if (sentOnce !== null && failOnce === null && !Number.isInteger(r.matched)) {
    lines.push(`The evaluator's counted-once total (fail_counting_verdicts_once ${sentOnce}) doesn't match its lines: `
      + `${failLines} failing lines less ${byVerdict.length ? byVerdict.map((e) => e.count - 1).join(" and ") : "nothing"} `
      + `for the verdicts named is ${expectedOnce}. Read failing per line.`);
  }
  if (byVerdict.length && !Number.isInteger(r.matched) && failOnce !== null) {
    lines.push("Failing counts each assistant verdict once: "
      + byVerdict.map((e, i) => `${e.count} ${i === 0 ? "lines are " : ""}one verdict on ${e.practice_id}`).join(", ")
      + ` (fail_by_practice_verdict). ${listed}`);
  } else if (byVerdict.length && !Number.isInteger(r.matched)) {
    lines.push(`Of the ${failLines} failing, `
      + byVerdict.map((e, i) => `${e.count} ${i === 0 ? "are " : ""}one verdict on ${e.practice_id}`).join(", ")
      + ": the assistant's one verdict on a practice, counted on each of its lines (fail_by_practice_verdict).");
  }
  if (cited > 0) {
    lines.push(`${cited} ${cited === 1 ? "practice passes" : "practices pass"} on Custosa's reading of facts the AI cited (E3), `
      + "not in the verified percent.");
  }
  // T29-P1-C204 item 3 (live look 1, L3): verdicts the evaluator took that settled nothing, with why and the lines'
  // own words, so the assistant sees them before it reads the index. T29-P1-C211 item 2 (P2 C216 low 1): one line per
  // why and how, the how said once, with the practices under it; most practices first, then by why.
  const unsettled = Array.isArray(r.verdicts_unsettled) ? r.verdicts_unsettled.filter((e) => e && typeof e.practice_id === "string") : [];
  if (unsettled.length) {
    lines.push(`${unsettled.length} ${unsettled.length === 1 ? "verdict" : "verdicts"} settled nothing (verdicts_unsettled), by why:`);
    // T29-P1-C253 (live look 5 M1): core sends each how once, by why, in unsettled_how; an entry's own how is older.
    const hows = r.unsettled_how && typeof r.unsettled_how === "object" ? r.unsettled_how : {};
    const groups = new Map();
    for (const e of unsettled) {
      const how = typeof hows[e.why] === "string" ? hows[e.why] : e.how;
      const key = JSON.stringify([e.why, how]);
      if (!groups.has(key)) groups.set(key, { why: e.why, how, items: [] });
      groups.get(key).items.push(e);
    }
    const ordered = [...groups.values()].sort((a, b) => b.items.length - a.items.length || String(a.why).localeCompare(String(b.why)));
    for (const g of ordered) {
      const n = g.items.length;
      lines.push(`- ${g.why}, ${n} ${n === 1 ? "practice" : "practices"}: `
        + g.items.map((e) => `${e.practice_id} ${e.state} (${e.lines} ${e.lines === 1 ? "line" : "lines"})`).join(", ")
        + `. ${g.how}`);
    }
  }
  // T29 findings DB: the records' ledger; the rows this call recorded, and the practices still owed a row
  const f = r.records && typeof r.records === "object" && Number.isInteger(r.records.records) ? r.records : null;
  if (f) {
    lines.push(`Records: ${f.records.toLocaleString("en-US")} (fails and open items), ${f.unanswered.toLocaleString("en-US")} `
      + `unanswered, ${f.problems} problems, ${f.ok} ok, ${f.not_applicable} not applicable, `
      + `${Number.isInteger(f.nothing_found) ? `${f.nothing_found} nothing found, ` : ""}${f.open} open. `
      + (waitingLine(f) ? `${waitingLine(f)} ` : "")   // T29 FO2
      // T29 Line B, B2b and B2c: done means every practice answered (a practice answer, or one on each of its records)
      + (f.done ? "Every practice has an answer."
        : "Done only when every practice has an answer: one for the practice, or one on each of its records. read_findings, then answer_findings."));
    // T29 RO1 slice 2 (T29-P1-C1003 item 3): the records whose ok or not_applicable no longer stands, and how many more
    const reopened = Array.isArray(f.reopened) ? f.reopened.filter((e) => e && typeof e.id === "string") : [];
    if (reopened.length) {
      const more = Number.isInteger(f.reopened_more) && f.reopened_more > 0 ? ` and ${f.reopened_more} more` : "";
      lines.push(`Reopened: ${reopened.map((e) => `${e.id} (${e.was} -> ${e.now}, ${e.why})`).join(", ")}${more}.`);
    }
  }
  if (Number.isInteger(r.rows_recorded)) {
    const refused = Array.isArray(r.rows_refused) ? r.rows_refused.length : 0;
    lines.push(`Rows: ${r.rows_recorded} recorded, ${refused} refused${refused ? " (rows_refused, by index and reason)" : ""}`
      + `${Number.isInteger(r.rows_total) ? `, ${r.rows_total} in the session` : ""}.`);
  }
  // T29 H4: a decision, verdict or concern core or the CLI refused alone; the others in the call were taken
  for (const [part, label] of [["decisions", "Decisions"], ["verdicts", "Verdicts"], ["concerns", "Concerns"]]) {
    const list = Array.isArray(r[`${part}_refused`]) ? r[`${part}_refused`] : [];
    if (!list.length) continue;
    const named = list.map((x) => {
      const field = typeof x?.at === "string" ? x.at.split("/").slice(3).join(".") : "";
      const takes = Array.isArray(x?.allowed) && x.allowed.length ? `; it takes ${x.allowed.join(", ")}` : "";
      return `${part}[${x?.i}]${field ? `.${field}` : ""} (${x?.reason}${takes})`;
    });
    lines.push(`${label}: ${list.length} refused alone (${part}_refused), the others were taken: ${named.join(", ")}. `
      + "Fix those and send only them again.");
  }
  // T29 H4 slice 3: a ref refused on this computer (refsSplit) comes with how to name it
  if (["verdicts", "concerns"].some((part) => (Array.isArray(r[`${part}_refused`]) ? r[`${part}_refused`] : [])
    .some((x) => typeof x?.reason === "string" && x.reason.startsWith("ref_")))) lines.push(REFS_REFUSED);
  // T29 H4 CLI slice 4: a decision the CLI refused itself comes with how to send it
  const decisionReasons = new Set((Array.isArray(r.decisions_refused) ? r.decisions_refused : []).map((x) => x?.reason));
  if (decisionReasons.has("bad_decided_by")) lines.push(DECIDED_BY_REFUSED);
  if (decisionReasons.has("no_person_in_ci")) lines.push(NO_PERSON_REFUSED);
  // Tracker EV10: rows are owed from the first answer. T29 Line B, B1b: each owed practice's index.practices line says
  // row owed (core's rows_missing is gone)
  const pl = r.index?.practices && typeof r.index.practices === "object" && !Array.isArray(r.index.practices) ? r.index.practices : {};
  const owed = Object.values(pl).filter((v) => typeof v === "string" && /; row owed(?:;|$)/.test(v)).length;
  if (owed) lines.push(`${owed} practice${owed === 1 ? " still has" : "s still have"} no row (row owed in index.practices): the run isn't done.`);
  // T29 Line B, B2b and B2c: a practice still owing its answer says question owed on its line (core's "unanswered u"
  // part is gone), so the run is not done while any line says it
  const asked = Object.values(pl).filter((v) => typeof v === "string" && /; question owed(?:;|$)/.test(v)).length;
  if (asked) lines.push(`${asked} practice${asked === 1 ? " still owes" : "s still owe"} an answer (question owed in index.practices): the run isn't done.`);
  // the practices the response's guidance covers, by id; the entries themselves are in the full response.
  const guided = Array.isArray(r.guidance) ? r.guidance.map((g) => g?.practice_id).filter((id) => typeof id === "string") : [];
  if (guided.length) {
    lines.push(`Guidance for ${guided.length} practice${guided.length === 1 ? "" : "s"} (${guided.join(", ")}): read each `
      + "practice's why, look_for, examples, saw and answer_with in guidance before you answer.");
  }
  const link = reportLinkOf(r);
  if (link) lines.push(`Report on the website: ${link}`);
  // T29 CN14 (P5 C73 finding 17): the summary always sits beside the whole response (structuredContent, or the JSON
  // after it in the text), so a long next_step is pointed to, not copied: on a real check it ran to 2,400 characters
  if (r.next_step) {
    lines.push(r.next_step.length <= NEXT_STEP_COPIED ? `Next step: ${r.next_step}`
      : at ? NEXT_STEP_POINTER.replace("read next_step", `read ${at}next_step`) : NEXT_STEP_POINTER);
  }
  return lines.join("\n");
}

/* The summary lines of a response (or of each root's), with this inspector's local notes: the text block's head, and
 * structuredContent.summary for STRUCTURED_CLIENTS. */
/* A multi-root answer ({results: [{root, response}]}). A get_result answer has a results array too, its matched lines,
 * with an integer matched (T29-P2-C1091). */
const isMultiRoot = (response) => Array.isArray(response?.results) && !Number.isInteger(response.matched)
  && response.results.every((x) => x && typeof x === "object" && "root" in x && "response" in x);

export function summaryText(response) {
  let summary;
  if (isMultiRoot(response)) {
    summary = [`${response.results.length} roots checked.`, ...response.results.map((x, i) => `Root ${x.root}${x.nested ? ` (${x.nested})` : ""}: ${x.response?.error ? `error ${x.response.error}: ${x.response.next_step ?? ""}` : summaryOf(x.response, `results[${i}].response.`)}`),
      ...(response.other_roots?.note ? [response.other_roots.note] : [])].join("\n");
  } else summary = summaryOf(response);
  if (Array.isArray(response?.local_notes) && response.local_notes.length) summary += `\nLocal notes: ${response.local_notes.join(" ")}`;
  return summary;
}

export function textFor(response, { full = true } = {}) {
  const summary = summaryText(response);
  return full ? `${summary}\n\nFull response (the same as structuredContent):\n${JSON.stringify(response)}`
    : `${summary}\nThe full response is in structuredContent.`;
}

/* T29 findings DB: a query, read or answer as one text block for the model. A read: per practice, its guidance and
 * answer codes once as one JSON line, then one minified JSON line per record; the count line first, the batch's
 * unanswered ids last. A query: the counts, then one JSON line per record. An answer: what was taken and each refused
 * one with what to do. Every reply ends with the ledger and the next step. */
const j = (v) => JSON.stringify(v);
/* T29 FO2 (T29-P1-C1195): a ledger's look_pending in words, or null. Each such answer is unanswered in the ledger. */
function waitingLine(ledger) {
  const n = ledger?.look_pending;
  if (!Number.isInteger(n) || n < 1) return null;
  return n === 1 ? "1 answer waits on a second look and does not count yet."
    : `${n.toLocaleString("en-US")} answers wait on a second look and do not count yet.`;
}
export function findingsText(r) {
  if (!r || typeof r !== "object") return "";
  if (r.local_only) return `Local-only mode: nothing was sent. Request: ${j(r.request)}`;
  const out = [];
  if (r.op === "query") {
    out.push(`records: ${r.records}`);
    out.push(`filters: ${j(r.filters ?? {})}`);
    out.push(`counts: ${j(r.counts ?? {})}`);
    for (const h of Array.isArray(r.items) ? r.items : []) out.push(j(h));
    if (Number.isInteger(r.next_offset)) out.push(`next_offset: ${r.next_offset}`);
  } else if (r.op === "read") {
    out.push(`records: ${r.records}`);
    // T29 FO3 (T29-P1-C1000 item 1, C1004 cause 1): a detail page of a large record says where the next page starts,
    // with the exact read, at the top under records, so a model that reads only the start still sees it
    const paged = r.practices?.[0]?.records?.[0]?.id;
    if (Number.isInteger(r.next_offset)) {
      out.push(`next_offset: ${r.next_offset}`);
      if (typeof paged === "string") {
        out.push(`More findings of this record remain: call read_findings with ${j({ detail: paged, offset: r.next_offset })}, `
          + "and again with each reply's next_offset until a reply has none.");
      }
    }
    // T29 FO1 (T29-P1-C1009), Line B B1a (T29-P1-C1090): each how text and decision evidence item goes out once per
    // session, keyed by its index in the check's table, and a finding names them by that key; the tables go before
    // the records that name them. One the session had is named only: read_findings texts sends it again.
    const keyed = (t) => (t && typeof t === "object" && !Array.isArray(t) && Object.keys(t).length ? t : null);
    if (keyed(r.hows)) out.push(`hows (a finding's how_id is its key here): ${j(r.hows)}`);
    if (keyed(r.decision_evidence)) {
      out.push(`decision_evidence (a decision's evidence numbers are its keys here): ${j(r.decision_evidence)}`);
    }
    // T29-P5-C205 med 2: core names what this reply refers to but does not carry (texts_earlier); this passes it on
    const te = r.texts_earlier && typeof r.texts_earlier === "object" && !Array.isArray(r.texts_earlier) ? r.texts_earlier : null;
    const earlier = Object.fromEntries(["practices", "decision_evidence", "hows"]
      .filter((k) => Array.isArray(te?.[k]) && te[k].length).map((k) => [k, te[k]]));
    if (Object.keys(earlier).length) {
      out.push(`texts_earlier (sent earlier this session, not repeated here; read_findings texts sends any again): ${j(earlier)}`);
    }
    for (const block of Array.isArray(r.practices) ? r.practices : []) {
      out.push("");
      out.push(`practice ${block.practice_id}: ${j({ title: block.title, answer_codes: block.answer_codes, guidance: block.guidance, reference: block.reference })}`);
      for (const rec of Array.isArray(block.records) ? block.records : []) out.push(j(rec));
    }
    out.push("");
    if (Array.isArray(r.not_read) && r.not_read.length) out.push(`not_read (no room in this reply; read them next): ${j(r.not_read)}`);
    if (Array.isArray(r.unknown) && r.unknown.length) out.push(`unknown (not records of this check): ${j(r.unknown)}`);
    // T29 FO1 (T29-P3-C1714): ids past the reply's id room were neither read nor listed, only counted
    if (Number.isInteger(r.not_listed) && r.not_listed > 0) {
      out.push(`not_listed: ${r.not_listed} of the ids sent, from the end, were not read or listed (no room); send them again in a smaller read`);
    }
    out.push(`unanswered_ids: ${j(r.unanswered_ids ?? [])}`);
  } else if (r.op === "answer") {
    const refused = Array.isArray(r.refused) ? r.refused : [];
    out.push(`answered: ${r.answered}, refused: ${refused.length}`);
    // T29 GA1: a refused group member is named by its id too, and covered lists the group members kept
    for (const x of refused) out.push(`refused answers[${x.i}]${typeof x.id === "string" ? ` ${x.id}` : ""}: ${x.reason}${x.do ? `. ${x.do}` : ""}`);
    if (Array.isArray(r.covered) && r.covered.length) out.push(`covered: ${j(r.covered)}`);
    // T29 Line B, B2b r2 (T29-P5-C232 med 1): how many of its practice's records each practice answer covered; a
    // record that needs a look is never covered. An entry not in shape is left out, never read as covered.
    const n = (v) => Number.isInteger(v) && v >= 0;
    for (const c of Array.isArray(r.practice_cover) ? r.practice_cover : []) {
      if (typeof c?.practice !== "string" || !n(c.covered) || !n(c.records) || c.covered > c.records) continue;
      const left = c.records - c.covered;
      out.push(left ? `practice ${c.practice}: this answer covers ${c.covered} of its ${c.records} records; `
        + (left === 1 ? "the other 1 needs a look, and its own answer by id." : `the other ${left} need a look, and each needs its own answer by id.`)
        : `practice ${c.practice}: this answer covers ${c.records === 1 ? "its one record" : `all ${c.records} of its records`}.`);
    }
  } else if (r.op === "fan_out") {   // T29 FO1 (C1009): the coordinator's plan, status, look nonce or merge
    if (Array.isArray(r.slices)) {
      out.push(`slices: ${r.slices.length} of ${r.slices_total}`);
      for (const s of r.slices) out.push(j(s));
      if (Number.isInteger(r.next_offset)) out.push(`next_offset: ${r.next_offset}`);
    }
    // T29 FO2: l and digits is a look batch outside fan-out; its subagent sends this slice with each call
    if (typeof r.nonce === "string") {
      out.push(/^l/.test(r.slice ?? "") ? `look batch ${r.slice}: send slice ${j({ id: r.slice, nonce: r.nonce })} with each call of its subagent`
        : `look nonce for slice ${r.slice}: ${r.nonce}`);
    }
    if (Number.isInteger(r.answered)) out.push(`merged answers: ${r.answered}`);
    for (const c of Array.isArray(r.concerns) ? r.concerns : []) out.push(`concern: ${j(c)}`);
  }
  if (r.ledger) out.push(`ledger: ${j(r.ledger)}`);
  const waits = waitingLine(r.ledger);
  if (waits) out.push(waits);
  if (r.session) out.push(`session: ${r.session}`);
  if (r.next_step) out.push(`next_step: ${r.next_step}`);
  if (Array.isArray(r.local_notes) && r.local_notes.length) out.push(`local_notes: ${r.local_notes.join(" ")}`);
  return out.join("\n");
}

/* An error answer (local or the evaluator's) as an isError result: the next step first, then the error as JSON. */
/* T29 H4 (P2 C1072 low 1): the items the CLI refused itself (splitItems), named when the call fails anyway, so each
 * bad item is known on the first try. */
function refusedHere(split) {
  const named = ["decisions", "verdicts", "concerns"].flatMap((part) => (split?.refused?.[part] ?? []).map((x) => {
    const field = typeof x?.at === "string" ? x.at.split("/").slice(3).join(".") : "";
    return `${part}[${x?.i}]${field ? `.${field}` : ""} (${x?.reason})`;
  }));
  return named.length ? ` Also refused on this computer, never sent: ${named.join(", ")}.` : "";
}
export function errorResult(response, split = null) {
  const extra = response.top_up_url ? ` Top up: ${response.top_up_url}` : "";
  return toolError(`${response.next_step ?? "The call failed."}${extra}${refusedHere(split)}\n\n${JSON.stringify(response)}`);
}

/* Progress for one call, as a percentage with a message, sent at most every PROGRESS_MS (phase changes always go). */
const PROGRESS_MS = 500;
const PHASES = { start: [0, "Starting"], platform: [2, "Reading platform settings"], catalog: [5, "Reading the database catalog"],
  walk: [10, "Listing project files"], rules: [15, "Scanning files"], secrets: [80, "Scanning for secrets"],
  build: [85, "Building the fact document"], send: [90, "Sending facts to the evaluator"], done: [100, "Done"] };
function progressSender(ctx) {
  const token = ctx?.mcpReq?._meta?.progressToken;
  if (token === undefined || typeof ctx.mcpReq.notify !== "function") return null;
  let last = -1, lastAt = 0, lastPhase = null;
  return (event) => {
    const [base, label] = PHASES[event.phase] ?? [null, null];
    if (base === null) return;
    let progress = base, message = label;
    if (event.phase === "rules" && event.total > 0) {
      progress = 15 + Math.floor((65 * Math.min(event.done, event.total)) / event.total);
      message = `Scanning files: ${event.done} of ${event.total}`;
    }
    if (event.root !== undefined && event.roots > 1) message += ` (root ${event.root + 1} of ${event.roots})`;
    const now = Date.now();
    if (progress <= last) return;
    if (event.phase === lastPhase && now - lastAt < PROGRESS_MS && progress !== 100) return;
    last = progress; lastAt = now; lastPhase = event.phase;
    ctx.mcpReq.notify({ method: "notifications/progress", params: { progressToken: token, progress, total: 100, message } }).catch(() => {});
  };
}

/* Run the inspector over stdin and stdout until the client closes the connection.
 * `root`: the fallback project root (the git root of the working directory, or null).
 * `runCheck`, `rootsTimeoutMs`: the handler and the roots/list timeout, replaceable for tests.
 * Resolves when the connection closes. */
/* The one yes-or-no field the fix confirmation asks for, and the answer when the person says no. Cursor
 * closes the question after about 60 s and can hide it in a collapsed tool row, so a no may be a question the person
 * never saw; the answer says to call again then. */
const FIX_CONFIRM_KEY = "confirm_fix";
const FIX_CONFIRM_SCHEMA = Object.freeze({ type: "object", properties: { apply: { type: "boolean", title: "Make the changes" } }, required: ["apply"] });
function fixDeclined(args) {
  return {
    goal: "fix", status: "done", ...(typeof args.session === "string" ? { session: args.session } : {}),
    headline: "The person did not approve fixes.", findings: [], charged_units: 0,
    next_step: "Show the person the findings; ask again only if they ask for fixes or say they missed the question.",
    confirmed_by: "person", local_notes: [
      "Nothing was sent to the evaluator and nothing was charged.",
      "If you missed the question, call again: ask for the fixes, and the question comes back.",
    ],
  };
}
/* T29 CN9: the question was never answered (cancelled, or the host could not show it, as in claude -p where no one
 * can answer a dialog). No person approved or refused, so confirmed_by is no_one, never person. */
function fixUnanswered(args) {
  return {
    ...fixDeclined(args),
    headline: "No one could be asked about fixes: the question was not answered, so no fixes were given.",
    // T29 CN9b: no one saw the question, so no "if you missed the question, call again" note: in claude -p that is a loop
    next_step: "Ask the person in chat whether they want fixes, and call fix again only if they say yes, from a session "
      + "where they can answer the question.",
    confirmed_by: "no_one",
    local_notes: ["Nothing was sent to the evaluator and nothing was charged."],
  };
}

export async function startServer({
  stdin = process.stdin, stdout = process.stdout, root = null,
  runCheck = defaultRunCheck, rootsTimeoutMs = ROOTS_TIMEOUT_MS, home = homedir(),
  projectRoot = null,
  // T29 H16: the environment mark of a project root, read before the fix question (replaceable for tests)
  markFor = (dir) => environmentFor({ configDir: configDirFor({}), root: dir }),
} = {}) {
  let fallback = null;
  if (root) { try { fallback = realpathSync(root); } catch { fallback = null; } }
  // The explicit project root (CUSTOSA_PROJECT_ROOT or --root): realpathed; one that doesn't exist is refused at call time.
  let override = null;
  if (projectRoot) {
    try { override = isAbsolute(projectRoot) && statSync(projectRoot).isDirectory() ? realpathSync(projectRoot) : { missing: projectRoot }; }
    catch { override = { missing: projectRoot }; }
  }

  // Setup is paid once per process, not once per call: the rule bundle is parsed in a thread from launch (its cache is
  // the process's, keyed by the manifest, so a synced bundle is parsed again on the next call), and the rule workers
  // a call starts stay warm for the next one (WarmPool: at most MAX_WORKERS idle, stopped after WARM_IDLE_MS).
  // The pool also keeps each file's rule matches in memory, so the next check runs the rules only on files that changed (MatchCache).
  // Only for the real handler: a test's stub never runs rules.
  const warm = runCheck === defaultRunCheck ? new WarmPool() : null;
  // each session's report link, from its done check, for the fix question in that session. The newest
  // REPORT_LINKS_KEPT only: a session past them asks with "in this chat".
  const reportLinks = new Map();
  // T29 H16: the yeses to fixes, each for one session and the project root it was given for (T29-P3-C1452 low 1: the
  // model picks the session, so a yes never carries to another project); it covers every later fix call of that
  // session on that root. The REPORT_LINKS_KEPT most recently used only (low 2): an older one asks once more.
  const consents = new Set();
  // T29 CL8: the roots of the last check_schema or record call, for guidance and get_result
  let lastRoots = null;
  if (warm) preloadRuleset();

  // One root the person or the working directory chose: used, unless it is the disk, the home folder or a folder of
  // projects .
  async function singleRoot(dir) {
    const why = await projectRootProblem(dir, { home });
    return why ? { kind: "refused", message: why.message } : { kind: "ready", roots: [dir] };
  }

  // The client's roots list, judged entry by entry. Roots refused beside allowed ones are named in every response's
  // local notes, never dropped silently.
  async function judgeRoots(list) {
    if (!Array.isArray(list)) return { kind: "refused", message: ROOTS_UNREADABLE_MESSAGE };
    const judged = await Promise.all(rootsFromHost(list).map(async (r) => [r, await projectRootProblem(r, { home })]));
    const allowed = judged.filter(([, p]) => !p).map(([r]) => r);
    const refused = judged.filter(([, p]) => p);
    if (allowed.length) return { kind: "ready", roots: allowed, refused: refused.map(([r, p]) => ({ root: r, code: p.code })) };
    return { kind: "refused", message: refused.length ? refused[0][1].message : UNUSABLE_ROOTS_MESSAGE };
  }

  // The client's capabilities and name for one request: from its _meta envelope on 2026-07-28, from initialize before.
  const clientOf = (server, ctx) => (ctx.mcpReq.envelope
    ? { capabilities: ctx.mcpReq.envelope[CLIENT_CAPABILITIES_META_KEY], info: ctx.mcpReq.envelope[CLIENT_INFO_META_KEY] }
    : { capabilities: server.getClientCapabilities(), info: server.getClientVersion() });

  // The roots for one check_schema call: ready, refused, or (2026-07-28) an input_required result asking for them.
  async function rootsFor(server, ctx) {
    if (override) return typeof override === "object" ? { kind: "refused", message: overrideMissingMessage(override.missing) } : singleRoot(override);
    if (!clientOf(server, ctx).capabilities?.roots) return fallback ? singleRoot(fallback) : { kind: "refused", message: NO_ROOT_MESSAGE };
    if (ctx.mcpReq.envelope) { // 2026-07-28: no server requests; ask in the result, read the retry's inputResponses
      const answer = inputResponse(ctx.mcpReq.inputResponses, "roots");
      if (answer.kind === "roots") return judgeRoots(answer.roots);
      if (ctx.mcpReq.inputResponses !== undefined) return { kind: "refused", message: ROOTS_UNREADABLE_MESSAGE };
      return { kind: "ask", result: inputRequired({ inputRequests: { roots: inputRequired.listRoots() } }) };
    }
    try {
      const result = await server.request({ method: "roots/list" }, RAW_RESULT, { timeout: rootsTimeoutMs, signal: ctx.mcpReq.signal });
      return judgeRoots(result?.roots);
    } catch (error) {
      if (ctx.mcpReq.signal?.aborted) throw error;
      log(`roots/list failed: ${error.message}`);
      return { kind: "refused", message: ROOTS_UNREADABLE_MESSAGE };
    }
  }

  /* T29 H16, one consent (owner 12-11): before any fixes are given, the person says yes once in their own editor.
   * The first check_schema goal fix of a session asks with elicitation/create when the host declared the capability,
   * before any evaluator call; yes goes on (confirmed_by: person) and covers the session's later fix calls with no
   * further question; anything else ends the call with nothing sent or charged: a no says the person did not approve,
   * a cancel or a failed question says no one could be asked (confirmed_by: no_one). A host without it goes on under the
   * instructions (confirmed_by: instructions). The question is offered only on an entry marked development (CL3): on
   * any other mark there is none (null), and the tool refuses the fix naming the mark. The question names no count
   * and no table, column or file. T29 H16b (T29-P3-C1459 low): a fix with include_other_roots sends other roots, each
   * held to its own mark (CL3), so its question is asked from inside the tool (ctx.confirm), only after every root it
   * would send passed that test: a root off development refuses the call with no question. */
  async function confirmFix(server, ctx, args, roots, reportLink = null) {
    const root = roots[0] ?? null;
    const key = typeof args.session === "string" ? JSON.stringify([args.session, root]) : null;
    const keep = () => { // most recently used last; past the cap the least recently used goes
      consents.delete(key);
      consents.add(key);
      if (consents.size > REPORT_LINKS_KEPT) consents.delete(consents.values().next().value);
    };
    if (key && consents.has(key)) {
      // The mark is read on every fix call: on a mark other than development the yes is dropped and there is no
      // question (null); the tool refuses the fix naming the mark.
      if (fixMark(markFor(root)?.environment) !== "development") { consents.delete(key); return null; }
      keep();
      return { kind: "person" };
    }
    if (!clientOf(server, ctx).capabilities?.elicitation) return { kind: "instructions" };
    if (fixMark(markFor(root)?.environment) !== "development") return null;
    // No count of findings; the report, then one question. The account page link from the
    // session's check when there is one; else the report is here, in the chat.
    const where = reportLink ? `: ${reportLink}` : " in this chat";
    const ask = { message: `Your PHI Schema Check report is ready${where}. Do you want to make changes to solve these problems? `
      + "On yes, each fix is made in your code and local development database and then verified, with no further question.", requestedSchema: FIX_CONFIRM_SCHEMA };
    const yes = () => {
      if (key) keep();
      return { kind: "person" };
    };
    // T29 CN9 and CN9b: only decline, or accept with apply false, is the person's no; accept with apply true is a yes.
    // Cancel, an accept with no boolean apply, or any other answer is no answer (confirmed_by no_one).
    const answered = (action, content) => {
      if (action === "decline") return { kind: "declined" };
      if (action === "accept" && typeof content?.apply === "boolean") return content.apply ? yes() : { kind: "declined" };
      return { kind: "unanswered" };
    };
    if (ctx.mcpReq.envelope) { // 2026-07-28: ask in the result, read the retry's answer
      const answer = inputResponse(ctx.mcpReq.inputResponses, FIX_CONFIRM_KEY);
      return answer.kind === "elicit" ? answered(answer.action, answer.content) : { kind: "ask", request: inputRequired.elicit(ask) };
    }
    try {
      const result = await server.elicitInput(ask, { signal: ctx.mcpReq.signal });
      return answered(result?.action, result?.content);
    } catch (error) {
      if (ctx.mcpReq.signal?.aborted) throw error;
      log(`elicitation/create failed: ${error.message}`);
      return { kind: "unanswered" }; // no answer is no approval, and no one's no
    }
  }

  async function callTool(server, request, ctx) {
    const tool = request.params.name;
    if (!VALIDATORS.has(tool)) throw new ProtocolError(ProtocolErrorCode.InvalidParams, asLabel(tool) ? `Unknown tool "${tool}".` : "An unknown tool. Use a name from tools/list.");
    // T29 H4: a bad verdict or concern is taken out here and refused alone (splitItems); the rest go on
    const split = splitItems(tool, request.params.arguments ?? {}); // the SDK answers -32602 to arguments that aren't an object
    const given = split.args;
    const problem = argumentProblem(tool, given);
    if (problem) return toolError(`${tool}: ${problem}${/ instead\.$|again\.$/.test(problem) ? "" : ` Fix the arguments and call ${tool} again.`}${refusedHere(split)}`);
    // T29-P1-C641: record is a check with the session and its rows; it reads the project as check_schema does.
    const args = tool === RECORD_NAME ? { goal: "check", ...(given.session === undefined ? {} : { session: given.session }), rows: given.rows, ...(given.report === undefined ? {} : { report: given.report }) }
      : FINDINGS_NAMES.includes(tool) ? findingsArgs(tool, given) : given;
    // Only check_schema and record read the project; guidance and get_result need no roots. Only a fix asks the person first.
    let now = { roots: [], refused: [] };
    let confirmed = null;
    let confirm = null; // T29 H16b: the question asked by the tool once every root to be sent passed its mark
    // The answer that ends a fix call before anything is sent: the question in the result (2026-07-28), a no, or no
    // answer (T29 CN9).
    const stopped = (c) => {
      // 2026-07-28: a retry carries only the round's answers, so a retry that gave the roots is asked them again with
      // the confirmation.
      if (c?.kind === "ask") {
        const askRoots = ctx.mcpReq.inputResponses !== undefined && !override && clientOf(server, ctx).capabilities?.roots;
        return inputRequired({ inputRequests: { ...(askRoots ? { roots: inputRequired.listRoots() } : {}), [FIX_CONFIRM_KEY]: c.request } });
      }
      if (c?.kind === "declined" || c?.kind === "unanswered") {
        const declined = c.kind === "declined" ? fixDeclined(args) : fixUnanswered(args);
        return { content: [{ type: "text", text: `${declined.headline} ${declined.local_notes.join(" ")}\n\nNext: ${declined.next_step}` }], structuredContent: declined };
      }
      return null;
    };
    // T29 CL8: guidance and get_result take the last check's roots, for the root's last session and its kept maps; a
    // get_result or guidance without a session, before any check in this process, asks for them as a check does
    // (T29-P3-C1442 low 3: so either takes the file's last session after a restart). The findings tools always take
    // the roots, so their session is checked against the project's own (T29-P3-C1559 low 1).
    if (tool !== NAME && tool !== RECORD_NAME) {
      if (lastRoots) now = { roots: [...lastRoots], refused: [] };
      else if (((tool === RESULT_NAME || tool === GUIDANCE_NAME) && given.session === undefined) || FINDINGS_NAMES.includes(tool)) {
        const found = await rootsFor(server, ctx);
        if (found.kind === "ask") return found.result;
        if (found.kind === "ready") now = { roots: found.roots, refused: [] };
        // answer_findings writes, so with no project root it is refused as a check is (T29-P3-C1568 low)
        else if (found.kind === "refused" && tool === ANSWER_NAME) { log(found.message); return toolError(found.message); }
      }
    }
    if (tool === NAME || tool === RECORD_NAME) {
      // The question waits for the project (its entry's mark decides whether there is one, T29 H16), in both eras.
      now = await rootsFor(server, ctx);
      if (now.kind === "ask") return now.result;
      if (now.kind === "refused") { log(now.message); return toolError(now.message); }
      lastRoots = [...now.roots];
      const ask = () => confirmFix(server, ctx, args, now.roots, reportLinks.get(args.session) ?? null);
      if (args.goal === "fix" && sendsOtherRoots(args)) {
        confirm = async () => { confirmed = await ask(); return stopped(confirmed); };
      } else if (args.goal === "fix") {
        confirmed = await ask();
        const stop = stopped(confirmed);
        if (stop) return stop;
      }
    }
    const signal = ctx.mcpReq.signal;
    const progress = progressSender(ctx);
    const client = clientOf(server, ctx).info?.name;
    try {
      const raw = await runCheck(args, { roots: [...now.roots], refused: [...(now.refused ?? [])], log, signal,
        progress: progress ?? undefined, client, ...(warm ? { warm } : {}), ...(confirm ? { confirm } : {}) });
      if (raw && raw[CONFIRM_STOPPED]) return raw[CONFIRM_STOPPED];
      const response = withItemsRefused(raw, split);
      if (response && typeof response.error === "string") return errorResult(response, split);
      if (confirmed && response && typeof response === "object") response.confirmed_by = confirmed.kind; // local, never sent
      for (const r of Array.isArray(response?.results) ? response.results.map((x) => x?.response) : [response]) {
        const link = reportLinkOf(r);
        if (!link || typeof r.session !== "string") continue;
        reportLinks.delete(r.session);
        reportLinks.set(r.session, link);
        if (reportLinks.size > REPORT_LINKS_KEPT) reportLinks.delete(reportLinks.keys().next().value);
      }
      progress?.({ phase: "done" });
      // T29 findings DB: one text block, never structuredContent (a client that gets both may show only one)
      if (FINDINGS_NAMES.includes(tool)) return { content: [{ type: "text", text: findingsText(response) }] };
      const full = !STRUCTURED_CLIENTS.includes(client);
      // T29 H9: a client that shows only structuredContent gets the summary there, first; the response is otherwise as sent
      const structured = full || !response || typeof response !== "object" ? response : { summary: summaryText(response), ...response };
      return { content: [{ type: "text", text: textFor(response, { full }) }], structuredContent: structured };
    } catch (error) {
      if (signal?.aborted) throw new ProtocolError(ProtocolErrorCode.InternalError, `${tool} was cancelled.`); // never sent: the SDK drops answers to cancelled requests
      log(`${tool} failed: ${error.stack || error.message}`);
      return toolError(`${tool}: the local inspector failed. Run the call again; if it fails again, tell the person.`);
    }
  }

  // One server per era serveStdio settles on (a server/discover probe followed by initialize builds two): cheap, and
  // everything that lasts the process (roots settings, the warm pool) lives out here.
  const makeServer = () => {
    const server = new Server({ name: "custosa-inspector", title: "PHI Schema Check", version: VERSION },
      { capabilities: { tools: {} }, instructions: INSTRUCTIONS });
    server.setRequestHandler("tools/list", async () => toolsListResult());
    server.setRequestHandler("tools/call", (request, ctx) => callTool(server, request, ctx));
    return server;
  };

  const guard = guardStdout(stdout);
  const transport = new InspectorStdioTransport(stdin, guard.stream);
  const handle = serveStdio(makeServer, { transport, onerror: (error) => log(error.message) });
  try {
    await transport.closed;
  } finally {
    warm?.drop();
    await handle.close().catch(() => {});
    guard.restore();
  }
}
