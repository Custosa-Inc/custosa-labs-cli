/* The dated report (T29 narrow plan build 3, T29-P1-C590, plan T29-P2-C813): one Markdown file a security reviewer can
 * read, written on this computer after a check or verify the person asked a report of, never in CI.
 * T29 CF4: a run that is not done gets one too, headed "Not finished", with the practices still owed a review. A report
 * that only a finished run gets says nothing when the assistant stops early. It is no baseline: no last.json, and no
 * "What changed since the last run". Every report lists the lines still open.
 *
 * It holds the record as the evaluator keeps it: every practice that applies and its line (readiness.by_practice, an
 * unread practice kept as unread), each result line with who settled it (result.settled, the build 1 keys), the
 * unknowns as unknown, the dated reference text of each practice, and the run's ruleset, registry and date.
 * Nothing from the project's data: it prints only enumerated fields, Custosa's own text and the names a result
 * carries. A name the value screen holds (ids.mjs holdsRecordValue) is withheld, never printed, and so is a line of
 * prose with any value shape but a date (valueshape.mjs recordValueSpans; Custosa's own text carries dates).
 *
 * collectRecord(read, answer) -> record | {why} | null
 *   `read(select)` is a free get_result read of a named list in the session's stored result, its ranges followed
 *   (tool.mjs readList): -> every entry, or null when a read failed. Reads readiness.by_practice, then core's list
 *   export: every match with its detail, and its reference on each practice's first line (T29-P3-C889 med 1: a read
 *   per state and per line met the request limit on 10 of 11 corpus apps). null when any read failed, and {why} when
 *   the export doesn't hold every line the index counts (an evaluator without it), so a report is never written from
 *   half a record. With answers no second look agreed with (records.look_pending), the list look_pending names them.
 * renderReport(record, { now, previous, names }) -> string     the Markdown. `previous`: readLast's answer, for the part
 *   "What changed since the last run" (T29 build 3 slice 3). `names`: the run's catalog names sent hashed (u_<16 hex>
 *   -> name, catalogfacts.mjs; CN12): each hashed name is shown as "<name> (u_<16 hex>)" once its text has passed
 *   the screen, unless the name itself is one the screen holds or looks like a secret (handlernames.mjs localName).
 *   The names stay in the report on this computer; last.json keeps the ids as sent.
 * snapshotOf(record, now) -> the run as last.json keeps it: ruleset, registry, dates, each practice's state, and each
 *   line's practice, state and who settled it, by object id. Ids and enums only; an id the value screen holds is left out.
 * readLast(root) -> {status: "missing" | "unreadable" | "ok", last?}    never through a symlink.
 * writeReport(root, text, { now, last }) -> {written, file?, path?}
 *   T29 CL9 (T29-P1-C845): written only when the person asked (check_schema's report), and never in the project: the
 *   assistant's own search read stale reports back from there. reports/custosa-report-<UTC stamp>.md and latest.md in
 *   the project's state folder (localstate.mjs: $XDG_STATE_HOME/custosa/<project hash>), each written whole through a
 *   temp file and a rename, never through a symlink, mode 0600. Every dated report asked for is kept: no cap. Then
 *   last.json (`last`, snapshotOf), the same way, only once the report is written.
 * moveOldLocal(root, {env}) -> what an earlier version kept in <root>/.custosa/local (concern texts, withheld notes,
 *   reports and last.json) moved into the state folder, nothing lost: run by each evaluation. Never a file git tracks,
 *   and nothing in CI (T29 CL9 r2). */
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { holdsRecordValue } from "./ids.mjs";
import { PRACTICE_ID as PRACTICE_ID_PATTERN } from "./contracts.mjs";
import { localName, withLocalNames } from "./handlernames.mjs";
import { recordValueSpans } from "./valueshape.mjs";
import { isLink } from "./state.mjs";
import { moveOldConcerns } from "./concerns.mjs";
import { moveOldWithheld } from "./withheld.mjs";
import { clearOldLocal, dropOldIfEmpty, forgetOldLocal, existsQuiet, localDirOf, makeLocalDir, moveOldFile, oldCleared, oldLocalOf, writeWhole } from "./localstate.mjs";
import { VERSION } from "../version.mjs";

export const REPORTS_DIR = "reports";
export const LATEST = "latest.md";
export const LAST = "last.json";
const LAST_MAX_BYTES = 8 * 1024 * 1024;
const CHANGES_SHOWN = 200; // lines per list in the report at most; the rest are counted
const STATES = ["fail", "needs_review", "unknown", "error", "pass", "not_applicable"];
const PRACTICE_ORDER = ["fail", "open", "unread", "pass", "not_applicable"];
export const SETTLED_WORDS = Object.freeze({
  tool_read: "Custosa's own reading",
  assistant_found: "found by the assistant",
  assistant_reviewed: "reviewed by the assistant, nothing found (not a pass)",
  assistant_decided: "the assistant's verdict",
  person_decided: "decided by a person",
  open: "open, nothing settled it yet",
});
const ANSWERED_WORDS = Object.freeze({ ok: "ok", not_applicable: "not applicable", nothing_found: "nothing found" });
const NOT_STATED = "not stated by this evaluator";
const WITHHELD = "(withheld: it looks like a value)";
const STAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/;
const REPORT_NAME = /^custosa-report-\d{8}T\d{6}Z(-\d+)?\.md$/;

export const REPORT_NOTES = Object.freeze({
  written: "report_written: the dated report of this run is {path} (latest.md beside it holds the same). It stays on this computer, outside the project.",
  unread: " Tell the person this, word for word: \"{said}\"",
  unfinished: "report_written_unfinished: this run is not finished: {left}. Its report so far is {path} (latest.md beside it holds the same) and lists them. It stays on this computer, outside the project. Finish the run and ask for the report again. If you stop here instead, tell the person this, word for word: \"{said}\"",
  not_written: "report_not_written: the dated report of this run was not written ({why}). The result itself is unchanged.",
});

/* One line of text for Markdown: no line breaks, no table bars, no backticks; a value-like text is withheld. `known`:
 * the line's own ids and names, masked before the screen, so a finding id (practice@object, which reads like an
 * email) never holds back Custosa's text that names it; each of them is screened on its own where it is printed. */
let shownNames = null; // renderReport's names, for the length of one render (it never awaits)
function plain(text, known = []) {
  if (text === null || text === undefined) return "";
  const t = String(text).replace(/[\r\n\u2028\u2029]+/g, " ").replace(/[|`]/g, "'").trim();
  let masked = t;
  for (const k of [...known].filter((x) => typeof x === "string" && x.length > 2).sort((a, b) => b.length - a.length)) masked = masked.split(k).join("x");
  // Custosa's prose carries dates of its own (a vendor's change date, a review date), so a date alone holds nothing
  // back here; every other value shape does. A name is screened whole where it is printed (code).
  return recordValueSpans(masked).some((x) => x.label !== "date_with_name") ? WITHHELD : namedInSpans(t);
}
/* CN12b (P3 T29-P3-C1469 low 1): a local name in plain text goes in a code span, "`<name> (u_<16 hex>)`", so a name
 * like "<img src=...>" or "[text](url)" is never live Markdown or HTML in a preview. A name never holds a backtick
 * (handlernames.mjs ONE_LINE), so it can't end the span. Quotes plain() left where core wrote backticks around the hash
 * are dropped for the span. */
const QUOTED_HASH = /('?)(?<![0-9A-Za-z_])(u_[0-9a-f]{16})(?![0-9A-Za-z_])('?)/g;
function namedInSpans(t) {
  if (!shownNames) return t;
  return t.replace(QUOTED_HASH, (whole, open, hash, close) => {
    const name = localName(shownNames, hash);
    if (name === null) return whole;
    const span = `\`${name} (${hash})\``;
    return open && close ? span : `${open}${span}${close}`;
  });
}
/* A name in backticks (a table, a path, an object id), or withheld. A finding id is screened by its object part:
 * the practice id before the @ is Custosa's. A local name lands inside this same span (CN12b). */
function code(text) {
  const t = String(text ?? "").replace(/[\r\n\u2028\u2029`]+/g, " ").trim();
  if (!t) return "";
  const at = t.indexOf("@");
  const screened = at > 0 && PRACTICE_ID.test(t.slice(0, at)) ? t.slice(at + 1) : t;
  return holdsRecordValue(screened) ? WITHHELD : `\`${withLocalNames(t, shownNames)}\``;
}
// T29-P1-C1029: core's practice id pattern (enums.json PRACTICE_ID_PATTERN), once a {0,119} copy here.
const PRACTICE_ID = new RegExp(PRACTICE_ID_PATTERN, "u");
const url = (u) => (typeof u === "string" && /^https:\/\/[^\s<>()]+$/.test(u) ? u : null);

export async function collectRecord(read, answer) {
  if (!answer || typeof answer !== "object" || typeof answer.session !== "string") return null;
  const practices = await read({ list: "readiness.by_practice" });
  if (!practices) return null;
  const byState = answer.index?.result_counts?.by_state ?? {};
  const counted = STATES.reduce((n, s) => n + (Number.isInteger(byState[s]) && byState[s] > 0 ? byState[s] : 0), 0);
  const lines = await read({ list: "export" });
  if (!lines) return null;
  if (lines.length !== counted || !lines.every((r) => r && typeof r === "object" && r.detail && typeof r.detail === "object")) {
    return { why: "this evaluator does not give the whole record in one list" };
  }
  // T29-P2-C1934 low 1: a range that answered another range's lines keeps the count, so each finding must come once
  if (new Set(lines.map((r) => r.finding)).size !== lines.length || !lines.every((r) => typeof r.finding === "string")) {
    return { why: "the evaluator gave a line of the record more than once" };
  }
  const results = [];
  const references = new Map();
  for (const { reference, ...line } of lines) {
    results.push(line);
    if (line.practice_id && reference && typeof reference === "object" && !references.has(line.practice_id)) references.set(line.practice_id, reference);
  }
  // T29 FO2: the answers that wait on a second look, by name, only when the ledger counts some
  const waits = lookPending(answer);
  const waiting = waits ? await read({ list: "look_pending" }) : [];
  if (!waiting) return null;
  if (waiting.length !== waits || new Set(waiting.map((x) => x?.id)).size !== waits
    || !waiting.every((x) => typeof x?.id === "string" && Object.hasOwn(ANSWERED_WORDS, x.outcome))) {
    return { why: "this evaluator does not name each answer that has no second look" };
  }
  return { answer, practices, results, references, waiting };
}

/* T29 CF4: the practices core's index lines say still owe the assistant an answer or a row (result_store
 * practice_lines), or null when the answer carries no lines: then which were reviewed is not known, and never assumed. */
export function owedPractices(answer) {
  const lines = answer?.index?.practices;
  if (!lines || typeof lines !== "object" || Array.isArray(lines)) return null;
  return Object.keys(lines).filter((id) => /; (?:question|row) owed(?:;|$)/.test(String(lines[id]))).sort();
}

export const isFinished = (answer) => answer?.status === "done";

/* The questions core still asks, one entry per practice and question id with how many: index.questions, or its
 * grouped form when the answer keeps only counts (result_store _group_questions). null when neither is there. */
export function openQuestions(answer) {
  const ix = answer?.index ?? {};
  const lists = [answer?.questions, ix.questions, ix.questions_grouped].filter(Array.isArray);
  if (!lists.length) return null;
  const whole = Array.isArray(answer?.questions) ? answer.questions : [...(ix.questions ?? []), ...(ix.questions_grouped ?? [])];
  const by = new Map();
  for (const q of whole) {
    const key = JSON.stringify([q?.practice_id ?? null, q?.question_id ?? null]);
    by.set(key, (by.get(key) ?? 0) + (Number.isInteger(q?.count) ? q.count : 1));
  }
  return [...by].map(([key, count]) => { const [practice_id, question_id] = JSON.parse(key); return { practice_id, question_id, count }; });
}

/* T29 FO2 (T29-P1-C1195): how many answers wait on a second look (the ledger's look_pending). */
function lookPending(answer) {
  const n = answer?.records?.look_pending;
  return Number.isInteger(n) && n > 0 ? n : 0;
}

export function leftText(answer) {
  const owed = owedPractices(answer);
  const asked = openQuestions(answer);
  const n = (asked ?? []).reduce((sum, q) => sum + q.count, 0);
  const parts = [];
  if (owed === null) parts.push("which practices were reviewed is not stated by this evaluator");
  else if (owed.length) {
    const unchecked = owed.filter((id) => /; row owed(?:;|$)/.test(String(answer.index.practices[id]))).length;   // T29 CF10
    parts.push(`${owed.length} ${owed.length === 1 ? "practice still needs" : "practices still need"} a review`
      + (unchecked ? ` (${unchecked} with no check of the code recorded)` : ""));
  }
  if (asked === null) parts.push("whether questions are open is not stated by this evaluator");
  else if (n) parts.push(`${n} ${n === 1 ? "question still needs" : "questions still need"} an answer`);
  const waits = lookPending(answer);
  if (waits) parts.push(`${waits} ${waits === 1 ? "answer has" : "answers have"} no second look`);
  return parts.length ? parts.join(", and ") : "every practice and question is answered, but the last check has not taken the answers";
}

/* T29 CF10 (T29-P1-C1210): what an unfinished run is, in the words the report starts with and the note gives for the
 * person, so a chat reply never claims more than the report. */
export const NOT_FINISHED = "Not finished.";
export const unfinishedText = (answer) => [`The run stopped before it was done: ${leftText(answer)}.`, unreadText(answer),
  "Don't read this as a full result."].filter(Boolean).join(" ");

/* T29 CF9 (T29-P1-C1210 item 4): the checklist lines the assistant had not read when the answer was made
 * (records.checklist_unread), as a sentence, or "" when it had read them all. Said on a finished run too. */
export function unreadText(answer) {
  const n = answer?.records?.checklist_unread;
  return Number.isInteger(n) && n > 0 ? `When the last check ran, ${n} ${n === 1 ? "line" : "lines"} of the checklist had not been read.` : "";
}

const OPEN_STATES = new Set(["needs_review", "unknown", "error"]);

/* T29 CF4: what this run leaves open, before the practices: on an unfinished run the practices nobody reviewed, and on
 * every run each result line still open, with who looked at it when the record says. Never cut: a short list would read as the whole of it. */
function openText(record) {
  const out = [];
  if (!isFinished(record.answer)) {
    out.push("", "## Not reviewed yet", "", `${leftText(record.answer)}. None of these is a pass.`);
    const owed = owedPractices(record.answer);
    if (owed?.length) out.push("", "Practices:", "", ...owed.map((id) => `- ${code(id)}`));
    const asked = openQuestions(record.answer);
    if (asked?.length) {
      out.push("", "Questions:", "", ...asked.map((q) => `- ${code(q.practice_id)}: ${code(q.question_id)}${q.count > 1 ? ` (${q.count})` : ""}`));
    }
  }
  // T29 FO2 (T29-P1-C1195 ruling 3): the answers no second look agreed with, on a finished run too. Never cut.
  const waiting = record.waiting ?? [];
  const waits = waiting.length;
  if (waits) {
    out.push("", "## Answered, but no second look", "", `${waits} ${waits === 1 ? "record was" : "records were"} answered by the assistant, with no second look: not a pass. `
      + `${waits === 1 ? "It still counts" : "Each still counts"} as unanswered.`,
      "", ...waiting.map((x) => `- ${code(x.id)}: answered ${ANSWERED_WORDS[x.outcome]} by the assistant, no second look, not a pass`));
  }
  const open = record.results.filter((r) => OPEN_STATES.has(r.state));
  out.push("", "## Still open", "", open.length
    ? `${open.length} ${open.length === 1 ? "result is" : "results are"} still open. An open result is not a pass.`
    : "No result is open.");
  if (open.length) {
    out.push("", ...open.map((r) => `- ${code(r.detail.object_id ?? r.finding)}: ${plain(r.state)}${r.detail.reason ? `; reason ${plain(r.detail.reason)}` : ""}${SETTLED_WORDS[r.detail.settled] ? `; ${SETTLED_WORDS[r.detail.settled]}` : ""}`));
  }
  return out;
}

function header(record, now) {
  const a = record.answer;
  const r = a.readiness ?? {};
  const env = r.environment && typeof r.environment === "object" ? `${plain(r.environment.value)} (from ${plain(r.environment.source)})` : "not stated";
  const out = [
    "# PHI Schema Check report",
    "",
    ...(!isFinished(a) ? [`**${NOT_FINISHED}** ${unfinishedText(a)}`, ""] : unreadText(a) ? [`**${unreadText(a)}**`, ""] : []),
    `- Checked: ${plain(r.checked_at ?? "not stated")}; written ${now.toISOString().slice(0, 19)}Z`,
    `- Goal: ${plain(a.goal)}`,
    `- Ruleset: ${code(a.ruleset_id)}; registry: ${code(a.registry_id)}`,
    `- Inspector ${plain(VERSION)}${a.evaluator_version ? `; evaluator ${plain(a.evaluator_version)}` : ""}`,
    `- Environment: ${env}`,
    `- Readiness: ${plain(r.state ?? "not stated")}; verified by Custosa: ${plain(r.verified_state ?? "not stated")}`,
    `- Score: ${plain(r.score_label ?? "not stated")}`,
    "",
    plain(a.headline),
    "",
    "The score is guidance, not an audit result. An unknown stays unknown here: a line Custosa could not read is never shown as a pass.",
  ];
  return out;
}

function settledTable(record) {
  const counts = record.answer.readiness?.breakdown?.settled_by;
  const out = ["", "## Who settled the lines", "", "| Who | Lines |", "| --- | --- |"];
  for (const [k, words] of Object.entries(SETTLED_WORDS)) out.push(`| ${words} | ${Number.isInteger(counts?.[k]) ? counts[k] : "not stated"} |`);
  return out;
}

// The contract's $defs/commit: a full object id, SHA-1 or SHA-256, lowercase.
const COMMIT_ID = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

/* One evidence item: source, id and location. A secret core names with a commit was found in git history
 * (T29-P1-C702), so the line names the commit and the location never reads as a place in today's file (T29-P1-C918
 * CN3, P5 C73 low 20). It never says the current file is clean: the inspector does not open an untracked or ignored
 * file (a .env committed, then untracked and ignored, is the usual case), nor a too-large, unreadable or time-cut one,
 * so the file on disk may still hold the secret (T29-P3-C1460 med 1). */
function evidenceText(e) {
  const base = [e?.source, e?.id, e?.location].filter(Boolean).map(code).join(" ");
  if (!base) return "";
  const commit = typeof e?.commit === "string" && COMMIT_ID.test(e.commit) ? e.commit : null;
  return commit ? `${base} (found in git history at commit ${code(commit)}, and the current file may still hold it)` : base;
}

function lineText(r) {
  const d = r.detail && typeof r.detail === "object" ? r.detail : r;
  const who = typeof d.settled === "string" ? (SETTLED_WORDS[d.settled] ?? NOT_STATED) : NOT_STATED;
  const parts = [`${code(d.object_id ?? r.finding)}: ${plain(d.state ?? r.state)}`, `grade ${plain(d.grade)}`, `settled: ${who}`];
  if (d.reason) parts.push(`reason ${plain(d.reason)}`);
  if (typeof d.decider_ref === "string") parts.push(`decided by role ${code(d.decider_ref)}`);
  if (d.assistant && typeof d.assistant === "object") parts.push(`the assistant said ${plain(d.assistant.state)} (${plain(d.assistant.reason)})`);
  const out = [`- ${parts.join("; ")}`];
  const objects = Array.isArray(d.objects) ? d.objects.map(code).filter(Boolean) : [];
  if (objects.length) out.push(`  - Objects: ${objects.join(", ")}`);
  const where = Array.isArray(d.evidence) ? d.evidence.map(evidenceText).filter(Boolean) : [];
  if (where.length) out.push(`  - Evidence: ${where.join("; ")}`);
  const known = [d.object_id, r.finding, r.object, ...(Array.isArray(d.objects) ? d.objects : [])];
  if (d.how) out.push(`  - How: ${plain(d.how, known.filter((k) => code(k) !== WITHHELD))}`);
  return out;
}

function referenceText(ref) {
  if (!ref) return ["- Reference: none sent for this practice."];
  const out = [];
  for (const s of Array.isArray(ref.sources) ? ref.sources : []) {
    const link = url(s?.url);
    out.push(`- Source: ${plain(s?.title)}${link ? ` <${link}>` : ""}${s?.checked ? `, checked ${plain(s.checked)}` : ""}`);
  }
  if (ref.review_by) out.push(`- Review by: ${plain(ref.review_by)}`);
  for (const v of Array.isArray(ref.vendors) ? ref.vendors : []) {
    out.push(`- Vendor ${plain(v?.service)}${v?.plan ? ` (${plain(v.plan)})` : ""}: BAA ${plain(v?.baa)}, checked ${plain(v?.checked_on)}. Reference only, not evidence that this app signed one.`);
  }
  for (const n of Array.isArray(ref.vendors_unlisted) ? ref.vendors_unlisted : []) out.push(`- Vendor ${plain(n)}: no registry entry.`);
  return out.length ? out : ["- Reference: none sent for this practice."];
}

const PRACTICE_STATES = new Set(PRACTICE_ORDER);
const LINE_STATES = new Set(STATES);
const SETTLED_KEYS = new Set(Object.keys(SETTLED_WORDS));

export function snapshotOf(record, now = new Date()) {
  const a = record.answer;
  const practices = {};
  for (const p of record.practices) if (PRACTICE_ID.test(p?.practice_id ?? "") && PRACTICE_STATES.has(p.state)) practices[p.practice_id] = p.state;
  const lines = {};
  for (const r of record.results) {
    const d = r?.detail && typeof r.detail === "object" ? r.detail : {};
    const id = d.object_id ?? r?.finding;
    const pid = d.practice_id ?? r?.practice_id;
    const state = d.state ?? r?.state;
    if (typeof id !== "string" || !id || code(id) === WITHHELD || !PRACTICE_ID.test(pid ?? "") || !LINE_STATES.has(state)) continue;
    lines[id] = { practice_id: pid, state, settled: SETTLED_KEYS.has(d.settled) ? d.settled : null };
  }
  const dated = (x) => (typeof x === "string" && /^[0-9TZ:.-]{8,40}$/.test(x) ? x : null);
  return { version: 1, ruleset_id: typeof a.ruleset_id === "string" ? a.ruleset_id : null,
    registry_id: typeof a.registry_id === "string" ? a.registry_id : null, checked_at: dated(a.readiness?.checked_at),
    written_at: `${now.toISOString().slice(0, 19)}Z`, practices, lines };
}

function validLast(x) {
  if (!x || typeof x !== "object" || x.version !== 1) return false;
  if (!x.practices || typeof x.practices !== "object" || !x.lines || typeof x.lines !== "object") return false;
  if (!Object.entries(x.practices).every(([k, v]) => PRACTICE_ID.test(k) && PRACTICE_STATES.has(v))) return false;
  return Object.values(x.lines).every((l) => l && PRACTICE_ID.test(l.practice_id ?? "") && LINE_STATES.has(l.state)
    && (l.settled === null || SETTLED_KEYS.has(l.settled)));
}

export function readLast(root) {
  const local = localDirOf(root);
  const file = join(local, REPORTS_DIR, LAST);
  try {
    if ([local, join(local, REPORTS_DIR), file].some(isLink)) return { status: "unreadable" };
    const st = lstatSync(file);
    if (!st.isFile() || st.size > LAST_MAX_BYTES) return { status: "unreadable" };
    const last = JSON.parse(readFileSync(file, "utf8"));
    return validLast(last) ? { status: "ok", last } : { status: "unreadable" };
  } catch (err) {
    return err?.code === "ENOENT" ? { status: "missing" } : { status: "unreadable" };
  }
}

const words = (l) => `${plain(l.state)}, ${l.settled ? SETTLED_WORDS[l.settled] : NOT_STATED}`;
function capped(title, items) {
  if (!items.length) return [];
  const out = ["", `### ${title} (${items.length})`, "", ...items.slice(0, CHANGES_SHOWN)];
  if (items.length > CHANGES_SHOWN) out.push(`- and ${items.length - CHANGES_SHOWN} more`);
  return out;
}
const byId = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function changesText(previous, now) {
  const out = ["", "## What changed since the last run", "",
    "This compares with the last report written on this computer for this project folder, not with runs elsewhere."];
  if (!previous || previous.status === "missing") return [...out, "", "No earlier run on this computer."];
  if (previous.status !== "ok") return [...out, "", "The earlier run's record on this computer could not be read, so nothing is compared."];
  const before = previous.last;
  out.push("", `Compared with the run checked ${plain(before.checked_at ?? "not stated")}, written ${plain(before.written_at ?? "not stated")}, on this computer.`);
  if (before.ruleset_id !== now.ruleset_id) {
    out.push("", `The earlier run used ruleset ${code(before.ruleset_id ?? "not stated")} and this one ${code(now.ruleset_id ?? "not stated")}, so some changes may come from the rule set, not the code.`);
  }
  const practices = [];
  for (const pid of [...new Set([...Object.keys(before.practices), ...Object.keys(now.practices)])].sort(byId)) {
    const was = before.practices[pid], is = now.practices[pid];
    if (was === is) continue;
    practices.push(was === undefined ? `- ${code(pid)}: not listed before, now ${plain(is)}`
      : is === undefined ? `- ${code(pid)}: was ${plain(was)}, not listed now` : `- ${code(pid)}: ${plain(was)} to ${plain(is)}`);
  }
  const added = [], gone = [], moved = [];
  for (const id of Object.keys(now.lines).sort(byId)) if (!(id in before.lines)) added.push(`- ${code(id)}: ${words(now.lines[id])}`);
  for (const id of Object.keys(before.lines).sort(byId)) {
    const was = before.lines[id], is = now.lines[id];
    if (!is) gone.push(`- ${code(id)}: was ${plain(was.state)}`);
    else if (was.state !== is.state || was.settled !== is.settled) moved.push(`- ${code(id)}: ${words(was)} to ${words(is)}`);
  }
  if (!practices.length && !added.length && !gone.length && !moved.length) {
    return [...out, "", `Nothing changed: every practice and line reads as in the run checked ${plain(before.checked_at ?? "not stated")}.`];
  }
  return [...out, ...capped("Practices whose state moved", practices), ...capped("New lines", added),
    ...capped("Lines gone", gone), ...capped("Lines moved", moved)];
}

export function renderReport(record, { now = new Date(), previous = null, names = null } = {}) {
  const before = shownNames;
  shownNames = names instanceof Map && names.size ? names : null;
  try { return render(record, now, previous); } finally { shownNames = before; }
}

function render(record, now, previous) {
  const lines = [...header(record, now), ...settledTable(record),
    ...(isFinished(record.answer) ? changesText(previous, snapshotOf(record, now)) : []), ...openText(record)];
  const byPractice = new Map();
  for (const r of record.results) {
    const pid = r?.practice_id ?? r?.detail?.practice_id;
    if (typeof pid !== "string") continue;
    if (!byPractice.has(pid)) byPractice.set(pid, []);
    byPractice.get(pid).push(r);
  }
  const listed = record.practices.filter((p) => typeof p?.practice_id === "string");
  const rank = (s) => { const i = PRACTICE_ORDER.indexOf(s); return i < 0 ? PRACTICE_ORDER.length : i; };
  listed.sort((a, b) => rank(a.state) - rank(b.state) || (a.practice_id < b.practice_id ? -1 : a.practice_id > b.practice_id ? 1 : 0));
  lines.push("", "## Practices", "", `${listed.length} practices apply. Each is listed with its line: fail, then open, unread, pass and not applicable.`);
  for (const p of listed) {
    const own = byPractice.get(p.practice_id) ?? [];
    const title = own.map((r) => r?.detail?.title).find((t) => typeof t === "string");
    lines.push("", `### ${code(p.practice_id)}${title ? `: ${plain(title)}` : ""}`, "",
      `State: ${plain(p.state)}; severity ${plain(p.severity)}${p.grade ? `; rests on ${plain(p.grade)}` : ""}`);
    if (p.state === "unread") lines.push("", "Unread: this practice applies and nothing was read for it. It is not a pass.");
    if (own.length) lines.push("", ...own.flatMap(lineText));
    lines.push("", ...referenceText(record.references.get(p.practice_id)));
  }
  const inLines = new Set(listed.map((p) => p.practice_id));
  const outside = [...byPractice.entries()].filter(([pid]) => !inLines.has(pid)).sort(([a], [b]) => (a < b ? -1 : 1));
  if (outside.length) {
    lines.push("", "## Results outside the practice lines", "", "Practices that don't apply to this app, by the inspector's own reading, with results that count in no score.");
    for (const [pid, own] of outside) lines.push("", `### ${code(pid)}`, "", ...own.flatMap(lineText));
  }
  return `${lines.join("\n")}\n`;
}

const stampOf = (now) => {
  const m = STAMP.exec(now.toISOString());
  return `${m[1]}${m[2]}${m[3]}T${m[4]}${m[5]}${m[6]}Z`;
};

export function writeReport(root, text, { now = new Date(), last = null } = {}) {
  const local = localDirOf(root);
  const reports = join(local, REPORTS_DIR);
  if (isLink(local) || isLink(reports)) return { written: false, why: "a symlink is in the way" };
  if (!makeLocalDir(local) || !makeLocalDir(reports)) return { written: false, why: "the folder could not be made" };
  const base = `custosa-report-${stampOf(now)}`;
  let name = `${base}.md`;
  for (let i = 2; existsQuiet(join(reports, name)); i += 1) name = `${base}-${i}.md`;
  if (!writeWhole(join(reports, name), text)) return { written: false, why: "the file could not be written" };
  writeWhole(join(reports, LATEST), text);
  if (last) writeWhole(join(reports, LAST), `${JSON.stringify(last)}\n`);
  return { written: true, file: name, path: join(reports, name) };
}

/* T29 CL9: the old local folder emptied into the state folder. A dated report keeps its name (one already there by that
 * name is left in the old place); the old latest.md and last.json go once the state folder has its own.
 * T29 CL9 r2 (T29-P3-C1445 med 1): only the old files git doesn't track, and nothing in CI (clearOldLocal). */
export async function moveOldLocal(root, { env = process.env } = {}) {
  // no old folder: nothing to read, nothing to touch (T29 CL9 r2, black-box write guard)
  if (!root) return;
  if (!existsQuiet(oldLocalOf(root))) { forgetOldLocal(root); return; }
  if (!(await clearOldLocal(root, { env }))) return;
  moveOldConcerns(root);
  moveOldWithheld(root);
  const old = join(oldLocalOf(root), REPORTS_DIR);
  let names = [];
  try { if (!isLink(oldLocalOf(root)) && !isLink(old)) names = readdirSync(old); } catch { /* no old reports */ }
  names = names.filter((n) => (REPORT_NAME.test(n) || n === LATEST || n === LAST) && oldCleared(root, join(REPORTS_DIR, n)));
  const reports = join(localDirOf(root), REPORTS_DIR);
  if (names.length && makeLocalDir(localDirOf(root)) && makeLocalDir(reports)) {
    for (const n of names) moveOldFile(root, join(REPORTS_DIR, n), join(reports, n), { merge: n === LATEST || n === LAST ? keepNewer : null });
  }
  dropOldIfEmpty(root, [REPORTS_DIR]);
}
const keepNewer = (oldText, newText) => newText ?? oldText;
