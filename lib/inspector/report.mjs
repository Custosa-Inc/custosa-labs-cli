/* The dated report (T29 narrow plan build 3, T29-P1-C590, plan T29-P2-C813): one Markdown file a security reviewer can
 * read, written on this computer after a check or verify ends with status done, never in CI.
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
 *   half a record.
 * renderReport(record, { now }) -> string     the Markdown.
 * writeReport(root, text, { now }) -> {written, file?}
 *   .custosa/local/reports/custosa-report-<UTC stamp>.md and latest.md, each written whole through a temp file and a
 *   rename, never through a symlink, mode 0600. At most MAX_REPORTS dated files are kept; the oldest go first.
 *   .custosa/.gitignore (written when missing) leaves local/ out of git. */
import { lstatSync, mkdirSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { holdsRecordValue } from "./ids.mjs";
import { recordValueSpans } from "./valueshape.mjs";
import { GITIGNORE, isLink, STATE_DIR } from "./state.mjs";
import { VERSION } from "../version.mjs";

export const REPORTS_DIR = "reports";
export const LATEST = "latest.md";
export const MAX_REPORTS = 100;
const TMP_SUFFIX = ".custosa-tmp";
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
const NOT_STATED = "not stated by this evaluator";
const WITHHELD = "(withheld: it looks like a value)";
const STAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/;
const REPORT_NAME = /^custosa-report-\d{8}T\d{6}Z(-\d+)?\.md$/;

export const REPORT_NOTES = Object.freeze({
  written: "report_written: the dated report of this run is in .custosa/local/reports/{file} (latest.md holds the same). It stays on this computer; git leaves it out.",
  not_written: "report_not_written: the dated report of this run was not written ({why}). The result itself is unchanged.",
});

/* One line of text for Markdown: no line breaks, no table bars, no backticks; a value-like text is withheld. `known`:
 * the line's own ids and names, masked before the screen, so a finding id (practice@object, which reads like an
 * email) never holds back Custosa's text that names it; each of them is screened on its own where it is printed. */
function plain(text, known = []) {
  if (text === null || text === undefined) return "";
  const t = String(text).replace(/[\r\n\u2028\u2029]+/g, " ").replace(/[|`]/g, "'").trim();
  let masked = t;
  for (const k of [...known].filter((x) => typeof x === "string" && x.length > 2).sort((a, b) => b.length - a.length)) masked = masked.split(k).join("x");
  // Custosa's prose carries dates of its own (a vendor's change date, a review date), so a date alone holds nothing
  // back here; every other value shape does. A name is screened whole where it is printed (code).
  return recordValueSpans(masked).some((x) => x.label !== "date_with_name") ? WITHHELD : t;
}
/* A name in backticks (a table, a path, an object id), or withheld. A finding id is screened by its object part:
 * the practice id before the @ is Custosa's. */
function code(text) {
  const t = String(text ?? "").replace(/[\r\n\u2028\u2029`]+/g, " ").trim();
  if (!t) return "";
  const at = t.indexOf("@");
  const screened = at > 0 && PRACTICE_ID.test(t.slice(0, at)) ? t.slice(at + 1) : t;
  return holdsRecordValue(screened) ? WITHHELD : `\`${t}\``;
}
const PRACTICE_ID = /^[a-z0-9][a-z0-9-]{0,119}$/;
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
  const results = [];
  const references = new Map();
  for (const { reference, ...line } of lines) {
    results.push(line);
    if (line.practice_id && reference && typeof reference === "object" && !references.has(line.practice_id)) references.set(line.practice_id, reference);
  }
  return { answer, practices, results, references };
}

function header(record, now) {
  const a = record.answer;
  const r = a.readiness ?? {};
  const env = r.environment && typeof r.environment === "object" ? `${plain(r.environment.value)} (from ${plain(r.environment.source)})` : "not stated";
  const out = [
    "# PHI Schema Check report",
    "",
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
  const where = Array.isArray(d.evidence) ? d.evidence.map((e) => [e?.source, e?.id, e?.location].filter(Boolean).map(code).join(" ")).filter(Boolean) : [];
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

export function renderReport(record, { now = new Date() } = {}) {
  const lines = [...header(record, now), ...settledTable(record)];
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

function writeWhole(file, text) {
  const tmp = `${file}${TMP_SUFFIX}`;
  try {
    if (isLink(file)) return false;
    rmSync(tmp, { force: true }); // a left-over or planted temp file; "wx" then never follows a link
    writeFileSync(tmp, text, { flag: "wx", mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch {
    rmSync(tmp, { force: true });
    return false;
  }
}

export function writeReport(root, text, { now = new Date() } = {}) {
  const dir = join(root, STATE_DIR);
  const local = join(dir, "local");
  const reports = join(local, REPORTS_DIR);
  if (isLink(dir) || isLink(local) || isLink(reports)) return { written: false, why: "a symlink is in the way" };
  try {
    mkdirSync(reports, { recursive: true, mode: 0o700 });
    if (isLink(dir) || isLink(local) || isLink(reports) || !lstatSync(reports).isDirectory()) return { written: false, why: "a symlink is in the way" };
    try { writeFileSync(join(dir, ".gitignore"), GITIGNORE, { flag: "wx" }); } catch (err) { if (err.code !== "EEXIST") throw err; }
  } catch {
    return { written: false, why: "the folder could not be made" };
  }
  const base = `custosa-report-${stampOf(now)}`;
  let name = `${base}.md`;
  for (let i = 2; existsQuiet(join(reports, name)); i += 1) name = `${base}-${i}.md`;
  if (!writeWhole(join(reports, name), text)) return { written: false, why: "the file could not be written" };
  writeWhole(join(reports, LATEST), text);
  prune(reports);
  return { written: true, file: name };
}

function existsQuiet(path) {
  try { lstatSync(path); return true; } catch { return false; }
}

function prune(reports) {
  let names;
  try { names = readdirSync(reports).filter((n) => REPORT_NAME.test(n)).sort(); } catch { return; }
  for (const n of names.slice(0, Math.max(0, names.length - MAX_REPORTS))) rmSync(join(reports, n), { force: true });
}
