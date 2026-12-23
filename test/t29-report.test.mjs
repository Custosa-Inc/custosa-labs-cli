/* T29 narrow plan build 3, slice 2 (T29-P1-C590, plan T29-P2-C813): the dated report.
 *
 * When the person asks (report: true, T29 CL9) and a check or verify ends with status done, the inspector writes
 * reports/custosa-report-<stamp>.md in the project's state folder, outside the project (localstate.mjs),
 * and latest.md from free get_result reads of the session's stored result: every practice that applies with its line
 * (an unread one stays unread), each result line with who settled it, the unknowns as unknown, and each practice's
 * dated sources. Never in CI, never before done, never through a symlink, and never a value-like text.
 *
 * The evaluator's answers are core's own (test/fixtures/report/check-done.json: core's respond_full and result_store
 * on the rules-off demo with an assistant found line and an assistant reviewed line; the unknown lines cut to 3 in the
 * store before it is read). The report reads readiness.by_practice and the named list export, whose head names two
 * ranges (T29-P3-C889 med 1: a read per line met the request limit on real apps).
 * Stub evaluator and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as TOOL from "../lib/inspector/tool.mjs";
const { makeRunCheck } = TOOL;
import { writeToken } from "../lib/inspector/auth.mjs";
import { stub } from "./stub-evaluator.mjs";
import { coreSkip, requireCore } from "./core-checkout.mjs";
import { localDirOf } from "../lib/inspector/localstate.mjs";
import Ajv2020Module from "ajv/dist/2020.js";

const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;

const TOKEN = `phisc_${"t".repeat(43)}`;
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const keyOf = (select, part) => JSON.stringify([Object.fromEntries(Object.entries(select).sort()), part ?? "detail"]);
const READS = new Map(Object.entries(FIXTURE.reads).map(([k, v]) => { const [s, p] = JSON.parse(k); return [keyOf(s, p), v]; }));
const clone = (x) => JSON.parse(JSON.stringify(x));
const exportLines = (reads) => [...reads].filter(([k]) => JSON.parse(k)[0].list?.startsWith("export#")).flatMap(([, v]) => v.results);
const firstLine = (reads, state) => exportLines(reads).find((r) => r.state === state);

function answers({ page = FIXTURE.page, reads = READS, fail = null } = {}) {
  return (call) => {
    const b = call.body;
    if (!b.select) return { status: 200, json: page };
    const key = keyOf(b.select, b.part);
    if (fail && fail(b)) return { status: 500, json: { error: "internal_error", next_step: "x", correlation_id: "corr_12345678" } };
    const got = reads.get(key) ?? { matched: 0, part: b.part ?? "detail", results: [], select: b.select };
    return { status: 200, json: { goal: b.goal, session: page.session, ...got, is_fetch_only: true, charged_units: 0,
      correlation_id: "corr_12345678" } };
  };
}

// report: null leaves the key out (a default would turn undefined into true).
async function run(handler, { env = {}, root = temp("custosa-report-"), goal = "check", report = true } = {}) {
  const configDir = join(temp("custosa-report-cfg-"), "custosa");
  const s = await stub(handler);
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: env, now: () => Date.parse("2030-01-10T09:15:30Z"), // a fixed clock ahead of the real one, so no deadline has passed
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
    environmentFor: () => ({ environment: { value: "unknown", source: "setup" }, note: null }),
    build: async () => ({ notes: [], documents: [{ project: 0, label: "", nested: false, other: false, skipped: false,
      root_id: "0".repeat(64), abs: root, document: { session: null } }] }) });
  try {
    const out = await runCheck({ goal, ...(report === null ? {} : { report }) }, { roots: [root] });
    return { out, root, calls: s.calls };
  } finally {
    await s.close();
  }
}

const reportsOf = (root) => join(localDirOf(root), "reports");
const listed = (root) => (existsSync(reportsOf(root)) ? readdirSync(reportsOf(root)).sort() : []);

test("a done check writes the dated report and latest.md, and a local note says where", async () => {
  const { out, root } = await run(answers());
  assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400));
  assert.deepEqual(listed(root), ["custosa-report-20300110T091530Z.md", "last.json", "latest.md"]);
  const dated = readFileSync(join(reportsOf(root), "custosa-report-20300110T091530Z.md"), "utf8");
  assert.equal(readFileSync(join(reportsOf(root), "latest.md"), "utf8"), dated);
  assert.equal(lstatSync(join(reportsOf(root), "latest.md")).mode & 0o777, 0o600);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written:") && n.includes("custosa-report-20300110T091530Z.md")));
  assert.equal(existsSync(join(root, ".custosa")), false, "nothing in the project (T29 CL9)");
});

test("every practice that applies is listed with its line, and an unread one stays unread", async () => {
  const { root } = await run(answers());
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  const practices = FIXTURE.reads['[{"list": "readiness.by_practice"}, "detail"]'].results;
  assert.ok(practices.length > 50);
  for (const p of practices) assert.ok(text.includes(`### \`${p.practice_id}\``), p.practice_id);
  assert.match(text, new RegExp(`${practices.length} practices apply`));
  const unread = practices.filter((p) => p.state === "unread");
  for (const p of unread) {
    const at = text.indexOf(`### \`${p.practice_id}\``);
    assert.match(text.slice(at, text.indexOf("\n### ", at + 1)), /Unread: this practice applies and nothing was read for it\. It is not a pass\./);
  }
  assert.doesNotMatch(text, /State: pass/); // nothing on this run passes, and none is shown so
  // core's own text and ids hold back nothing: a finding id (practice@object reads like an email) and Custosa's dates
  assert.doesNotMatch(text, /withheld/);
  assert.match(text, /`least-grants-on-patient-tables@public\.appointments`/);
  assert.match(text, /from 2026-05-30/);
});

test("each line says who settled it, as core labels it, and the counts are core's breakdown", async () => {
  const { root } = await run(answers());
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  const at = (pid) => text.slice(text.indexOf(`### \`${pid}\``), text.indexOf("\n### ", text.indexOf(`### \`${pid}\``) + 1));
  assert.match(at("session-timeouts"), /settled: found by the assistant/);
  assert.match(at("authz-every-handler"), /settled: reviewed by the assistant, nothing found \(not a pass\)/);
  assert.match(text, /settled: Custosa's own reading/);
  assert.match(text, /settled: open, nothing settled it yet/);
  const counts = FIXTURE.page.readiness.breakdown.settled_by;
  assert.match(text, new RegExp(`\\| found by the assistant \\| ${counts.assistant_found} \\|`));
  assert.match(text, new RegExp(`\\| Custosa's own reading \\| ${counts.tool_read} \\|`));
  assert.match(text, new RegExp(`\\| open, nothing settled it yet \\| ${counts.open} \\|`));
});

test("a line from an evaluator that doesn't say who settled it reads 'not stated', never a guess", async () => {
  const reads = new Map([...READS].map(([k, v]) => [k, clone(v)]));
  for (const v of reads.values()) for (const r of v.results ?? []) if (r.detail) delete r.detail.settled;
  const { root } = await run(answers({ reads }));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.match(text, /settled: not stated by this evaluator/);
  assert.doesNotMatch(text, /settled: found by the assistant/);
});

test("the run's ruleset, registry, date and the dated sources are in it", async () => {
  const { root } = await run(answers());
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.ok(text.includes(`Ruleset: \`${FIXTURE.page.ruleset_id}\`; registry: \`${FIXTURE.page.registry_id}\``));
  assert.ok(text.includes(`Checked: ${FIXTURE.page.readiness.checked_at}`));
  const ref = firstLine(READS, "fail");
  const src = ref.reference.sources[0];
  assert.ok(text.includes(`- Source: ${src.title} <${src.url}>, checked ${src.checked}`));
  assert.ok(text.includes(`- Review by: ${ref.reference.review_by}`));
});

test("CF4: a report asked for on an unfinished run is written, says so first, and names every practice still owed", async () => {
  const page = { ...clone(FIXTURE.page), status: "in_progress" };
  const ids = FIXTURE.reads['[{"list": "readiness.by_practice"}, "detail"]'].results.map((p) => p.practice_id);
  page.index.practices = Object.fromEntries(ids.map((id) => [id, "passed; high; pass 1; records 0"]));
  page.index.practices[ids[0]] = "failed; high; fail 2; records 2; question owed";
  page.index.practices[ids[1]] = "not passed: needs review; high; records 0; row owed";
  const { out, root } = await run(answers({ page }));
  assert.deepEqual(listed(root), ["custosa-report-20300110T091530Z.md", "latest.md"], "no last.json: an unfinished run is no baseline");
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.match(text, /^# PHI Schema Check report\n\n\*\*Not finished\.\*\*/);
  const part = text.slice(text.indexOf("## Not reviewed yet"), text.indexOf("## Practices"));
  assert.ok(part.startsWith("## Not reviewed yet"));
  assert.ok(part.includes(`\`${ids[0]}\``) && part.includes(`\`${ids[1]}\``));
  assert.equal(part.includes(`\`${ids[2]}\``), false, "a practice that owes nothing is not listed");
  assert.equal(text.includes("## What changed since the last run"), false);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written_unfinished:") && n.includes("2 practices")));
});

/* T29 CF5 (T29-P1-C1173, C1174): core's index line of a practice nobody reviewed says "not reviewed yet" and no state.
 * The report reads its states from readiness.by_practice and the export, so it still lists every fail. */
test("CF5: a run stopped with rows owed, whose index lines show no state, still reports every fail", async () => {
  const page = { ...clone(FIXTURE.page), status: "in_progress" };
  const practices = FIXTURE.reads['[{"list": "readiness.by_practice"}, "detail"]'].results;
  page.index.practices = Object.fromEntries(practices.map((p) => [p.practice_id, `not reviewed yet; ${p.severity}; question owed; row owed`]));
  const { out, root } = await run(answers({ page }));
  assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400)); // the contract copy takes the line
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  const owed = text.slice(text.indexOf("## Not reviewed yet"), text.indexOf("## Still open"));
  for (const p of practices) assert.ok(owed.includes(`- \`${p.practice_id}\``), `${p.practice_id} is named as not reviewed`);
  const at = (pid) => { const i = text.indexOf(`### \`${pid}\``); const end = text.indexOf("\n### ", i + 1); return text.slice(i, end < 0 ? undefined : end); };
  const failed = practices.filter((p) => p.state === "fail");
  assert.ok(failed.length > 0);
  for (const p of failed) assert.match(at(p.practice_id), /State: fail/, p.practice_id);
  const fails = exportLines(READS).filter((r) => r.state === "fail");
  assert.ok(fails.length >= failed.length);
  for (const r of fails) {
    const line = at(r.practice_id).split("\n").slice(1).find((l) => l.includes(`\`${r.detail.object_id ?? r.finding}\``));
    assert.match(line ?? "", /fail/, r.finding);
  }
});

/* T29 CF10 (T29-P1-C1210, from the session in T29-P3-C2171): a session stopped with 68 practices owed, and its chat reply
 * said all the code was checked, while the report file said Not finished. The note now carries the report's own sentence
 * for the person, so both say the same. */
const saidToPerson = (out) => out.local_notes.map((n) => n.match(/[tT]ell the person this, word for word: "([^"]+)"/)?.[1]).find(Boolean);
test("CF10: an unfinished run's note gives the sentence for the person, the same one the report starts with", async () => {
  const page = { ...clone(FIXTURE.page), status: "in_progress" };
  page.index.practices = { a: "not reviewed yet; high; row owed", b: "not reviewed yet; high; question owed; row owed", c: "failed; high; fail 1; records 1; question owed" };
  page.index.questions = [];
  delete page.index.questions_grouped;
  const { out, root } = await run(answers({ page }));
  const said = saidToPerson(out);
  assert.equal(said, "Not finished. The run stopped before it was done: 3 practices still need a review (2 with no check of the code recorded). Don't read this as a full result.");
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.ok(text.replaceAll("**", "").includes(`\n${said}\n`), "the report says it in the same words");
});

test("CF10: with every row sent, the sentence claims no missing check, and a finished run's note has no such sentence", async () => {
  const page = { ...clone(FIXTURE.page), status: "in_progress" };
  page.index.practices = { a: "failed; high; fail 1; records 1; question owed" };
  assert.match(saidToPerson((await run(answers({ page }))).out), /1 practice still needs a review(?:, and|\.)/);
  assert.equal(saidToPerson((await run(answers())).out), undefined);
});

/* T29 CF9 (T29-P1-C1210 item 4, from T29-P3-C2171): the session never opened the checklist, and nothing said so. The
 * count comes with each check (records.checklist_unread); the report and the note give it, on a finished run too. */
const LEDGER = { records: 3, answered: 0, unanswered: 3, problems: 0, ok: 0, not_applicable: 0, nothing_found: 0, open: 3, done: false, by_state: { needs_review: 3 }, how: "Read each record, then answer it." };
test("CF9: checklist lines never read are in the report and in the sentence for the person, finished or not", async () => {
  const unread = (status, n) => { const page = { ...clone(FIXTURE.page), status }; page.records = { ...LEDGER, checklist_unread: n }; return page; };
  const latest = (root) => readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  const stopped = await run(answers({ page: unread("in_progress", 42) }));
  const said = saidToPerson(stopped.out);
  assert.match(said, / When the last check ran, 42 lines of the checklist had not been read\. Don't read this as a full result\.$/);
  assert.ok(latest(stopped.root).replaceAll("**", "").includes(`\n${said}\n`));
  const done = await run(answers({ page: unread("done", 1) }));
  assert.equal(done.out.error, undefined, JSON.stringify(done.out).slice(0, 400));
  assert.equal(saidToPerson(done.out), "When the last check ran, 1 line of the checklist had not been read.");
  assert.match(latest(done.root), /^# PHI Schema Check report\n\n\*\*When the last check ran, 1 line of the checklist had not been read\.\*\*\n/);
  assert.doesNotMatch(latest((await run(answers())).root), /of the checklist/);
});

test("CF4: with only questions left, the report counts and names them, listed one by one or grouped", async () => {
  const one = FIXTURE.page.index.questions[0];
  const { practice_id: pid, question_id: qid } = one;
  const forms = [{ questions: [one, one] },
    { questions: [], questions_grouped: [{ practice_id: pid, question_id: qid, count: 2, select: { list: `questions.${pid}` } }] }];
  for (const form of forms) {
    const page = { ...clone(FIXTURE.page), status: "in_progress" };
    page.index = { ...page.index, practices: { [pid]: "passed; high; pass 1; records 0" }, ...form };
    const { out, root } = await run(answers({ page }));
    const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
    assert.match(text, /\*\*Not finished\.\*\* The run stopped before it was done: 2 questions still need an answer\./);
    assert.equal(text.includes("is answered"), false);
    const part = text.slice(text.indexOf("## Not reviewed yet"), text.indexOf("## Still open"));
    assert.ok(part.includes(`- \`${pid}\`: \`${qid}\` (2)`));
    assert.ok(out.local_notes.some((n) => n.includes("2 questions still need an answer")));
  }
});

test("CF4: an open line the assistant looked at says so, and is still open", async () => {
  const reads = new Map([...READS].map(([k, v]) => [k, clone(v)]));
  const line = firstLine(reads, "needs_review");
  line.detail.settled = "assistant_reviewed";
  const { root } = await run(answers({ reads }));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  const part = text.slice(text.indexOf("## Still open"), text.indexOf("## Practices"));
  assert.match(part.split("\n").find((l) => l.includes(`\`${line.detail.object_id ?? line.finding}\``)), /needs_review.*reviewed by the assistant, nothing found \(not a pass\)/);
  assert.equal(part.includes("nothing settled them"), false);
});

test("CF4: an unfinished run whose practice lines are missing says it can't tell what was reviewed", async () => {
  const page = { ...clone(FIXTURE.page), status: "in_progress" };
  delete page.index.practices;
  const { root } = await run(answers({ page }));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.ok(text.includes("which practices were reviewed is not stated by this evaluator"));
});

test("FO2: a run that stops with looks owed reads the waiting answers from the evaluator, and its report names them", async () => {
  const page = { ...clone(FIXTURE.page), status: "in_progress" };
  page.records = { records: 3, answered: 0, unanswered: 3, problems: 0, ok: 0, not_applicable: 0, nothing_found: 0, open: 3, look_pending: 2, done: false,
    by_state: { needs_review: 3 }, how: "Read each record, then answer it." };
  const reads = new Map(READS);
  reads.set(keyOf({ list: "look_pending" }), { matched: 2, part: "detail", select: { list: "look_pending" }, results: [
    { id: "audit-log@code", practice_id: "audit-log", outcome: "nothing_found" }, { id: "rls-enabled@public.a", practice_id: "rls-enabled", outcome: "ok" }] });
  const { out, root } = await run(answers({ page, reads }));
  assert.equal(out.error, undefined, JSON.stringify(out).slice(0, 400));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.match(text, /^- `audit-log@code`: answered nothing found by the assistant, no second look, not a pass$/m);
  assert.match(text, /^- `rls-enabled@public\.a`: answered ok by the assistant, no second look, not a pass$/m);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written_unfinished:") && n.includes("2 answers have no second look")));
  const failed = await run(answers({ page, reads, fail: (b) => b.select.list === "look_pending" }));
  assert.ok(failed.out.local_notes.some((n) => n.startsWith("report_not_written:") && n.includes("a read of the stored result failed")));
});

test("CF4: every report lists each line still open, done or not", async () => {
  const { root } = await run(answers());
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.equal(text.includes("**Not finished.**"), false);
  const part = text.slice(text.indexOf("## Still open"), text.indexOf("## Practices"));
  const open = exportLines(READS).filter((r) => ["needs_review", "unknown", "error"].includes(r.state));
  assert.ok(open.length > 0);
  assert.ok(part.includes(`${open.length} result`));
  for (const r of open) assert.ok(part.includes(`\`${r.detail.object_id ?? r.finding}\``), r.finding);
});

test("no report from a call that ended neither done nor in progress, and none in CI; asked for, each says why", async () => {
  const odd = await run(answers({ page: { ...clone(FIXTURE.page), status: "something_new" } }));
  assert.deepEqual(listed(odd.root), []);
  const ci = await run(answers(), { env: { CI: "true" } });
  assert.deepEqual(listed(ci.root), []);
  assert.ok(ci.out.local_notes.some((n) => n.startsWith("report_not_written:") && n.includes("never written in CI")));
});

test("T29 CL9: a done check that didn't ask for a report reads nothing for one and writes none", async () => {
  const { out, root, calls } = await run(answers(), { report: null });
  assert.equal(out.error, undefined);
  assert.deepEqual(listed(root), []);
  assert.equal(calls.some((c) => c.body?.select), false);
  assert.equal((out.local_notes ?? []).some((n) => n.startsWith("report_")), false);
});

test("a failed read writes nothing, and the note says so", async () => {
  const { out, root } = await run(answers({ fail: (b) => b.select?.list === "export#23-33" }));
  assert.deepEqual(listed(root), []);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_not_written:") && n.includes("a read of the stored result failed")));
  assert.equal(out.error, undefined);
});

test("a symlink in the way gets nothing written through it", async () => {
  const root = temp("custosa-report-link-");
  const elsewhere = temp("custosa-report-elsewhere-");
  mkdirSync(join(localDirOf(root), ".."), { recursive: true });
  symlinkSync(elsewhere, localDirOf(root));
  const { out } = await run(answers(), { root });
  assert.deepEqual(readdirSync(elsewhere), []);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_not_written:")));
});

test("a value-like text in a line is withheld, never printed", async () => {
  const reads = new Map([...READS].map(([k, v]) => [k, clone(v)]));
  const fails = { results: [firstLine(reads, "fail")] };
  // only where the response schema takes free text or a path, so the read is accepted and the report written
  fails.results[0].detail.how = "Row 7 holds 123-45-6789 for jane.doe@example.com";
  fails.results[0].detail.title = "Seen for jane.doe@example.com";
  fails.results[0].detail.objects = ["public.patients", "exports/jane.doe@example.com.csv"];
  fails.results[0].detail.evidence = [{ source: "collector", id: "rules", location: "exports/123-45-6789.txt:3" }];
  const { out, root } = await run(answers({ reads }));
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written:")), JSON.stringify(out.local_notes));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.doesNotMatch(text, /123-45-6789|jane\.doe@example\.com/);
  assert.match(text, /\(withheld: it looks like a value\)/);
  assert.match(text, /`public\.patients`/);
});

test("a finding id whose object part looks like a value is withheld, and its practice part never holds one back", async () => {
  const reads = new Map([...READS].map(([k, v]) => [k, clone(v)]));
  const fails = { results: [firstLine(reads, "fail")] };
  fails.results[0].detail.object_id = "least-grants-on-patient-tables@exports/jane.doe@example.com.csv";
  const { root } = await run(answers({ reads }));
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  assert.doesNotMatch(text, /jane\.doe@example\.com/);
  assert.match(text, /`least-grants-on-patient-tables@public\.audit_events`/);
});

test("a second run the same second gets its own file, and latest.md follows it", async () => {
  const root = temp("custosa-report-twice-");
  await run(answers(), { root });
  await run(answers(), { root });
  assert.deepEqual(listed(root), ["custosa-report-20300110T091530Z-2.md", "custosa-report-20300110T091530Z.md", "last.json", "latest.md"]);
});

// --- T29-P3-C889 med 1: the record in a few reads, within a budget, never retried -----------------------------------
const reportReads = (calls) => calls.filter((c) => c.body?.select).map((c) => c.body.select);

test("the report reads the practice lines and the export list's ranges, never a read per state or per line", async () => {
  const { out, root, calls } = await run(answers());
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written:")), JSON.stringify(out.local_notes));
  assert.deepEqual(reportReads(calls), [{ list: "readiness.by_practice" }, { list: "export" }, { list: "export#0-22" }, { list: "export#23-33" }]);
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  for (const r of exportLines(READS)) assert.ok(text.includes(`\`${r.detail.object_id}\``), r.detail.object_id);
});

test("an evaluator without the export list gets no report, and the note says why", async () => {
  const reads = new Map([...READS].filter(([k]) => !JSON.parse(k)[0].list?.startsWith("export")));
  const { out, root } = await run(answers({ reads }));
  assert.deepEqual(listed(root), []);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_not_written:") && n.includes("does not give the whole record in one list")), JSON.stringify(out.local_notes));
});

// T29-P3-C901 low 1: the practice lines and the export each get their own reads. A list served in n ranges, as core
// pages a long one: its head names the ranges, and each range read gives its slice of the lines.
function ranged(reads, list, n) {
  const all = reads.get(keyOf({ list })).results ?? exportLines(reads);
  const out = new Map([...reads].filter(([k]) => JSON.parse(k)[0].list !== list && !JSON.parse(k)[0].list?.startsWith(`${list}#`)));
  const sub = [];
  for (let j = 0; j < n; j += 1) {   // n ranges, as even as the line count allows
    const [a, b] = [Math.floor((j * all.length) / n), Math.floor(((j + 1) * all.length) / n)];
    const sel = { list: `${list}#${a}-${b - 1}` };
    sub.push({ select: sel, entries: b - a });
    out.set(keyOf(sel), { matched: b - a, part: "detail", results: all.slice(a, b), select: sel });
  }
  out.set(keyOf({ list }), { matched: all.length, part: "detail", sub_index: sub, select: { list } });
  return { reads: out, ranges: sub.length };
}

// T29 findings DB (owner design): the report's read budgets (REPORT_READS, PRACTICE_READS) are deleted, so a record
// in many ranges is read whole. The tests that pinned the budgets' refusals went with them.
test("a record in many ranges is read whole: 45 practice ranges and 30 export ranges get a report", async () => {
  const p = ranged(READS, "readiness.by_practice", 45);
  const e = ranged(p.reads, "export", 30);
  const { out, root, calls } = await run(answers({ reads: e.reads }));
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written:")), JSON.stringify(out.local_notes));
  assert.equal(reportReads(calls).length, p.ranges + e.ranges + 2);
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  for (const r of exportLines(READS)) assert.ok(text.includes(`\`${r.detail.object_id}\``), r.detail.object_id);
});

// T29-P5-C296 med 1: past the reply budget core pages the export index itself, from and next_from as a record read's
// (invinceible's was 531 lines, 77,931 characters). The report follows each index page, then each range.
function pagedIndex(reads, list, per) {
  const lines = reads.get(keyOf({ list })).sub_index;
  const matched = lines.reduce((n, l) => n + (l.entries ?? 1), 0);
  return (call) => {
    const b = call.body;
    if (b.select?.list !== list) return null;
    const at = b.from ?? 0;
    const page = lines.slice(at, at + per);
    return { status: 200, json: { goal: b.goal, session: FIXTURE.page.session, select: { list }, part: "detail",
      matched, sub_index: page, ...(b.from !== undefined || lines.length > per ? { from: at } : {}),
      ...(at + per < lines.length ? { next_from: at + per } : {}), is_fetch_only: true, charged_units: 0, correlation_id: "corr_12345678" } };
  };
}

test("a paged export index is followed page by page, then each range: the report is written whole", async () => {
  const e = ranged(READS, "export", 30);
  const index = pagedIndex(e.reads, "export", 12);
  const base = answers({ reads: e.reads });
  const { out, root, calls } = await run((call) => index(call) ?? base(call));
  assert.ok(out.local_notes.some((n) => n.startsWith("report_written:")), JSON.stringify(out.local_notes));
  const heads = calls.filter((c) => c.body?.select?.list === "export").map((c) => c.body.from);
  assert.deepEqual(heads, [undefined, 12, 24]);
  assert.equal(reportReads(calls).filter((s) => /^export#/.test(s.list)).length, 30);
  const text = readFileSync(join(reportsOf(root), "latest.md"), "utf8");
  for (const r of exportLines(READS)) assert.ok(text.includes(`\`${r.detail.object_id}\``), r.detail.object_id);
});

test("an index page that does not move on ends the report: not written, no loop", async () => {
  const e = ranged(READS, "export", 30);
  const base = answers({ reads: e.reads });
  const stuck = (call) => (call.body?.select?.list === "export"
    ? { status: 200, json: { goal: call.body.goal, session: FIXTURE.page.session, select: { list: "export" }, part: "detail",
      matched: 1, sub_index: [{ select: { list: "export#0-0" }, entries: 1 }], from: 5, next_from: 5, is_fetch_only: true,
      charged_units: 0, correlation_id: "corr_12345678" } }
    : base(call));
  const { out, root, calls } = await run(stuck);
  assert.deepEqual(listed(root), []);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_not_written:")), JSON.stringify(out.local_notes));
  assert.ok(calls.filter((c) => c.body?.select?.list === "export").length <= 3);
});

test("a rate-limited read is not retried: the report is not written and the limit is left to the assistant", async () => {
  const base = answers();
  const handler = (call) => (call.body?.select?.list === "export#0-22"
    ? { status: 429, json: { error: "rate_limited", next_step: "x", retry_after_seconds: 1, correlation_id: "corr_12345678" } }
    : base(call));
  const { out, root, calls } = await run(handler);
  assert.deepEqual(listed(root), []);
  assert.equal(reportReads(calls).filter((s) => s.list === "export#0-22").length, 1);
  assert.equal(reportReads(calls).some((s) => s.list === "export#23-33"), false);
  assert.ok(out.local_notes.some((n) => n.startsWith("report_not_written:")));
});

// T29-P3-C895 med 1: the stub doesn't check requests, so the report's reads are checked against core's own request
// schema here. A list name core's intake refuses ends every real report with report_not_written.
const CORE_DIR = process.env.CUSTOSA_CORE_CONTRACTS ?? "";
const REQUEST = join(CORE_DIR, "request.schema.json");

test("each read the report sends fits core's request.schema.json",
  { skip: coreSkip(existsSync(REQUEST), "no core request.schema.json (set CUSTOSA_CORE_CONTRACTS)") }, async () => {
    requireCore("CUSTOSA_CORE_CONTRACTS", existsSync(REQUEST));
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    ajv.addSchema(JSON.parse(readFileSync(join(CORE_DIR, "fact_document.schema.json"), "utf8")));
    const fits = ajv.compile(JSON.parse(readFileSync(REQUEST, "utf8")));
    const { out, calls } = await run(answers());
    assert.ok(out.local_notes.some((n) => n.startsWith("report_written:")), JSON.stringify(out.local_notes));
    const reads = calls.filter((c) => c.body?.select).map((c) => c.body);
    assert.ok(reads.some((b) => b.select.list === "export") && reads.some((b) => /^export#/.test(b.select.list)));
    for (const b of reads) assert.ok(fits(b), `${JSON.stringify(b.select)}: ${ajv.errorsText(fits.errors)}`);
  });
