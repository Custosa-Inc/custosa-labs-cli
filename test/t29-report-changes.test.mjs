/* T29 narrow plan build 3, slice 3 (T29-P1-C590, plan T29-P2-C813): what changed since the last run.
 *
 * Each report keeps reports/last.json in the project's state folder (T29 CL9): the run's ruleset, registry and date, each practice's state,
 * and each line's object id, practice, state and who settled it. Ids and enums only. The next report compares with
 * it: practices whose state moved, lines new, gone or moved (state or who settled), and a ruleset change first. The
 * first run says there is no earlier run on this computer; an unreadable file is said so and replaced.
 * The evaluator's answers are core's own (test/fixtures/report/check-done.json), changed per test. Stub evaluator
 * and temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeRunCheck } from "../lib/inspector/tool.mjs";
import { writeToken } from "../lib/inspector/auth.mjs";
import { stub } from "./stub-evaluator.mjs";
import { localDirOf } from "../lib/inspector/localstate.mjs";

const TOKEN = `phisc_${"t".repeat(43)}`;
const FIXTURE = JSON.parse(readFileSync(new URL("./fixtures/report/check-done.json", import.meta.url), "utf8"));
const temp = (prefix) => realpathSync(mkdtempSync(join(tmpdir(), prefix)));
const keyOf = (select, part) => JSON.stringify([Object.fromEntries(Object.entries(select).sort()), part ?? "detail"]);
const clone = (x) => JSON.parse(JSON.stringify(x));
const fresh = () => ({ page: clone(FIXTURE.page),
  reads: new Map(Object.entries(FIXTURE.reads).map(([k, v]) => { const [s, p] = JSON.parse(k); return [keyOf(s, p), clone(v)]; })) });

function answers({ page, reads }) {
  return (call) => {
    const b = call.body;
    if (!b.select) return { status: 200, json: page };
    const got = reads.get(keyOf(b.select, b.part)) ?? { matched: 0, part: b.part ?? "detail", results: [], select: b.select };
    return { status: 200, json: { goal: b.goal, session: page.session, ...got, is_fetch_only: true, charged_units: 0,
      correlation_id: "corr_12345678" } };
  };
}

async function run(world, root, { at = "2030-01-10T09:15:30Z", env = {} } = {}) {
  const configDir = join(temp("custosa-chg-cfg-"), "custosa");
  const s = await stub(answers(world));
  writeToken(TOKEN, { configDir, host: new URL(s.url).origin });
  const runCheck = makeRunCheck({ configDir, localOnly: false, stateEnv: env, now: () => Date.parse(at),
    evaluatorUrl: () => ({ url: s.url, origin: new URL(s.url).origin }), clientOptions: { sleep: async () => {} },
    environmentFor: () => ({ environment: { value: "unknown", source: "setup" }, note: null }),
    build: async () => ({ notes: [], documents: [{ project: 0, label: "", nested: false, other: false, skipped: false,
      root_id: "0".repeat(64), abs: root, document: { session: null } }] }) });
  try { return await runCheck({ goal: "check", report: true }, { roots: [root] }); } finally { await s.close(); }
}

const reports = (root) => join(localDirOf(root), "reports");
const latest = (root) => readFileSync(join(reports(root), "latest.md"), "utf8");
const section = (text) => {
  const at = text.indexOf("## What changed since the last run");
  assert.ok(at >= 0, "no changes section");
  return text.slice(at, text.indexOf("\n## ", at + 5));
};

test("the first run says there is no earlier run here, and keeps ids and enums only in last.json", async () => {
  const root = temp("custosa-chg-");
  await run(fresh(), root);
  assert.match(section(latest(root)), /No earlier run on this computer\./);
  const last = JSON.parse(readFileSync(join(reports(root), "last.json"), "utf8"));
  assert.deepEqual(Object.keys(last).sort(), ["checked_at", "lines", "practices", "registry_id", "ruleset_id", "version", "written_at"]);
  assert.equal(last.ruleset_id, FIXTURE.page.ruleset_id);
  const states = new Set(["fail", "open", "unread", "pass", "not_applicable"]);
  for (const [pid, st] of Object.entries(last.practices)) { assert.match(pid, /^[a-z0-9][a-z0-9-]*$/); assert.ok(states.has(st), st); }
  for (const line of Object.values(last.lines)) assert.deepEqual(Object.keys(line).sort(), ["practice_id", "settled", "state"]);
  assert.equal(last.lines["authz-every-handler"].settled, "assistant_reviewed");
  assert.doesNotMatch(JSON.stringify(last), /how|title|Source|http/);
});

test("a second run lists practices whose state moved and lines new, gone or moved", async () => {
  const root = temp("custosa-chg-");
  await run(fresh(), root);
  const w = fresh();
  // a practice's state moves; an open line becomes the assistant's reviewed line; a fail line goes; a line is new
  w.reads.get(keyOf({ list: "readiness.by_practice" })).results.find((p) => p.practice_id === "access-audit-log").state = "fail";
  // the lines are core's export list, in ranges (T29-P3-C889 med 1); one gone and one new keeps the index's counts
  const pages = [...w.reads].filter(([k]) => JSON.parse(k)[0].list?.startsWith("export#")).map(([, v]) => v.results);
  const lineOf = (finding) => pages.flat().find((r) => r.finding === finding);
  lineOf("elevated-routes-check-ownership").detail.settled = "assistant_reviewed";
  const fl = pages.find((rs) => rs.some((r) => r.finding === "least-grants-on-patient-tables@public.audit_events"));
  const added = clone(fl.find((r) => r.state === "fail" && r.finding !== "least-grants-on-patient-tables@public.audit_events"));
  delete added.reference;
  fl.splice(fl.findIndex((r) => r.finding === "least-grants-on-patient-tables@public.audit_events"), 1);
  added.finding = added.detail.object_id = "least-grants-on-patient-tables@public.new_table";
  added.object = "public.new_table";
  fl.push(added);
  await run(w, root, { at: "2030-01-11T10:00:00Z" });
  const s = section(latest(root));
  assert.match(s, /Compared with the run checked 2026-12-10, written 2030-01-10T09:15:30Z, on this computer\./);
  assert.match(s, /`access-audit-log`: open to fail/);
  assert.match(s, /`elevated-routes-check-ownership`: needs_review, open, nothing settled it yet to needs_review, reviewed by the assistant, nothing found \(not a pass\)/);
  assert.match(s, /New lines \(1\)[\s\S]*`least-grants-on-patient-tables@public\.new_table`: fail/);
  assert.match(s, /Lines gone \(1\)[\s\S]*`least-grants-on-patient-tables@public\.audit_events`: was fail/);
  assert.doesNotMatch(s, /`least-grants-on-patient-tables@public\.appointments`/); // unchanged lines aren't listed
});

test("the same result again says nothing changed", async () => {
  const root = temp("custosa-chg-");
  await run(fresh(), root);
  await run(fresh(), root, { at: "2030-01-11T10:00:00Z" });
  assert.match(section(latest(root)), /Nothing changed: every practice and line reads as in the run checked 2026-12-10\./);
});

test("a run on another ruleset says so before the changes", async () => {
  const root = temp("custosa-chg-");
  await run(fresh(), root);
  const w = fresh();
  w.page.ruleset_id = "2026-12-11.0123abcd";
  await run(w, root, { at: "2030-01-11T10:00:00Z" });
  const s = section(latest(root));
  assert.match(s, /The earlier run used ruleset `2026-12-10\.[0-9a-f]{8}` and this one `2026-12-11\.0123abcd`, so some changes may come from the rule set, not the code\./);
});

test("an unreadable last.json is said so and replaced, and a symlinked one is never followed", async () => {
  const root = temp("custosa-chg-");
  mkdirSync(reports(root), { recursive: true });
  writeFileSync(join(reports(root), "last.json"), "{not json");
  await run(fresh(), root);
  assert.match(section(latest(root)), /The earlier run's record on this computer could not be read, so nothing is compared\./);
  assert.equal(JSON.parse(readFileSync(join(reports(root), "last.json"), "utf8")).version, 1);

  const linked = temp("custosa-chg-");
  const elsewhere = join(temp("custosa-chg-else-"), "target.json");
  writeFileSync(elsewhere, "keep");
  mkdirSync(reports(linked), { recursive: true });
  symlinkSync(elsewhere, join(reports(linked), "last.json"));
  await run(fresh(), linked);
  assert.equal(readFileSync(elsewhere, "utf8"), "keep");
  assert.match(section(latest(linked)), /could not be read/);
});
