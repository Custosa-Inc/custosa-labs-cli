/* T29-P1-C918 item 1 (CN3, from P5's cold check T29-P5-C73 finding 3 and low 20): the local report names every secret
 * the result names, and a secret found only in git history keeps its commit.
 *
 * On hardik-dental the inspector sent 4 secrets: .gitignore:31 (an app secret), :32 (a remote Postgres URL), :43 (a
 * Google key) and supabase/.env:3, a Postgres URL that is only in history (commit 32fb313). Core's result now names
 * all 4 (its CN3 branch). The report printed each evidence item as source, id and location, so the history one read
 * as a place in today's supabase/.env, where line 3 is blank, and its commit was dropped. Now it says the secret is
 * in git history only, names the commit, and says the current file does not hold it at that line.
 * renderReport alone, on a line in the shape of core's list export. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderReport } from "../lib/inspector/report.mjs";

const COMMIT = "32fb313f1e6b73b7cbaf50bb90233c8f85da8b18";
const PID = "no-committed-secrets";
const OBJECT = `${PID}@app`;
const ev = (id, location, commit) => ({ source: "secret", id: `secrets.${id}`, location, ...(commit ? { commit } : {}) });
const EVIDENCE = [
  ev("postgres-url-remote-password", ".gitignore:32"),
  ev("postgres-url-remote-password", "supabase/.env:3", COMMIT),
  ev("generic-app-secret", ".gitignore:31"),
  ev("google-api-key", ".gitignore:43"),
];

function record(evidence = EVIDENCE) {
  const detail = { practice_id: PID, object_id: OBJECT, objects: [".gitignore", "supabase/.env"], state: "fail",
    grade: "E1", reason: null, settled: "tool_read", severity: "critical", title: "No secrets are committed", evidence };
  return {
    answer: { session: "s", goal: "check", ruleset_id: "2026-12-16.0b33640f", readiness: {} },
    practices: [{ practice_id: PID, state: "fail", severity: "critical", grade: "E1" }],
    results: [{ detail, finding: OBJECT, object: "app", practice_id: PID }],
    references: new Map(),
  };
}

const evidenceLine = (text) => text.split("\n").find((l) => l.startsWith("  - Evidence: "));

test("all 4 secrets of the result reach the report's evidence line", () => {
  const line = evidenceLine(renderReport(record(), { now: new Date("2030-01-10T09:15:30Z") }));
  for (const loc of [".gitignore:31", ".gitignore:32", ".gitignore:43", "supabase/.env:3"]) assert.ok(line.includes(`\`${loc}\``), loc);
  for (const id of ["generic-app-secret", "postgres-url-remote-password", "google-api-key"]) assert.ok(line.includes(`\`secrets.${id}\``), id);
});

test("a history secret keeps its commit and never says the current file is clean", () => {
  // T29-P3-C1460 med 1: the inspector never opens an untracked or ignored .env (nor a too-large, unreadable or
  // time-cut file), so a secret committed, then untracked and ignored, is sent from history only while the file on
  // disk still holds it. The line may not say the current file is clean; it says the file may still hold it.
  const line = evidenceLine(renderReport(record(), { now: new Date("2030-01-10T09:15:30Z") }));
  const items = line.slice("  - Evidence: ".length).split("; ");
  const hist = items.find((i) => i.includes("`supabase/.env:3`"));
  assert.ok(hist.includes(`commit \`${COMMIT}\``), hist);
  assert.match(hist, /found in git history/);
  assert.match(hist, /the current file may still hold it/);
  assert.doesNotMatch(line, /does not hold|history only|not hold it/);
  // a working-tree secret carries neither
  for (const i of items.filter((x) => x !== hist)) assert.doesNotMatch(i, /history|commit/, i);
});

test("a commit out of the contract's shape is not printed", () => {
  const bad = [ev("postgres-url-remote-password", "supabase/.env:3", "main; rm -rf"), ev("google-api-key", ".gitignore:43")];
  const line = evidenceLine(renderReport(record(bad), { now: new Date("2030-01-10T09:15:30Z") }));
  assert.doesNotMatch(line, /rm -rf|commit/);
  assert.ok(line.includes("`supabase/.env:3`"));
});
