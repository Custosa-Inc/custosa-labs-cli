/* T29 narrow plan build 1 (T29-P1-C578 point 2; the gap in T29-P3-C860): a fail verdict names the file and line where
 * the assistant found a review line's problem. With the rules off the check cites no line of code, so the local ref
 * check refused every such ref (line_uncited) before anything was sent. Now a fail verdict's path:line ref on a path
 * the check read goes through at any line; core takes it only on a review practice (api._found_line) and refuses the
 * rest as before. Everything else keeps today's rule. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { INPUT_SCHEMA } from "../lib/inspector/tool.mjs";
import { refsRefused } from "../lib/inspector/notes.mjs";
import { snapshotIds } from "../lib/inspector/snapshot.mjs";

const doc = { files: { imports: [{ fingerprint: "ai_sdk", package: "openai", path: "src/lib/model.ts", line: 3 }] } };
const verdict = (state, refs) => ({ practice_id: "session-timeouts", state, reason_code: "control_at", refs });

test("the document names the path and only line 3", () => {
  const ids = snapshotIds(doc);
  assert.ok(ids.has("src/lib/model.ts") && ids.has("src/lib/model.ts:3") && !ids.has("src/lib/model.ts:40"));
});

test("a fail verdict's found line on a path the check read is not refused locally", () => {
  const args = { verdicts: [verdict("fail", ["src/lib/model.ts:40", "src/lib/model.ts:40-44"])] };
  assert.deepEqual(refsRefused(args, [doc]), []);
});

test("a fail verdict on a path the check never read is still refused", () => {
  assert.deepEqual(refsRefused({ verdicts: [verdict("fail", ["src/lib/other.ts:4"])] }, [doc]),
    [{ field: "verdicts[0].refs[0]", why: "not_read" }]);
});

for (const state of ["pass", "not_applicable", "needs_review"]) {
  test(`a ${state} verdict's uncited line is still refused`, () => {
    assert.deepEqual(refsRefused({ verdicts: [verdict(state, ["src/lib/model.ts:40"])] }, [doc]),
      [{ field: "verdicts[0].refs[0]", why: "line_uncited" }]);
  });
}

test("a concern's uncited line is still refused", () => {
  const concern = { category: "access", area: "access", file_kind: "server_module", proposed_severity: "high",
    refs: ["src/lib/model.ts:40"], note: "x" };
  assert.deepEqual(refsRefused({ concerns: [concern] }, [doc]), [{ field: "concerns[0].refs[0]", why: "line_uncited" }]);
});

test("the verdicts field tells the assistant how to report a review line", () => {
  const text = INPUT_SCHEMA.properties.verdicts.description;
  assert.match(text, /assistant_review_needed/);
  assert.match(text, /file and line you found/);
});

/* T29-P2-C785 med, T29-P1-C581 item 1: with the rules off a document names almost no code file, so a fail verdict
 * names a line in a file the check walked but never named. refsRefused takes the walk (path -> the name as sent): a
 * walked file sent as written goes through on a fail verdict's forward location; a file whose name the check sends
 * hashed, a file it never walked, a backwards range, and every other verdict or concern are refused locally. */
const walked = new Map([["src/app/session.ts", "src/app/session.ts"], ["src/secret-name.ts", "h:0123abcd"]]);

test("a fail verdict's line in a walked file the document never names is not refused locally", () => {
  const args = { verdicts: [verdict("fail", ["src/app/session.ts:12", "src/app/session.ts:12-20"])] };
  assert.deepEqual(refsRefused(args, [doc], walked), []);
});

test("a fail verdict's line in a file never walked, hashed, or backwards is refused", () => {
  const args = { verdicts: [verdict("fail", ["src/never/walked.ts:4", "src/secret-name.ts:4", "src/app/session.ts:9-2"])] };
  assert.deepEqual(refsRefused(args, [doc], walked), [
    { field: "verdicts[0].refs[0]", why: "not_read" },
    { field: "verdicts[0].refs[1]", why: "name_hashed" },
    { field: "verdicts[0].refs[2]", why: "range_backwards" }]);
});

for (const state of ["pass", "not_applicable", "needs_review"]) {
  test(`a ${state} verdict's line in an unnamed walked file is refused`, () => {
    assert.deepEqual(refsRefused({ verdicts: [verdict(state, ["src/app/session.ts:12"])] }, [doc], walked),
      [{ field: "verdicts[0].refs[0]", why: "not_read" }]);
  });
}

test("a concern's line in an unnamed walked file is refused", () => {
  const concern = { category: "access", area: "access", file_kind: "server_module", proposed_severity: "high",
    refs: ["src/app/session.ts:12"], note: "x" };
  assert.deepEqual(refsRefused({ concerns: [concern] }, [doc], walked), [{ field: "concerns[0].refs[0]", why: "not_read" }]);
});

test("with no walk given, an unnamed file is refused as before", () => {
  assert.deepEqual(refsRefused({ verdicts: [verdict("fail", ["src/app/session.ts:12"])] }, [doc]),
    [{ field: "verdicts[0].refs[0]", why: "not_read" }]);
});

/* T29-P2-C788 low, T29-P1-C583 item 2: a fail in a file whose name the check sends only hashed can still be reported.
 * The ref names the file as the check sends it (its hashed form), as ownFindingsRefused takes with sentForms; the plain
 * name stays refused as name_hashed, and REFS_REFUSED says to use the form the check's answer names. */
const hashedWalk = new Map([["src/app/session.ts", "src/app/session.ts"],
  ["src/5551234567-notes.ts", "src/u_0123456789abcdef.ts"]]);

test("a fail verdict's line in a hashed file, named as the check sends it, is not refused locally", () => {
  const args = { verdicts: [verdict("fail", ["src/u_0123456789abcdef.ts:4", "src/u_0123456789abcdef.ts:4-9"])] };
  assert.deepEqual(refsRefused(args, [doc], hashedWalk), []);
});

test("the hashed form still needs a fail verdict and a forward range, and the plain name stays refused", () => {
  const args = { verdicts: [verdict("fail", ["src/u_0123456789abcdef.ts:9-4", "src/5551234567-notes.ts:4"]),
    verdict("pass", ["src/u_0123456789abcdef.ts:4"])] };
  assert.deepEqual(refsRefused(args, [doc], hashedWalk), [
    { field: "verdicts[0].refs[0]", why: "range_backwards" },
    { field: "verdicts[0].refs[1]", why: "name_hashed" },
    { field: "verdicts[1].refs[0]", why: "not_read" }]);
});

test("REFS_REFUSED tells the assistant to name a hashed file as the check's answer names it", async () => {
  const { REFS_REFUSED } = await import("../lib/inspector/tool.mjs");
  assert.match(REFS_REFUSED, /name_hashed[^.]*as the check's answer names that file/);
});
