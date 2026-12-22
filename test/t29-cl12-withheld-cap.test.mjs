/* T29 CL12: a withheld note is kept for 30 days, however many there are. The one other bound is the file's size, the most
 * a read takes: past it the oldest go first, so a write never leaves a file the next call can't read. */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

process.env.XDG_STATE_HOME = mkdtempSync(join(tmpdir(), "custosa-cl12-state-"));
const { keepWithheld, moveOldWithheld, readWithheld, WITHHELD_DAYS } = await import("../lib/inspector/withheld.mjs");
const { clearOldLocal, localDirOf } = await import("../lib/inspector/localstate.mjs");

const READ_LIMIT = 4 * 1024 * 1024;
const NOW = Date.now();
const project = () => mkdtempSync(join(tmpdir(), "custosa-cl12-"));
const entry = (n, note = `note ${n}`) => ({ session: null, field: `verdicts[${n}].note`, rules: ["r1"], note });
const sizeOf = (root) => statSync(join(localDirOf(root), "withheld.jsonl")).size;

test("250 notes held back in one call are all kept", () => {
  const root = project();
  assert.equal(keepWithheld(root, Array.from({ length: 250 }, (_, i) => entry(i)), { now: NOW }), true);
  assert.deepEqual(readWithheld(root).map((e) => e.note), Array.from({ length: 250 }, (_, i) => `note ${i}`));
});

test("notes held back over many calls are all kept", () => {
  const root = project();
  for (let i = 0; i < 260; i += 1) keepWithheld(root, [entry(i)], { now: NOW + i });
  const notes = readWithheld(root).map((e) => e.note);
  assert.equal(notes.length, 260);
  assert.equal(notes[0], "note 0");
});

test("a note older than 30 days still goes", () => {
  const root = project();
  keepWithheld(root, [entry(0, "old")], { now: NOW - (WITHHELD_DAYS * 86_400_000 + 1) });
  keepWithheld(root, [entry(1, "new")], { now: NOW });
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["new"]);
});

test("past the read limit the oldest go first, and the file can still be read and written", () => {
  const root = project();
  for (let i = 0; i < 6; i += 1) {
    assert.equal(keepWithheld(root, [entry(i, `${i}${"é".repeat(500_000)}`)], { now: NOW + i }), true, `write ${i}`);
    assert.ok(sizeOf(root) <= READ_LIMIT, `size after write ${i}`);
    assert.equal(readWithheld(root).at(-1)?.note[0], String(i), `read after write ${i}`);
  }
  assert.deepEqual(readWithheld(root).map((e) => e.note[0]), ["2", "3", "4", "5"]);
});

test("one note over the read limit is not kept, and takes no other note with it", () => {
  const root = project();
  keepWithheld(root, [entry(9, "before")], { now: NOW - 1 });
  keepWithheld(root, [entry(0, "x".repeat(READ_LIMIT))], { now: NOW });
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["before"]);
  assert.equal(keepWithheld(root, [entry(1, "next")], { now: NOW + 1 }), true);
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["before", "next"]);
});

test("a move from the old folder that would pass the read limit keeps the newest", async () => {
  const root = project();
  const line = (i) => `${JSON.stringify({ at: new Date(NOW - 1000 + i).toISOString(), ...entry(i, `${i}${"x".repeat(999_000)}`) })}\n`;
  const old = join(root, ".custosa/local");
  mkdirSync(old, { recursive: true });
  writeFileSync(join(old, "withheld.jsonl"), [0, 1, 2].map(line).join(""));
  keepWithheld(root, [3, 4, 5].map((i) => entry(i, `${i}${"x".repeat(999_000)}`)), { now: NOW });
  assert.equal(await clearOldLocal(root, { env: {} }), true); // never in CI mode, which moves nothing
  assert.equal(moveOldWithheld(root, { now: NOW }), true);
  assert.ok(sizeOf(root) <= READ_LIMIT);
  assert.deepEqual(readWithheld(root).map((e) => e.note[0]), ["2", "3", "4", "5"]);
});
