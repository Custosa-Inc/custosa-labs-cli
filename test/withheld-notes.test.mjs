/* Screening design §8 and §13 item 16: a note the CLI withholds on the third refusal is kept only on this
 * computer, in withheld.jsonl in the project's state folder, outside the project (T29 CL9, localstate.mjs): mode 0600, none older than 30 days and
 * no count limit (T29 CL12: past 4 MB the oldest go first), written whole through a temp file and a rename, never through a symlink. Temp folders only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clearOldLocal, localDirOf } from "../lib/inspector/localstate.mjs";
import { keepWithheld, moveOldWithheld, readWithheld, WITHHELD_FILE, MAX_WITHHELD_BYTES, WITHHELD_DAYS } from "../lib/inspector/withheld.mjs";

const temp = () => realpathSync(mkdtempSync(join(tmpdir(), "withheld-")));
const DAY = 86_400_000;
const T0 = Date.parse("2026-11-06T18:00:00Z");
const entry = (i, extra = {}) => ({ session: "ps_abcdefghijklmnopqrstuv", field: `verdicts[${i}].note`, practice_id: "rls-forced",
  rules: ["name_pair"], note: `note ${i}`, ...extra });

test("the bounds are the design's", () => {
  assert.equal(WITHHELD_FILE, "withheld.jsonl");
  assert.equal(MAX_WITHHELD_BYTES, 4 * 1024 * 1024);
  assert.equal(WITHHELD_DAYS, 30);
});

test("a withheld note is kept as one JSON line with its time, mode 0600, in the state folder and not the project", () => {
  const root = temp();
  assert.equal(keepWithheld(root, [entry(0), entry(1)], { now: T0 }), true);
  const file = join(localDirOf(root), WITHHELD_FILE);
  assert.equal(lstatSync(file).mode & 0o777, 0o600);
  assert.equal(existsSync(join(root, ".custosa")), false);
  const lines = readFileSync(file, "utf8").trimEnd().split("\n");
  assert.equal(lines.length, 2);
  assert.deepEqual(JSON.parse(lines[0]), { at: "2026-11-06T18:00:00.000Z", ...entry(0) });
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["note 0", "note 1"]);
});

test("an entry older than 30 days is dropped at the next write, and every newer one is kept", () => {
  const root = temp();
  keepWithheld(root, [entry(0, { note: "old" })], { now: T0 - 31 * DAY });
  keepWithheld(root, [entry(1, { note: "recent" })], { now: T0 - 29 * DAY });
  keepWithheld(root, Array.from({ length: 199 }, (_, i) => entry(i, { note: `n${i}` })), { now: T0 });
  const kept = readWithheld(root);
  assert.equal(kept.length, 200);
  assert.equal(kept[0].note, "recent");
  assert.ok(!kept.some((e) => e.note === "old"));
  keepWithheld(root, [entry(0, { note: "newest" })], { now: T0 + 1 });
  const again = readWithheld(root);
  assert.equal(again.length, 201);
  assert.equal(again[0].note, "recent");
  assert.equal(again.at(-1).note, "newest");
});

test("a symlinked state folder or file is never written through, and an unreadable file reads as empty", () => {
  const root = temp();
  const elsewhere = temp();
  mkdirSync(join(localDirOf(root), ".."), { recursive: true });
  symlinkSync(elsewhere, localDirOf(root));
  assert.equal(keepWithheld(root, [entry(0)], { now: T0 }), false);
  assert.deepEqual(readWithheld(root), []);
  const other = temp();
  mkdirSync(localDirOf(other), { recursive: true });
  writeFileSync(join(localDirOf(other), WITHHELD_FILE), "not json\n{\"at\":1}\n");
  assert.deepEqual(readWithheld(other), []);
  assert.equal(keepWithheld(other, [entry(0)], { now: T0 }), true);
  assert.deepEqual(readWithheld(other).map((e) => e.note), ["note 0"]);
});

test("T29 CL9: an old .custosa/local/withheld.jsonl is read, then moved by the next evaluation (not by a write) with its entries first", async () => {
  const root = temp();
  const old = join(root, ".custosa/local", WITHHELD_FILE);
  mkdirSync(join(root, ".custosa/local"), { recursive: true });
  writeFileSync(old, `${JSON.stringify({ at: new Date(T0 - DAY).toISOString(), ...entry(0, { note: "kept earlier" }) })}\n`);
  // T29 CL9 r2: an old file is read or moved only once clearOldLocal has found git doesn't track it
  assert.deepEqual(readWithheld(root), []);
  assert.equal(await clearOldLocal(root, { env: {} }), true);
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["kept earlier"]);
  assert.equal(existsSync(old), true, "a read moves nothing");
  assert.equal(keepWithheld(root, [entry(1)], { now: T0 }), true);
  // T29 CL9 r2: keepWithheld moves nothing; the evaluation's move does, after it reads git's tracked set
  assert.equal(existsSync(old), true, "keepWithheld moves nothing");
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["kept earlier", "note 1"]);
  assert.equal(moveOldWithheld(root, { now: T0 }), true);
  assert.equal(existsSync(join(root, ".custosa/local")), false, "the old file and its emptied folder are gone");
  assert.deepEqual(readWithheld(root).map((e) => e.note), ["kept earlier", "note 1"]);
});
